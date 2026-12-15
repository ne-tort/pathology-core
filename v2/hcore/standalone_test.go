package hcore

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ne-tort/pathology-core/v2/config"
	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/require"
)

func remoteTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sub/token123":
			if r.Header.Get("User-Agent") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Profile-IPv6", "true")
			w.Header().Set("profile-update-interval", "6")
			_, _ = w.Write([]byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`))
		case "/v1/sub/secret404":
			w.WriteHeader(http.StatusNotFound)
		case "/v1/sub/secret503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/v1/sub/secret403":
			w.WriteHeader(http.StatusForbidden)
		case "/plain/profile.json":
			_, _ = w.Write([]byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`))
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// The control plane serves its subscription with a self-signed certificate by
// design: "auto" accepts that URL and verifies everything else, so a typo'd
// host does not silently pass. Whatever policy is asked for is honoured.
func TestFetchRemoteConfigTLS(t *testing.T) {
	server := remoteTestServer(t)
	cp := server.URL + "/v1/sub/token123"
	plain := server.URL + "/plain/profile.json"

	result, err := FetchRemoteConfig(context.Background(), cp, "auto")
	require.NoError(t, err)
	require.True(t, result.InsecureTLS)
	require.True(t, result.ProfileIPv6)
	require.Equal(t, 6, result.RefreshInterval)
	require.JSONEq(t, `{"outbounds":[{"type":"direct","tag":"direct"}]}`, result.Content)

	result, err = FetchRemoteConfig(context.Background(), plain, "auto")
	require.Error(t, err, "a self-signed certificate on any other URL must not pass")
	require.Contains(t, err.Error(), "not trusted")
	require.Contains(t, err.Error(), "--tls insecure")

	_, err = FetchRemoteConfig(context.Background(), cp, "verify")
	require.Error(t, err, "verify must insist on a trusted certificate on a control-plane link too")
	require.Contains(t, err.Error(), "--tls insecure")

	result, err = FetchRemoteConfig(context.Background(), plain, "insecure")
	require.NoError(t, err)
	require.True(t, result.InsecureTLS)
	require.False(t, result.ProfileIPv6)

	_, err = FetchRemoteConfig(context.Background(), plain, "whatever")
	require.Error(t, err, "an unknown policy must not fall back to not verifying")

	// A policy is optional.
	result, err = FetchRemoteConfig(context.Background(), cp, "")
	require.NoError(t, err)
	require.True(t, result.InsecureTLS)
}

// A subscription link is not a web page: the status says whether there is a
// subscription behind it, and the token in the URL must not reach the output.
func TestFetchRemoteConfigStatusAndRedaction(t *testing.T) {
	server := remoteTestServer(t)
	for _, tc := range []struct {
		path   string
		policy string
		want   string
		shown  string
	}{
		{"/v1/sub/secret404", "auto", "not found (HTTP 404)", "/v1/sub/…"},
		{"/v1/sub/secret403", "auto", "access denied (HTTP 403)", "/v1/sub/…"},
		{"/v1/sub/secret503", "auto", "not handing out the subscription right now (HTTP 503)", "/v1/sub/…"},
		{"/nope.json", "insecure", "unexpected HTTP status 418", "/nope.json"},
	} {
		_, err := FetchRemoteConfig(context.Background(), server.URL+tc.path, tc.policy)
		require.Error(t, err, tc.path)
		require.Contains(t, err.Error(), tc.want)
		require.Contains(t, err.Error(), tc.shown)
		require.NotContains(t, err.Error(), "secret", "the token must not be echoed")
	}
}

func TestRedactProfileURL(t *testing.T) {
	require.Equal(t, "https://127.0.0.1:18081/v1/sub/…", RedactProfileURL("https://127.0.0.1:18081/v1/sub/6f166c5927d1ae21?x=1"))
	require.Equal(t, "https://host.example/prefix/v1/sub/…", RedactProfileURL("https://host.example/prefix/v1/sub/token"))
	require.Equal(t, "https://host.example/profile.json", RedactProfileURL("https://user:secret@host.example/profile.json"))
	// Any other host takes the token in the query — or, on some, in the fragment.
	require.Equal(t, "https://host.example/sub?…", RedactProfileURL("https://host.example/sub?token=secret123"))
	require.Equal(t, "https://host.example/sub?…", RedactProfileURL("https://host.example/sub?"))
	require.Equal(t, "https://host.example/profile.json", RedactProfileURL("https://host.example/profile.json#secret"))
	require.Equal(t, "profile.json", RedactProfileURL("profile.json"))
	require.Equal(t, "<subscription url>", RedactProfileURL("https://bad url"))
}

// net/http repeats the URL of a failed fetch in its own spelling, which need
// not be the one that was typed — a trailing "#" is not part of it, and a URL
// it cannot parse comes back verbatim — so the token is left out by unwrapping
// the error, and no fetch error may carry it.
func TestFetchRemoteConfigErrorsDoNotEchoTheToken(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	require.NoError(t, listener.Close())
	for _, tc := range []struct{ ref, shown string }{
		{"https://127.0.0.1:" + port + "/v1/sub/secretTOKEN#", "/v1/sub/…"},
		{"https://127.0.0.1:1/v1/sub/secretTOKEN%zz", "<subscription url>"},
	} {
		_, err := FetchRemoteConfig(context.Background(), tc.ref, "insecure")
		require.Error(t, err, tc.ref)
		require.Contains(t, err.Error(), tc.shown)
		require.NotContains(t, err.Error(), "secretTOKEN")
	}
}

// One dead node costs that node: what run hands the engine passes the
// engine's check, and the notes say what was repaired. Strict leaves the
// profile as the app's own parse would treat it.
func TestBuildStandaloneConfigRepairsWhatTheEngineRejectsAtStart(t *testing.T) {
	ctx := libbox.BaseContext(nil)
	profile := Profile{Content: `{"outbounds":[
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65","future_option":1},
		{"type":"vless","tag":"chained","server":"1.2.3.4","server_port":443,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65","detour":"gone"},
		{"type":"direct","tag":"direct"}],
		"x-controlplane-user":{"name":"alice"}}`}
	built, notes, err := BuildStandaloneConfig(ctx, profile, config.DefaultClientOptions(), &StandaloneOptions{})
	require.NoError(t, err)
	require.Contains(t, built, `"tag":"a"`, "an unknown key must not cost the leaf")
	require.NotContains(t, built, "future_option")
	require.NotContains(t, built, "x-controlplane-user")
	require.NotContains(t, built, `"chained"`, "a detour to nothing must not reach the start")
	require.NotContains(t, built, `"gone"`)
	require.NotEmpty(t, notes)
	require.Contains(t, strings.Join(notes, "\n"), "chained")
	require.Contains(t, strings.Join(notes, "\n"), "gone")
	options, err := config.ReadSingOptions(ctx, &config.ReadOptions{Content: built})
	require.NoError(t, err)
	require.NoError(t, config.CheckConfigOptions(ctx, options))

	// Strict: the app's parse, repairs off.
	built, notes, err = BuildStandaloneConfig(ctx, profile, config.DefaultClientOptions(), &StandaloneOptions{Strict: true})
	require.NoError(t, err)
	require.Empty(t, notes)
	require.NotContains(t, built, `"tag":"a"`, "the strict parse loses the leaf to the unknown key")
	require.Contains(t, built, `"detour":"gone"`, "and does not resolve the detour")

	// An option this build does not know costs its object (the leaf above) or,
	// inside a block that is decoded as a whole, the profile: lenient drops the
	// key, strict fails.
	profile.Content = `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"future_route":1}}`
	built, _, err = BuildStandaloneConfig(ctx, profile, config.DefaultClientOptions(), &StandaloneOptions{})
	require.NoError(t, err)
	require.NotContains(t, built, "future_route")
	_, _, err = BuildStandaloneConfig(ctx, profile, config.DefaultClientOptions(), &StandaloneOptions{Strict: true})
	require.Error(t, err, "the strict parse rejects a key this build does not know")
	require.Contains(t, err.Error(), "future_route")
}

// startContext runs the test in a scratch directory, with the engine's
// registries in the context: nothing a start may write lands in the repo.
func startContext(t *testing.T) context.Context {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(t.TempDir()))
	t.Cleanup(func() { _ = os.Chdir(wd) })
	return include.Context(context.Background())
}

// preStart runs what the engine runs before it opens a listener
// (Box.PreStart): the outbound and dns transports, the dns and route rules.
// That is where a dangling reference the app's check (box.New) lets through
// fails. The built config is read the way the service reads it, with nothing
// repaired on the way; inbounds and the experimental services are stripped, so
// nothing binds a port or writes state.
func preStart(t *testing.T, ctx context.Context, built string) error {
	t.Helper()
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(built))
	if err != nil {
		t.Fatalf("the built config must read back: %v", err)
	}
	options.Inbounds = nil
	options.Experimental = nil
	options.Log = &option.LogOptions{Level: "error"}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return err
	}
	if err := instance.PreStart(); err != nil {
		return err
	}
	t.Cleanup(func() { _ = instance.Close() })
	return nil
}

// box.New resolves the outbounds and nothing else: a detour or a dns server
// naming an outbound that is not there, a resolver naming no server, a group
// with a member that is not one, a dns rule naming an undefined rule-set all
// pass the app's check and abort the start of the whole client. The standalone
// build scrubs them before that; strict keeps them, the check passes all the
// same, and the start refuses.
func TestBuildStandaloneConfigStartsWhatTheCheckLetThrough(t *testing.T) {
	ctx := startContext(t)
	const leaf = `{"type":"vless","tag":"a","server":"192.0.2.9","server_port":443,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"}`
	const server = `{"type":"udp","tag":"d","server":"192.0.2.53","server_port":53`
	// viaDirect dials through the logical name "direct": the build's own direct
	// outbound sets no dial option, and the engine refuses a detour to such an
	// outbound at start ("detour to an empty direct outbound makes no sense").
	// No detour dials the same way, and that is what the repair leaves.
	const viaDirect = `,{"type":"vless","tag":"via-direct","server":"192.0.2.10","server_port":443,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65","detour":"direct"}`
	for _, tc := range []struct {
		name, extra, dns, strictError, absent string
	}{
		{"detour through a logical name", viaDirect,
			`"dns":{"servers":[` + server + `,"detour":"direct"}]}`,
			"outbound detour not found: direct", `"detour":"` + config.OutboundDirectTag + `"`},
		{"resolver naming no server", "",
			`"dns":{"servers":[` + server + `,"domain_resolver":"no-resolver"}]}`,
			"no-resolver", ""},
		{"group member that is not a server", "",
			`"dns":{"servers":[` + server + `},{"type":"group","tag":"g","servers":["d","no-server"]}]}`,
			"dependency[no-server] not found for server[g]", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := Profile{Content: `{"outbounds":[` + leaf + tc.extra + `],` + tc.dns + `}`}
			built, notes, err := BuildStandaloneConfig(ctx, profile, config.DefaultClientOptions(), &StandaloneOptions{})
			require.NoError(t, err)
			require.NotEmpty(t, notes, "the profile documents what it repaired")
			if tc.absent != "" {
				require.NotContains(t, built, tc.absent, "a detour the engine refuses at start must not be built")
			}
			require.NoError(t, preStart(t, ctx, built), "what run hands the engine must start")

			// Strict: the app's parse, repairs off.
			built, notes, err = BuildStandaloneConfig(ctx, profile, config.DefaultClientOptions(), &StandaloneOptions{Strict: true})
			require.NoError(t, err, "the app's check passes: box.New resolves none of it")
			require.Empty(t, notes)
			err = preStart(t, ctx, built)
			require.Error(t, err, "the start refuses what the check let through")
			require.Contains(t, err.Error(), tc.strictError)
		})
	}

	// A dns rule naming an undefined rule-set is caught by the app's check
	// itself — the router is built in box.New — so strict cannot even parse the
	// profile. Lenient loses that rule and keeps the rest of the subscription's
	// dns: the server stays, where the whole block used to go.
	profile := Profile{Content: `{"outbounds":[` + leaf + `],"dns":{"servers":[` + server + `}],"rules":[{"rule_set":["no-set"],"server":"d"}]}}`}
	_, _, err := BuildStandaloneConfig(ctx, profile, config.DefaultClientOptions(), &StandaloneOptions{Strict: true})
	require.Error(t, err)
	require.Contains(t, err.Error(), "rule-set not found")
	built, _, err := BuildStandaloneConfig(ctx, profile, config.DefaultClientOptions(), &StandaloneOptions{})
	require.NoError(t, err)
	require.Contains(t, built, `"tag":"d"`, "the rest of the dns block stays")
	require.NotContains(t, built, "no-set")
	require.NoError(t, preStart(t, ctx, built))

	// A route rule that resolves through a dns server the config does not have
	// passes even PreStart: it fails the first connection that hits it.
	profile = Profile{Content: `{"outbounds":[` + leaf + `],"dns":{"servers":[` + server + `}]},"route":{"rules":[{"action":"resolve","server":"no-resolver"}]}}`}
	built, _, err = BuildStandaloneConfig(ctx, profile, config.DefaultClientOptions(), &StandaloneOptions{})
	require.NoError(t, err)
	require.NotContains(t, built, "no-resolver", "the rule has to go before a connection hits it")
	require.NoError(t, preStart(t, ctx, built))
	built, _, err = BuildStandaloneConfig(ctx, profile, config.DefaultClientOptions(), &StandaloneOptions{Strict: true})
	require.NoError(t, err)
	require.Contains(t, built, "no-resolver", "strict keeps the rule the connection would fail on")
}

func TestStartFailureHint(t *testing.T) {
	for _, tc := range []struct{ msg, port, flag string }{
		{"initialize inbound/mixed[mixed-in127.0.0.1]: listen tcp 127.0.0.1:12334: bind: Only one usage of each socket address (normally permitted using protocol/network address/port)", "12334", "--in-proxy-port"},
		{"initialize inbound/direct[dns-in]: listen tcp 127.0.0.1:12337: bind: address already in use", "12337", "--direct-port"},
		// Windows: the port is held exclusively, or is in an excluded range.
		{"initialize inbound/mixed[mixed-in]: listen tcp 127.0.0.1:12334: bind: An attempt was made to access a socket in a way forbidden by its access permissions.", "12334", "--in-proxy-port"},
		{"initialize inbound/tproxy[tproxy-in]: listen udp [::1]:12335: bind: address already in use", "12335", "--tproxy-port"},
		// A listener the hint does not know still names the port and every flag.
		{"initialize inbound/socks[own]: listen tcp 127.0.0.1:1080: bind: address already in use", "1080", ""},
	} {
		hint := startFailureHint(errors.New(tc.msg))
		require.Contains(t, hint, "port "+tc.port+" is taken", tc.msg)
		require.Contains(t, hint, "pass ", tc.msg)
		for _, flag := range []string{"--in-proxy-port", "--direct-port", "--tproxy-port", "--redirect-port", "--api-port"} {
			require.Contains(t, hint, flag, tc.msg)
		}
		require.NotContains(t, hint, "pass  with", tc.msg)
		if tc.flag != "" {
			require.Contains(t, hint, "pass "+tc.flag+" with a free port", tc.msg)
		}
	}
	require.Contains(t, startFailureHint(errors.New("listen tcp: address already in use")), "that port is taken")
	require.Empty(t, startFailureHint(errors.New("start outbound/vless[a]: dial tcp 1.2.3.4:443: bind: address already in use")))
	require.Empty(t, startFailureHint(errors.New("start outbound/vless[a]: EOF")))
	require.Empty(t, startFailureHint(errors.New("initialize inbound/mixed[mixed-in]: listen tcp 127.0.0.1:12334: socket is closed")))
	require.Empty(t, startFailureHint(nil))
}

// --select pins the selector to a member of the profile: a tag that is not
// one is refused by name, with what there is to choose from.
func TestPinSelectorDefault(t *testing.T) {
	built := `{"outbounds":[{"type":"vless","tag":"a"},{"type":"direct","tag":"direct"},
		{"type":"selector","tag":"` + config.OutboundSelectTag + `","outbounds":["a","direct"],"default":"a"}],
		"route":{"final":"` + config.OutboundSelectTag + `"}}`
	pinned, err := pinSelectorDefault(built, "direct")
	require.NoError(t, err)
	root, err := configMap([]byte(pinned))
	require.NoError(t, err)
	require.Equal(t, "direct", outboundOf(t, root, config.OutboundSelectTag)["default"])
	require.Len(t, root["outbounds"], 3, "nothing else changes")
	require.Equal(t, "direct", selectorDefault(pinned))
	require.Equal(t, "a", selectorDefault(built))

	// Already the default: the config is returned as it was.
	same, err := pinSelectorDefault(built, "a")
	require.NoError(t, err)
	require.Equal(t, built, same)

	_, err = pinSelectorDefault(built, "zzz")
	require.ErrorContains(t, err, `--select "zzz" is not one of this profile's nodes (they are: a, direct)`)

	_, err = pinSelectorDefault(`{"outbounds":[{"type":"direct","tag":"direct"}]}`, "a")
	require.ErrorContains(t, err, "no selector to choose in")
	_, err = pinSelectorDefault(`{"outbounds":[{"type":"urltest","tag":"`+config.OutboundSelectTag+`","outbounds":["direct"]}]}`, "direct")
	require.ErrorContains(t, err, "no selector to choose in")
	_, err = pinSelectorDefault("not json", "a")
	require.Error(t, err)
	require.Empty(t, selectorDefault("not json"))
	require.Empty(t, selectorDefault(`{"outbounds":[{"type":"direct","tag":"direct"}]}`))
}

// LoadStandaloneConfig applies --select to what it builds, in strict mode as
// well: it is a choice, not a repair.
func TestLoadStandaloneConfigSelectsTheNode(t *testing.T) {
	ctx := libbox.BaseContext(nil)
	path := filepath.Join(t.TempDir(), "profile.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"outbounds":[
		{"type":"vless","tag":"a","server":"127.0.0.1","server_port":1,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"},
		{"type":"vless","tag":"b","server":"127.0.0.1","server_port":2,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"},
		{"type":"direct","tag":"direct"}]}`), 0o644))
	for _, opts := range []*StandaloneOptions{{Select: "b"}, {Select: "b", Strict: true}} {
		result, err := LoadStandaloneConfig(ctx, path, "", nil, opts)
		require.NoError(t, err)
		require.Equal(t, "b", selectorDefault(result.Config))
	}
	_, err := LoadStandaloneConfig(ctx, path, "", nil, &StandaloneOptions{Select: "nope"})
	require.ErrorContains(t, err, `--select "nope" is not one of this profile's nodes`)
}

// One object the engine blames for a failed start costs that object: it is
// removed, whatever named it is repaired, and the start is retried with a
// config that names it nowhere.
func TestStartRepairedRemovesWhatTheEngineBlames(t *testing.T) {
	const uuid = `"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"`
	built := `{"outbounds":[
		{"type":"vless","tag":"dead","server":"127.0.0.1","server_port":1,` + uuid + `},
		{"type":"vless","tag":"chained","server":"127.0.0.1","server_port":2,` + uuid + `,"detour":"dead"},
		{"type":"vless","tag":"live","server":"127.0.0.1","server_port":3,` + uuid + `},
		{"type":"direct","tag":"direct"},
		{"type":"selector","tag":"` + config.OutboundMainDetour + `","outbounds":["dead","chained","live","direct"],"default":"dead"}],
		"dns":{"servers":[{"type":"udp","tag":"remote","server":"1.1.1.1","server_port":53,"detour":"dead"}]},
		"route":{"rules":[{"outbound":"dead","domain_suffix":["x.com"]},{"outbound":"` + config.OutboundMainDetour + `","domain_suffix":["y.com"]}],"final":"` + config.OutboundMainDetour + `"}}`
	var attempts []string
	_, err := startRepairedWith(context.Background(), built, &StandaloneOptions{}, func(_ context.Context, content string) (*CoreInfoResponse, error) {
		attempts = append(attempts, content)
		if len(attempts) == 1 {
			return nil, errors.New("start outbound/vless[dead]: dial tcp 127.0.0.1:1: connectex: No connection could be made because the target machine actively refused it.")
		}
		return &CoreInfoResponse{}, nil
	})
	require.NoError(t, err)
	require.Len(t, attempts, 2, "the object is removed and the start retried once")
	retried, err := configMap([]byte(attempts[1]))
	require.NoError(t, err)
	require.NotContains(t, attempts[1], "dead", "nothing may name the failed object any more: not a detour, a member, a default or a rule")
	require.NotContains(t, attempts[1], "chained", "what dialled through it goes with it")
	selector := outboundOf(t, retried, config.OutboundMainDetour)
	require.Equal(t, []interface{}{"live", "direct"}, selector["outbounds"])
	require.Equal(t, "live", selector["default"], "the default named the removed leaf: its first live member takes over")
	rules := retried["route"].(map[string]interface{})["rules"].([]interface{})
	require.Len(t, rules, 1)
	require.Equal(t, config.OutboundMainDetour, rules[0].(map[string]interface{})["outbound"], "the rule routed to the removed leaf goes; the other stays")
	dns := retried["dns"].(map[string]interface{})["servers"].([]interface{})
	require.Equal(t, config.OutboundMainDetour, dns[0].(map[string]interface{})["detour"], "a dns server dialled through the removed leaf follows the main proxy path")
}

// outboundOf finds an outbound in a decoded config.
func outboundOf(t *testing.T, root map[string]interface{}, tag string) map[string]interface{} {
	t.Helper()
	for _, item := range root["outbounds"].([]interface{}) {
		if m, ok := item.(map[string]interface{}); ok && m["tag"] == tag {
			return m
		}
	}
	t.Fatalf("outbound %q not found in %v", tag, root["outbounds"])
	return nil
}

// Removing the object that was the last proxy outbound would leave a proxy
// that sends everything out directly: the error is returned instead, with the
// engine's wording, and nothing is started without it. An endpoint counts as
// a proxy path as much as an outbound does.
func TestStartRepairedKeepsTheErrorWhenTheLastProxyIsWhatFailed(t *testing.T) {
	for _, tc := range []struct{ name, built, failure string }{
		{"one leaf", builtLastProxy(), "start outbound/vless[only]: EOF"},
		{"a selector over it", `{"outbounds":[{"type":"vless","tag":"only","server":"127.0.0.1","server_port":1,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"},{"type":"direct","tag":"direct"},{"type":"selector","tag":"` + config.OutboundMainDetour + `","outbounds":["only","direct"],"default":"only"}]}`, "start outbound/vless[only]: EOF"},
		{"an endpoint", `{"outbounds":[{"type":"direct","tag":"direct"}],"endpoints":[{"type":"wireguard","tag":"only"}]}`, "start endpoint/wireguard[only]: EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			_, err := startRepairedWith(context.Background(), tc.built, &StandaloneOptions{}, func(_ context.Context, content string) (*CoreInfoResponse, error) {
				attempts++
				return nil, errors.New(tc.failure)
			})
			require.Error(t, err)
			require.Equal(t, 1, attempts, "no second start without the last proxy outbound")
			require.Contains(t, err.Error(), tc.failure, "the engine's wording stays")
			require.Contains(t, err.Error(), "last proxy outbound")
			require.Contains(t, err.Error(), "--strict")
		})
	}

	// Strict: the error as it is, with nothing removed.
	attempts := 0
	_, err := startRepairedWith(context.Background(), builtLastProxy(), &StandaloneOptions{Strict: true}, func(_ context.Context, content string) (*CoreInfoResponse, error) {
		attempts++
		require.Contains(t, content, `"tag":"only"`, "strict leaves the config as it was built")
		return nil, errors.New("start outbound/vless[only]: EOF")
	})
	require.EqualError(t, err, "start outbound/vless[only]: EOF")
	require.Equal(t, 1, attempts)
}

func builtLastProxy() string {
	return `{"outbounds":[{"type":"vless","tag":"only","server":"127.0.0.1","server_port":1,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"},{"type":"direct","tag":"direct"}]}`
}

// A config that never had a proxy path — a profile of rules and direct routes
// — is not the case the guard is for: its failures are repaired as usual.
func TestStartRepairedPrunesARuleSetOnAConfigWithNoProxy(t *testing.T) {
	built := `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{
		"rule_set":[{"type":"remote","tag":"geo","url":"https://example.invalid/x.srs","download_detour":"direct"}],
		"rules":[{"rule_set":["geo"],"domain_suffix":["x.com"]},{"rule_set":["geo"],"outbound":"direct"}],"rule_set_download_detour":"direct"}}`
	var attempts []string
	_, err := startRepairedWith(context.Background(), built, &StandaloneOptions{}, func(_ context.Context, content string) (*CoreInfoResponse, error) {
		attempts = append(attempts, content)
		if len(attempts) == 1 {
			return nil, errors.New("initialize rule-set[0]: download: 404")
		}
		return &CoreInfoResponse{}, nil
	})
	require.NoError(t, err)
	require.Len(t, attempts, 2)
	retried, err := configMap([]byte(attempts[1]))
	require.NoError(t, err)
	require.NotContains(t, attempts[1], "geo")
	rules := retried["route"].(map[string]interface{})["rules"].([]interface{})
	require.Len(t, rules, 1, "a rule left without matchers goes, one with another match stays")
}

// A dns server the start fails on goes the way a failed outbound does: what
// names it — a rule routed to it, dns.final, the default resolver — is
// repaired, and the start is retried with a config that names it nowhere.
func TestStartRepairedRemovesAFailedDnsServer(t *testing.T) {
	built := `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"a","server":"192.0.2.9","server_port":443,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"},{"type":"selector","tag":"` + config.OutboundMainDetour + `","outbounds":["a","direct"],"default":"a"}],
		"dns":{"servers":[{"type":"udp","tag":"remote","server":"192.0.2.53","server_port":53},{"type":"udp","tag":"local","server":"192.0.2.54","server_port":53}],
			"rules":[{"domain_suffix":["x.com"],"server":"remote"},{"domain_suffix":["y.com"],"server":"local"}],
			"final":"remote"},
		"route":{"final":"` + config.OutboundMainDetour + `","default_domain_resolver":{"server":"remote"}}}`
	var attempts []string
	_, err := startRepairedWith(context.Background(), built, &StandaloneOptions{}, func(_ context.Context, content string) (*CoreInfoResponse, error) {
		attempts = append(attempts, content)
		if len(attempts) == 1 {
			return nil, errors.New("start dns/udp[remote]: dial tcp 192.0.2.53:53: connectex: No connection could be made because the target machine actively refused it.")
		}
		return &CoreInfoResponse{}, nil
	})
	require.NoError(t, err)
	require.Len(t, attempts, 2, "the server is removed and the start retried once")
	retried, err := configMap([]byte(attempts[1]))
	require.NoError(t, err)
	require.NotContains(t, attempts[1], "remote", "nothing may name the failed server any more: not a rule, not final, not the default resolver")
	dns := retried["dns"].(map[string]interface{})
	servers := dns["servers"].([]interface{})
	require.Len(t, servers, 1)
	require.Equal(t, "local", servers[0].(map[string]interface{})["tag"])
	require.Len(t, dns["rules"], 1, "the rule routed to the removed server goes; the other stays")
	if _, ok := dns["final"]; ok {
		t.Fatalf("dns.final named the removed server and has no other order to fall back on: %v", dns)
	}
	if _, ok := retried["route"].(map[string]interface{})["default_domain_resolver"]; ok {
		t.Fatalf("the default resolver named the removed server: %v", retried["route"])
	}
}

// Removing the dns server that was the last one leaves the engine no server at
// all: it would resolve through the system resolver, outside the tunnel. The
// error is returned instead, with the engine's wording, and nothing is started
// without it.
func TestStartRepairedKeepsTheErrorWhenTheLastDnsServerIsWhatFailed(t *testing.T) {
	built := `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"a","server":"192.0.2.9","server_port":443,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"}],
		"dns":{"servers":[{"type":"udp","tag":"only","server":"192.0.2.53","server_port":53}]}}`
	attempts := 0
	_, err := startRepairedWith(context.Background(), built, &StandaloneOptions{}, func(_ context.Context, content string) (*CoreInfoResponse, error) {
		attempts++
		return nil, errors.New("start dns/udp[only]: dial tcp 192.0.2.53:53: connectex: No connection could be made because the target machine actively refused it.")
	})
	require.Error(t, err)
	require.Equal(t, 1, attempts, "no second start without the last dns server")
	require.Contains(t, err.Error(), "start dns/udp[only]", "the engine's wording stays")
	require.Contains(t, err.Error(), "last dns server")
}

// The refresher waits for what the subscription names — and survives a value
// it cannot: a wait that overflows time.Duration panics the process.
func TestRefreshEvery(t *testing.T) {
	require.Equal(t, time.Hour, refreshEvery(0))
	require.Equal(t, time.Hour, refreshEvery(-6))
	require.Equal(t, 6*time.Hour, refreshEvery(6))
	require.Equal(t, 365*24*time.Hour, refreshEvery(1<<60), "an interval whose wait overflows time.Duration")
}

func TestUpdateConfigIntervalSurvivesAHugeInterval(t *testing.T) {
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		updateConfigInterval(context.Background(), ConfigResult{RefreshInterval: 1 << 60, ClientOptions: config.DefaultClientOptions()}, "", "http://127.0.0.1:1/sub", &StandaloneOptions{})
	}()
	select {
	case <-returned:
		t.Fatal("a subscription with an interval must be waited on")
	case <-time.After(200 * time.Millisecond):
	}
}

// Off is a block that says so, not the absence of one: with no block at all
// the engine turns its own default — on, cache.db — on under the standalone
// service. One that is already off is left alone.
func TestDisableCacheFile(t *testing.T) {
	root, err := configMap([]byte(`{"outbounds":[],"experimental":{"cache_file":{"enabled":true,"path":"data/clash.db","store_fakeip":true},"clash_api":{}}}`))
	require.NoError(t, err)
	require.True(t, disableCacheFile(root))
	require.Equal(t, map[string]interface{}{
		"outbounds":    []interface{}{},
		"experimental": map[string]interface{}{"cache_file": map[string]interface{}{"enabled": false}, "clash_api": map[string]interface{}{}},
	}, root)
	require.False(t, disableCacheFile(root), "already off")

	root, err = configMap([]byte(`{"outbounds":[]}`))
	require.NoError(t, err)
	require.True(t, disableCacheFile(root), "no block is the engine's default, which is on: off has to be said")
	require.Equal(t, map[string]interface{}{
		"outbounds":    []interface{}{},
		"experimental": map[string]interface{}{"cache_file": map[string]interface{}{"enabled": false}},
	}, root)
}

func TestIsCacheFileFailure(t *testing.T) {
	require.True(t, isCacheFileFailure(errors.New("initialize cache-file: timeout")))
	require.False(t, isCacheFileFailure(errors.New("start outbound/selector[cache-file]: missing outbound: gone")))
	require.False(t, isCacheFileFailure(errors.New("initialize inbound/mixed[mixed-in]: listen tcp 127.0.0.1:12334: bind: address already in use")))
	require.False(t, isCacheFileFailure(nil))
}

// The standalone client keeps no state between runs unless asked for: a
// cache file that the settings do not enable is off in the built config, said
// with a block that says so (see TestDisableCacheFile).
func TestBuildStandaloneConfigSaysWhetherThereIsACacheFile(t *testing.T) {
	ctx := libbox.BaseContext(nil)
	profile := Profile{Content: `{"outbounds":[{"type":"direct","tag":"direct"}]}`}

	hopts := config.DefaultClientOptions()
	hopts.EnableCacheFile = false
	for _, opts := range []*StandaloneOptions{{}, {Strict: true}} {
		built, _, err := BuildStandaloneConfig(ctx, profile, hopts, opts)
		require.NoError(t, err)
		// `enabled` is omitted when it is false; the block is what turns the
		// engine's own default off.
		require.Contains(t, built, `"cache_file":{"path":"data/clash.db"}`)
	}

	hopts.EnableCacheFile = true
	built, _, err := BuildStandaloneConfig(ctx, profile, hopts, &StandaloneOptions{})
	require.NoError(t, err)
	require.Contains(t, built, `"cache_file":{"enabled":true,"path":"data/clash.db"`)
}

func TestProxyListeners(t *testing.T) {
	built := `{"inbounds":[
		{"type":"mixed","tag":"mixed-in::1","listen":"::1","listen_port":12334},
		{"type":"direct","tag":"dns-in::1","listen":"::1","listen_port":12337},
		{"type":"mixed","tag":"mixed-in127.0.0.1","listen":"127.0.0.1","listen_port":12334},
		{"type":"direct","tag":"dns-in127.0.0.1","listen":"127.0.0.1","listen_port":12337},
		{"type":"tun","tag":"tun-in"}]}`
	require.Equal(t,
		"socks5://[::1]:12334 (HTTP proxy on the same port), direct 12337, tun",
		proxyListeners(built))
	require.Empty(t, proxyListeners("not json"))
}

// The subscription refresher is told what to do to the running core, so its
// decisions can be followed without an engine. The subscription answers five
// fetches in a row — a changed profile, an error, a profile that does not
// start, the first one again, and a repeat of it — and what the core was
// asked to do must match: every change is a restart, every failure leaves the
// running config alone, and a repeat is not a restart.
func TestRefreshLoopKeepsTheRunningConfigWhenTheSubscriptionTurnsBad(t *testing.T) {
	ctx := libbox.BaseContext(nil)
	profile := func(tag string) string {
		return `{"outbounds":[{"type":"vless","tag":"` + tag + `","server":"127.0.0.1","server_port":1,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"},{"type":"direct","tag":"direct"}]}`
	}
	// Which profile a built config came from: by its leaf's tag.
	leafOf := func(built string) string {
		for _, tag := range []string{"first", "changed", "dead"} {
			if strings.Contains(built, `"tag":"`+tag+`"`) {
				return tag
			}
		}
		return "?"
	}
	first, _, err := BuildStandaloneConfig(ctx, Profile{Content: profile("first")}, config.DefaultClientOptions(), &StandaloneOptions{})
	require.NoError(t, err)

	script := []func(w http.ResponseWriter){
		func(w http.ResponseWriter) { _, _ = w.Write([]byte(profile("changed"))) },
		func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) },
		func(w http.ResponseWriter) { _, _ = w.Write([]byte(profile("dead"))) },
		func(w http.ResponseWriter) { _, _ = w.Write([]byte(profile("first"))) },
		func(w http.ResponseWriter) { _, _ = w.Write([]byte(profile("first"))) },
	}
	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The subscription keeps naming the interval the refresher was started
		// on: nothing there ends it before its ticks do.
		w.Header().Set("profile-update-interval", "1")
		if n := int(fetches.Add(1)) - 1; n < len(script) {
			script[n](w)
			return
		}
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(server.Close)

	var running string
	var starts []string
	var stops int
	core := coreControl{
		start: func(_ context.Context, built string, _ *StandaloneOptions) (*CoreInfoResponse, error) {
			leaf := leafOf(built)
			starts = append(starts, leaf)
			if leaf == "dead" {
				return nil, errors.New("start outbound/dead[dead]: connection refused")
			}
			running = leaf
			return &CoreInfoResponse{}, nil
		},
		stop: func() (*CoreInfoResponse, error) {
			stops++
			running = ""
			return &CoreInfoResponse{}, nil
		},
	}
	ticks := make(chan time.Time, len(script))
	outcomes := make(chan bool, 1)
	go func() {
		_, rescheduled := refreshLoop(ctx, ConfigResult{Config: first, RefreshInterval: 1, ClientOptions: config.DefaultClientOptions()}, "", server.URL, &StandaloneOptions{}, ticks, core)
		outcomes <- rescheduled
	}()
	for range script {
		ticks <- time.Now()
	}
	close(ticks)
	select {
	case rescheduled := <-outcomes:
		require.False(t, rescheduled, "an interval that did not change must not end the refresher")
	case <-time.After(time.Minute):
		t.Fatal("the refresher did not get through its ticks")
	}
	require.Equal(t, []string{"changed", "dead", "changed", "first"}, starts)
	require.Equal(t, 3, stops)
	require.Equal(t, "first", running)
	require.Equal(t, int32(len(script)), fetches.Load())

	// A profile that names no interval is never fetched again.
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		updateConfigInterval(ctx, ConfigResult{ClientOptions: config.DefaultClientOptions()}, "", server.URL, &StandaloneOptions{})
	}()
	select {
	case <-returned:
	case <-time.After(time.Minute):
		t.Fatal("a profile without a refresh interval must not be waited on")
	}
	require.Equal(t, int32(len(script)), fetches.Load())
}

// The interval is the server's to change. A profile that names another one
// ends the loop that waited for the old — after applying what else it changed
// — and hands the new one back for the caller to wait for.
func TestRefreshLoopEndsWhenTheIntervalChanges(t *testing.T) {
	ctx := libbox.BaseContext(nil)
	profile := func(tag string) string {
		return `{"outbounds":[{"type":"vless","tag":"` + tag + `","server":"127.0.0.1","server_port":1,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"},{"type":"direct","tag":"direct"}]}`
	}
	first, _, err := BuildStandaloneConfig(ctx, Profile{Content: profile("first")}, config.DefaultClientOptions(), &StandaloneOptions{})
	require.NoError(t, err)

	// The first answer changes the profile and the interval; the second keeps
	// the profile and drops the interval.
	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch int(fetches.Add(1)) {
		case 1:
			w.Header().Set("profile-update-interval", "2")
			_, _ = w.Write([]byte(profile("changed")))
		default:
			_, _ = w.Write([]byte(profile("changed")))
		}
	}))
	t.Cleanup(server.Close)

	var starts, stops atomic.Int32
	core := coreControl{
		start: func(_ context.Context, built string, _ *StandaloneOptions) (*CoreInfoResponse, error) {
			if strings.Contains(built, `"tag":"first"`) {
				return nil, errors.New("the old profile must not be started again")
			}
			starts.Add(1)
			return &CoreInfoResponse{}, nil
		},
		stop: func() (*CoreInfoResponse, error) {
			stops.Add(1)
			return &CoreInfoResponse{}, nil
		},
	}
	type outcome struct {
		current     ConfigResult
		rescheduled bool
	}
	outcomes := make(chan outcome, 1)
	wait := func(current ConfigResult, ticks chan time.Time) outcome {
		t.Helper()
		go func() {
			next, rescheduled := refreshLoop(ctx, current, "", server.URL, &StandaloneOptions{}, ticks, core)
			outcomes <- outcome{next, rescheduled}
		}()
		ticks <- time.Now()
		select {
		case got := <-outcomes:
			return got
		case <-time.After(time.Minute):
			t.Fatal("the refresher did not end for the new interval")
			return outcome{}
		}
	}

	ticks := make(chan time.Time, 2)
	got := wait(ConfigResult{Config: first, RefreshInterval: 1, ClientOptions: config.DefaultClientOptions()}, ticks)
	require.True(t, got.rescheduled)
	require.Equal(t, 2, got.current.RefreshInterval)
	require.Contains(t, got.current.Config, `"tag":"changed"`, "the change is applied before the loop ends")
	require.Equal(t, int32(1), starts.Load())
	require.Equal(t, int32(1), stops.Load())

	// On the new interval, the server drops it: the loop ends once more, with
	// the profile as it was — and updateConfigInterval has nothing to wait for.
	got = wait(got.current, ticks)
	require.True(t, got.rescheduled)
	require.Equal(t, 0, got.current.RefreshInterval)
	require.Equal(t, int32(1), starts.Load(), "an unchanged profile is not a restart")
	require.Equal(t, int32(1), stops.Load())
}

// When neither the refreshed config nor the previous one starts, nothing runs
// — and the refresher stays for the next tick, which is a chance to get the
// proxy back. Returning there would leave the process up for good with no
// proxy behind it. The port is taken for the first two ticks — four starts —
// and free on the third.
func TestRefreshLoopKeepsTryingWhenNothingStarts(t *testing.T) {
	ctx := libbox.BaseContext(nil)
	profile := func(tag string) string {
		return `{"outbounds":[{"type":"vless","tag":"` + tag + `","server":"127.0.0.1","server_port":1,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65"},{"type":"direct","tag":"direct"}]}`
	}
	current, _, err := BuildStandaloneConfig(ctx, Profile{Content: profile("current")}, config.DefaultClientOptions(), &StandaloneOptions{})
	require.NoError(t, err)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(profile("next")))
	}))
	t.Cleanup(server.Close)
	// Which profile a built config came from: by its leaf's tag.
	leafOf := func(built string) string {
		for _, tag := range []string{"current", "next"} {
			if strings.Contains(built, `"tag":"`+tag+`"`) {
				return tag
			}
		}
		return "?"
	}

	var starts []string
	core := coreControl{
		start: func(_ context.Context, built string, _ *StandaloneOptions) (*CoreInfoResponse, error) {
			starts = append(starts, leafOf(built))
			if len(starts) <= 4 {
				return nil, errors.New("initialize inbound/mixed[mixed-in]: listen tcp 127.0.0.1:12334: bind: address already in use")
			}
			return &CoreInfoResponse{}, nil
		},
		stop: func() (*CoreInfoResponse, error) { return &CoreInfoResponse{}, nil },
	}
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() {
		defer close(done)
		refreshLoop(ctx, ConfigResult{Config: current, ClientOptions: config.DefaultClientOptions()}, "", server.URL, &StandaloneOptions{}, ticks, core)
	}()
	for i := 0; i < 3; i++ {
		ticks <- time.Now()
	}
	close(ticks)
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("the refresher did not get through its ticks")
	}
	require.Equal(t, []string{"next", "current", "next", "current", "next"}, starts)
}

// The helpers are exported, and none of them makes options compulsory: none
// means the defaults — forgiving with what this build does not know, and the
// default client settings — not a panic.
func TestStandaloneHelpersTakeNoOptions(t *testing.T) {
	ctx := libbox.BaseContext(nil)
	path := filepath.Join(t.TempDir(), "profile.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"outbounds":[
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,"uuid":"387c6b84-2e30-4b67-83c9-aa5692550e65","future_option":1},
		{"type":"direct","tag":"direct"}]}`), 0o644))

	profile, err := ReadProfile(ctx, path, nil)
	require.NoError(t, err)
	require.Contains(t, profile.Content, "future_option")

	built, notes, err := BuildStandaloneConfig(ctx, profile, nil, nil)
	require.NoError(t, err)
	require.Empty(t, notes)
	require.Contains(t, built, `"tag":"a"`, "no Strict means lenient: the unknown key must not cost the leaf")
	require.NotContains(t, built, "future_option")

	result, err := LoadStandaloneConfig(ctx, path, "", nil, nil)
	require.NoError(t, err)
	require.Contains(t, result.Config, `"tag":"a"`)
	require.Equal(t, *config.DefaultClientOptions(), *result.ClientOptions)
}
