package hcore

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ne-tort/pathology-core/v2/config"
)

// standalone.go — the client without a UI: `PathologyCli run` (start a
// profile as a local proxy) and `PathologyCli build` (print the config run
// would start). A profile is a file or a subscription URL.
//
// The app shows a half-imported profile and lets the user pick what to do with
// it; the CLI has no one to ask, so by default it repairs what can be repaired
// and says what it changed, and one bad object costs that object, not the
// connection. StandaloneOptions.Strict turns every repair off.

// StandaloneOptions configures `run` and `build`.
type StandaloneOptions struct {
	// RemoteTLS is the certificate policy for an https profile URL: "auto"
	// (the default), "insecure" or "verify" — see FetchRemoteConfig.
	RemoteTLS string
	// Strict turns the repairs off: a key this build does not know fails the
	// profile, and a reference the engine only rejects at start fails the start.
	Strict bool
	// IPv6Nodes keeps the subscription's IPv6 leaves even when the
	// subscription does not advertise them (Profile-IPv6).
	IPv6Nodes bool
	// Select pins the profile's selector to the member with this tag — the
	// node in use is then that one instead of the profile's default, as
	// picking a node in the app does.
	Select string
	// APIPort is the local port the core's gRPC server listens on. The desktop
	// app holds DefaultStandaloneAPIPort while it runs.
	APIPort uint16
}

// DefaultStandaloneAPIPort is the local API port of the standalone client.
const DefaultStandaloneAPIPort = 17078

// orDefault is what a helper that takes options makes of none.
func (opts *StandaloneOptions) orDefault() *StandaloneOptions {
	if opts == nil {
		return &StandaloneOptions{}
	}
	return opts
}

const (
	remoteFetchTimeout  = 30 * time.Second
	maxRemoteConfigSize = 32 << 20
	remoteUserAgent     = "Pathology/4.0.0(" + runtime.GOOS + ") like ClashMeta v2ray sing-box"

	// maxStartRepairs bounds how many objects one start may lose before the
	// error is returned as is.
	maxStartRepairs = 8

	// The refresh interval a subscription names is the server's to choose and
	// the client's to survive: it is kept between an hour and a year. A value
	// beyond the range is kept to the nearer end — a wait that overflows would
	// panic the process instead.
	minRefreshInterval = 1
	maxRefreshInterval = 24 * 365
)

// refreshEvery is how long to wait between fetches of a subscription that
// names `hours`.
func refreshEvery(hours int) time.Duration {
	switch {
	case hours < minRefreshInterval:
		hours = minRefreshInterval
	case hours > maxRefreshInterval:
		hours = maxRefreshInterval
	}
	return time.Duration(hours) * time.Hour
}

// RunStandalone runs a profile — a file or a subscription URL — as a local
// proxy until the process is interrupted. A subscription that names an
// interval is fetched again on it.
func RunStandalone(ctx context.Context, clientSettingPath string, configPath string, defaultConfig config.ClientOptions, opts *StandaloneOptions) error {
	if opts == nil {
		opts = &StandaloneOptions{}
	}
	// From here to the exit the core's own prints — the parser reports what it
	// dropped on stdout — go to stderr, and stdout carries only what this
	// command says. The swap is made once, before any goroutine of the core
	// exists: swapped around a call, it would be a write to os.Stdout under
	// the feet of every goroutine that prints.
	out := os.Stdout
	os.Stdout = os.Stderr
	fmt.Fprintln(out, "Running in standalone mode")
	if err := SetupStandalone(opts); err != nil {
		return err
	}
	current, err := LoadStandaloneConfig(ctx, configPath, clientSettingPath, &defaultConfig, opts)
	if err != nil {
		return err
	}
	if _, err := startRepaired(ctx, current.Config, opts); err != nil {
		return err
	}
	if listeners := proxyListeners(current.Config); listeners != "" {
		fmt.Fprintln(out, "Proxy listening:", listeners)
	}
	if node := selectorDefault(current.Config); node != "" {
		fmt.Fprintln(out, "Node in use:", node)
	}
	if current.RefreshInterval > 0 {
		fmt.Fprintf(out, "Subscription refresh interval: %d h\n", current.RefreshInterval)
	}
	go updateConfigInterval(ctx, current, clientSettingPath, configPath, opts)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	fmt.Fprintln(out, "Waiting for CTRL+C to stop")
	<-sigChan
	fmt.Fprintln(out, "CTRL+C received --> stopping")
	_, err = Stop()

	return err
}

// QuietStdout runs fn with the parser's chatter — it reports on stdout — sent
// to stderr, so stdout carries only what the command itself says. It is for
// the commands that only read a profile (build, parse); `run` swaps stdout
// once, before the core starts (see RunStandalone).
func QuietStdout(fn func() error) error {
	stdout := os.Stdout
	os.Stdout = os.Stderr
	err := fn()
	os.Stdout = stdout
	return err
}

// ConfigResult is a built config with what it was built from.
type ConfigResult struct {
	Config string
	// RefreshInterval is the subscription's `profile-update-interval`, in
	// hours; 0 when there is none.
	RefreshInterval int
	ClientOptions   *config.ClientOptions
	// content is the profile as it was read.
	content string
}

// SetupStandalone initialises the core for a standalone run: the app's Setup
// on StandaloneOptions.APIPort.
func SetupStandalone(opts *StandaloneOptions) error {
	var port uint16 = DefaultStandaloneAPIPort
	if opts != nil && opts.APIPort != 0 {
		port = opts.APIPort
	}
	err := Setup(&SetupRequest{
		BasePath:          "./tmp",
		WorkingDir:        "./",
		TempDir:           "./tmp",
		FlutterStatusPort: 0,
		Debug:             false,
		Mode:              SetupMode_GRPC_NORMAL_INSECURE,
		Listen:            fmt.Sprintf("127.0.0.1:%d", port),
	}, nil)
	if err != nil {
		if strings.Contains(err.Error(), "already in use") {
			appPorts := config.DefaultClientOptions().InboundOptions
			return fmt.Errorf("local API port %d is taken (the Pathology app holds %d, %d and %d while it runs): pass --api-port, --in-proxy-port and --direct-port with free ports", port, DefaultStandaloneAPIPort, appPorts.MixedPort, appPorts.DirectPort)
		}
		return fmt.Errorf("failed to set up the core: %w", err)
	}
	return nil
}

// LoadStandaloneConfig reads a profile and builds the config `run` would
// start. The repairs' notes go to stderr: `build` keeps stdout for the config.
func LoadStandaloneConfig(ctx context.Context, ref string, clientSettingPath string, defaultConfig *config.ClientOptions, opts *StandaloneOptions) (ConfigResult, error) {
	opts = opts.orDefault()
	profile, err := ReadProfile(ctx, ref, opts)
	if err != nil {
		return ConfigResult{}, err
	}
	clientconfig := config.DefaultClientOptions()
	if defaultConfig != nil {
		clientconfig = defaultConfig
	}
	if clientSettingPath != "" {
		clientconfig, err = ReadClientOptionsAt(clientSettingPath)
		if err != nil {
			return ConfigResult{}, err
		}
	}
	// Only an explicit `Profile-IPv6: true` makes the client keep IPv6 leaves.
	if opts.IPv6Nodes || (IsRemoteProfile(ref) && profile.ProfileIPv6) {
		clientconfig.SubscriptionIPv6 = true
	} else if IsRemoteProfile(ref) {
		clientconfig.SubscriptionIPv6 = false
	}
	built, notes, err := BuildStandaloneConfig(ctx, profile, clientconfig, opts)
	for _, note := range notes {
		fmt.Fprintf(os.Stderr, "[standalone] repaired: %s\n", note)
	}
	if err != nil {
		return ConfigResult{}, err
	}
	if opts.Select != "" {
		if built, err = pinSelectorDefault(built, opts.Select); err != nil {
			return ConfigResult{}, err
		}
	}
	return ConfigResult{Config: built, RefreshInterval: profile.RefreshInterval, ClientOptions: clientconfig, content: profile.Content}, nil
}

// pinSelectorDefault points the selector's default at the member named by
// tag. The config is returned as it was when the default is already there.
func pinSelectorDefault(built string, tag string) (string, error) {
	root, err := configMap([]byte(built))
	if err != nil {
		return "", fmt.Errorf("built config is not JSON: %w", err)
	}
	list, _ := root["outbounds"].([]interface{})
	for _, item := range list {
		m, ok := item.(map[string]interface{})
		if !ok || m["tag"] != config.OutboundSelectTag || m["type"] != "selector" {
			continue
		}
		members, _ := m["outbounds"].([]interface{})
		names := make([]string, 0, len(members))
		for _, ref := range members {
			names = append(names, fmt.Sprint(ref))
		}
		if !slices.Contains(names, tag) {
			return "", fmt.Errorf("--select %q is not one of this profile's nodes (they are: %s)", tag, strings.Join(names, ", "))
		}
		if m["default"] == tag {
			return built, nil
		}
		m["default"] = tag
		pinned, err := json.Marshal(root)
		if err != nil {
			return "", fmt.Errorf("failed to convert config to JSON: %w", err)
		}
		return string(pinned), nil
	}
	return "", fmt.Errorf("--select %q: this profile has no selector to choose in", tag)
}

// selectorDefault names the node a built config selects by default, or "".
func selectorDefault(built string) string {
	root, err := configMap([]byte(built))
	if err != nil {
		return ""
	}
	list, _ := root["outbounds"].([]interface{})
	for _, item := range list {
		if m, ok := item.(map[string]interface{}); ok && m["tag"] == config.OutboundSelectTag {
			def, _ := m["default"].(string)
			return def
		}
	}
	return ""
}

// BuildStandaloneConfig turns a profile into the config `run` starts: the
// parse and build the app does, then — unless Strict — the repairs the CLI
// needs. A key this build does not know (a newer server's option, a
// control-plane marker) is dropped instead of failing the profile
// (config.ReadOptions.Lenient), and references the engine only rejects at
// start — a detour, a group member, a route rule naming nothing — are
// repaired (config.ScrubBuiltReferences). The notes name every repair of
// the second kind; the parser reports the first kind itself.
func BuildStandaloneConfig(ctx context.Context, profile Profile, hopts *config.ClientOptions, opts *StandaloneOptions) (string, []string, error) {
	opts = opts.orDefault()
	if hopts == nil {
		hopts = config.DefaultClientOptions()
	}
	options, err := config.ParseBuildConfig(ctx, hopts, &config.ReadOptions{Content: profile.Content, Lenient: !opts.Strict})
	if err != nil {
		return "", nil, fmt.Errorf("failed to parse config content: %w", err)
	}
	options.Log.Output = ""
	// Clash API is not included in client builds (no with_clash_api).
	built, err := options.MarshalJSONContext(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("failed to convert config to JSON: %w", err)
	}
	if opts.Strict {
		return string(built), nil, nil
	}
	root, err := configMap(built)
	if err != nil {
		return "", nil, fmt.Errorf("failed to convert config to JSON: %w", err)
	}
	notes := config.ScrubBuiltReferences(root)
	if len(notes) == 0 {
		return string(built), nil, nil
	}
	repaired, err := json.Marshal(root)
	if err != nil {
		return "", nil, fmt.Errorf("failed to convert config to JSON: %w", err)
	}
	return string(repaired), notes, nil
}

// startRepaired starts a built config. When the engine blames one object for
// the failure — a server that is down, credentials it rejects — that object
// is removed, whatever referenced it is repaired, and the start is retried:
// one dead node costs that node, not the connection. box.New resolves few
// references, so the scrub runs before the first start as well. An error that
// is the user's to fix (a port in use) is returned with a hint; in Strict
// mode every error is returned as is.
func startRepaired(ctx context.Context, built string, opts *StandaloneOptions) (*CoreInfoResponse, error) {
	return startRepairedWith(ctx, built, opts, func(ctx context.Context, content string) (*CoreInfoResponse, error) {
		return StartService(ctx, &StartRequest{
			ConfigContent:          content,
			EnableOldCommandServer: false,
			DelayStart:             false,
			EnableRawConfig:        true,
		})
	})
}

// startRepairedWith is startRepaired on a start of the caller's choosing.
func startRepairedWith(ctx context.Context, built string, opts *StandaloneOptions, start func(ctx context.Context, content string) (*CoreInfoResponse, error)) (*CoreInfoResponse, error) {
	opts = opts.orDefault()
	root, err := configMap([]byte(built))
	if err != nil {
		return nil, fmt.Errorf("built config is not JSON: %w", err)
	}
	if !opts.Strict {
		reportScrub(config.ScrubBuiltReferences(root))
	}
	for removed := 0; ; removed++ {
		content, err := json.Marshal(root)
		if err != nil {
			return nil, fmt.Errorf("failed to convert config to JSON: %w", err)
		}
		response, err := start(ctx, string(content))
		if err == nil {
			return response, nil
		}
		if hint := startFailureHint(err); hint != "" {
			return nil, fmt.Errorf("%w\n%s", err, hint)
		}
		if opts.Strict || removed >= maxStartRepairs {
			return nil, err
		}
		if isCacheFileFailure(err) && disableCacheFile(root) {
			fmt.Fprintln(os.Stderr, "[standalone] the cache file (--cache-file) could not be opened — another Pathology instance on this directory holds it, or it is not writable; starting without it")
			continue
		}
		failed, ok := config.StartFailureObject(err)
		if !ok {
			return nil, err
		}
		if failed.Kind == "server" && config.DNSServerCount(root) <= 1 {
			// With no server left the engine falls back to the system
			// resolver, outside the tunnel.
			return nil, fmt.Errorf("%w\nhint: that was the last dns server — what would be left would resolve through the system resolver, outside the tunnel; fix the dns block and try again (--strict shows every start error as it is)", err)
		}
		hadProxy := config.HasProxyPath(root)
		if !config.PruneConfigObject(root, failed) {
			return nil, err
		}
		fmt.Fprintf(os.Stderr, "[standalone] removed after a failed start: %s\n", failed.Describe())
		reportScrub(config.ScrubBuiltReferences(root))
		// That must not cost the last proxy outbound: what would be left is a
		// proxy that sends everything out directly, which is not what `run`
		// was asked for.
		if hadProxy && !config.HasProxyPath(root) {
			return nil, fmt.Errorf("%w\nhint: that was the last proxy outbound — what is left would send everything out directly; fix the nodes and try again (--strict shows every start error as it is)", err)
		}
	}
}

// isCacheFileFailure reports whether err is the engine failing on its cache
// file: "initialize cache-file: timeout" when another process holds it. The
// stage and the colon keep an object the user tagged "cache-file" out.
func isCacheFileFailure(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "cache-file:")
}

// disableCacheFile turns experimental.cache_file off in a built config and
// reports whether that changed it. Off is said with a block that says so:
// with no block at all the engine keeps its own default — on, cache.db —
// whenever a platform log writer is present, as it is under the standalone
// service. The standalone client asks for no cache file unless
// `run --cache-file` is passed: it remembers the selected node, which nothing
// in the standalone client changes, and it is a file that only one process on
// a directory may hold — the desktop app's, or a second instance's.
func disableCacheFile(root map[string]interface{}) bool {
	experimental, _ := root["experimental"].(map[string]interface{})
	if experimental == nil {
		experimental = map[string]interface{}{}
		root["experimental"] = experimental
	}
	if cache, _ := experimental["cache_file"].(map[string]interface{}); cache != nil {
		if enabled, _ := cache["enabled"].(bool); !enabled {
			return false
		}
	}
	experimental["cache_file"] = map[string]interface{}{"enabled": false}
	return true
}

// listenPortRe reads the listener an engine listen error names: its type and
// port ("listen tcp 127.0.0.1:12334: bind: …" after "inbound/mixed[mixed-in]: ").
var listenPortRe = regexp.MustCompile(`inbound/([a-z0-9_-]+)\[[^\]]*\]: listen (?:tcp|udp) [^ ]*:(\d+): `)

// listenerFlag is the flag that moves a listener of that type.
func listenerFlag(inboundType string) string {
	switch inboundType {
	case "mixed", "socks", "http":
		return "--in-proxy-port"
	case "direct":
		return "--direct-port"
	case "tproxy":
		return "--tproxy-port"
	case "redirect":
		return "--redirect-port"
	}
	return ""
}

// startFailureHint names the port and the flag for a listener that could not
// bind — the error that is the user's to fix — or "" when it is not one. The
// desktop app holds every default port while it runs.
func startFailureHint(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "listen ") {
		return ""
	}
	busy := false
	for _, wording := range []string{
		"address already in use",
		"only one usage of each socket address",
		// Windows: the port is held exclusively, or is in an excluded range.
		"an attempt was made to access a socket in a way forbidden by its access permissions",
	} {
		busy = busy || strings.Contains(msg, wording)
	}
	if !busy {
		return ""
	}
	port, flag := "", ""
	if m := listenPortRe.FindStringSubmatch(msg); m != nil {
		port, flag = m[2], listenerFlag(m[1])
	}
	const flags = "(listeners: --in-proxy-port, --direct-port, --tproxy-port, --redirect-port; the local API: --api-port)"
	if port == "" {
		return "hint: that port is taken — by the running Pathology app, or another instance; pass the port flags with free ports " + flags
	}
	if flag == "" {
		return fmt.Sprintf("hint: port %s is taken — by the running Pathology app, or another instance; pass its flag with a free port %s", port, flags)
	}
	return fmt.Sprintf("hint: port %s is taken — by the running Pathology app, or another instance; pass %s with a free port %s", port, flag, flags)
}

func reportScrub(notes []string) {
	for _, note := range notes {
		fmt.Fprintf(os.Stderr, "[standalone] repaired: %s\n", note)
	}
}

// proxyListeners summarises what a built config listens on, for the user.
func proxyListeners(built string) string {
	root, err := configMap([]byte(built))
	if err != nil {
		return ""
	}
	inbounds, _ := root["inbounds"].([]interface{})
	var parts []string
	seen := map[string]bool{}
	for _, item := range inbounds {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		typ, _ := m["type"].(string)
		port := ""
		if number, ok := m["listen_port"].(json.Number); ok {
			port = number.String()
		}
		key := typ + ":" + port
		if seen[key] {
			continue
		}
		seen[key] = true
		address, _ := m["listen"].(string)
		switch typ {
		case "mixed":
			parts = append(parts, fmt.Sprintf("socks5://%s (HTTP proxy on the same port)", listenerAddress(address, port)))
		case "socks":
			parts = append(parts, "socks5://"+listenerAddress(address, port))
		case "http":
			parts = append(parts, "http://"+listenerAddress(address, port))
		case "tun":
			parts = append(parts, "tun")
		default:
			if port == "" {
				parts = append(parts, typ)
			} else {
				parts = append(parts, typ+" "+port)
			}
		}
	}
	return strings.Join(parts, ", ")
}

func listenerAddress(listen, port string) string {
	if strings.Contains(listen, ":") && !strings.HasPrefix(listen, "[") {
		listen = "[" + listen + "]"
	}
	return listen + ":" + port
}

// updateConfigInterval refetches the subscription on its interval and
// restarts with what changed. A fetch that fails, or a refreshed config that
// does not start, leaves the running config in place. A refreshed profile may
// name another interval: it is waited for from then on.
func updateConfigInterval(ctx context.Context, current ConfigResult, clientSettingPath string, configPath string, opts *StandaloneOptions) {
	for current.RefreshInterval > 0 {
		ticker := time.NewTicker(refreshEvery(current.RefreshInterval))
		next, rescheduled := refreshLoop(ctx, current, clientSettingPath, configPath, opts, ticker.C, standaloneCore)
		ticker.Stop()
		if !rescheduled {
			return
		}
		current = next
	}
}

// coreControl is what the refresher does to the running core.
type coreControl struct {
	start func(ctx context.Context, built string, opts *StandaloneOptions) (*CoreInfoResponse, error)
	stop  func() (*CoreInfoResponse, error)
}

var standaloneCore = coreControl{start: startRepaired, stop: Stop}

// refreshLoop is updateConfigInterval's body on a tick source. It returns
// when ticks closes, or when the profile names another refresh interval than
// the one the ticks come on — with what was last read, for the caller to wait
// for.
func refreshLoop(ctx context.Context, current ConfigResult, clientSettingPath string, configPath string, opts *StandaloneOptions, ticks <-chan time.Time, core coreControl) (ConfigResult, bool) {
	interval := current.RefreshInterval
	for range ticks {
		next, err := LoadStandaloneConfig(ctx, configPath, clientSettingPath, current.ClientOptions, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[standalone] subscription refresh failed, the running config stays: %v\n", err)
			continue
		}
		// Nothing to restart for when the profile came back as it was, or
		// when what it builds is what already runs.
		if next.content != current.content && next.Config != current.Config {
			core.stop()
			if _, err := core.start(ctx, next.Config, opts); err != nil {
				fmt.Fprintf(os.Stderr, "[standalone] the refreshed config does not start, restarting the previous one: %v\n", err)
				if _, oldErr := core.start(ctx, current.Config, opts); oldErr != nil {
					// Nothing runs now. The next tick is a chance to get the
					// proxy back; returning would leave the process up for
					// good with no proxy behind it.
					fmt.Fprintf(os.Stderr, "[standalone] the previous config does not start either, the proxy is down until a refresh starts one: %v\n", oldErr)
				}
			} else {
				current = next
			}
		} else {
			current = next
		}
		if current.RefreshInterval != interval {
			return current, true
		}
	}
	return current, false
}

func ReadClientOptionsAt(path string) (*config.ClientOptions, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var options config.ClientOptions
	err = json.Unmarshal(content, &options)
	if err != nil {
		return nil, fmt.Errorf("client settings %s: %w", path, err)
	}
	return &options, nil
}

// Profile is a profile as the user named it, read from a file or a URL.
type Profile struct {
	Content         string
	RefreshInterval int
	// ProfileIPv6 is the subscription's explicit `Profile-IPv6: true`.
	ProfileIPv6 bool
}

// IsRemoteProfile reports whether ref names a URL rather than a file.
func IsRemoteProfile(ref string) bool {
	ref = strings.TrimSpace(ref)
	return strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://")
}

// ReadProfile reads a profile from a file, or downloads it from a URL.
func ReadProfile(ctx context.Context, ref string, opts *StandaloneOptions) (Profile, error) {
	opts = opts.orDefault()
	if !IsRemoteProfile(ref) {
		data, err := os.ReadFile(ref)
		if err != nil {
			return Profile{}, fmt.Errorf("failed to read config file: %w", err)
		}
		return Profile{Content: string(data)}, nil
	}
	remote, err := FetchRemoteConfig(ctx, ref, opts.RemoteTLS)
	if err != nil {
		return Profile{}, err
	}
	if remote.InsecureTLS {
		fmt.Fprintf(os.Stderr, "[standalone] %s: server certificate not verified (--tls verify to insist on one)\n", RedactProfileURL(ref))
	}
	return Profile{Content: remote.Content, RefreshInterval: remote.RefreshInterval, ProfileIPv6: remote.ProfileIPv6}, nil
}

// RemoteConfig is a profile fetched from a URL.
type RemoteConfig struct {
	Content         string
	RefreshInterval int
	ProfileIPv6     bool
	// InsecureTLS reports that the server certificate was not verified.
	InsecureTLS bool
}

// FetchRemoteConfig downloads a profile from a subscription URL.
//
// The TLS policy: "verify" checks the certificate against the system roots;
// "insecure" accepts any; "auto" (the default) does what the app does — the
// control plane serves its subscription (`…/v1/sub/<token>`) with a
// self-signed certificate by design, so that URL is fetched without
// verification and every other URL is verified. A certificate that fails
// verification names the flag that would accept it.
//
// 404 and 403 mean there is no subscription behind the link; 409 and 503 mean
// the server is not handing it out right now.
func FetchRemoteConfig(ctx context.Context, ref string, tlsPolicy string) (RemoteConfig, error) {
	tlsConfig, err := remoteTLSConfig(ref, tlsPolicy)
	if err != nil {
		return RemoteConfig{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, remoteFetchTimeout)
	defer cancel()
	shown := RedactProfileURL(ref)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ref, nil)
	if err != nil {
		return RemoteConfig{}, fmt.Errorf("invalid subscription URL: %s: %v", shown, httpErrorCause(err))
	}
	req.Header.Set("User-Agent", remoteUserAgent)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}

	resp, err := client.Do(req)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if tlsConfig == nil && errors.As(err, &certErr) {
			return RemoteConfig{}, fmt.Errorf("fetch %s: the server certificate is not trusted (%v); a self-signed server needs --tls insecure", shown, certErr.Err)
		}
		if isTimeout(err) {
			return RemoteConfig{}, fmt.Errorf("fetch %s: no answer within %s", shown, remoteFetchTimeout)
		}
		return RemoteConfig{}, fmt.Errorf("fetch %s: %v", shown, httpErrorCause(err))
	}
	defer resp.Body.Close()

	result := RemoteConfig{InsecureTLS: tlsConfig != nil && tlsConfig.InsecureSkipVerify}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return RemoteConfig{}, fmt.Errorf("fetch %s: %s", shown, httpStatusMessage(resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteConfigSize+1))
	if err != nil {
		return RemoteConfig{}, fmt.Errorf("fetch %s: reading the profile: %v", shown, httpErrorCause(err))
	}
	if len(body) > maxRemoteConfigSize {
		return RemoteConfig{}, fmt.Errorf("fetch %s: the profile is larger than %d MB", shown, maxRemoteConfigSize>>20)
	}
	result.Content = string(body)
	result.RefreshInterval, _ = extractRefreshInterval(resp.Header, result.Content)
	result.ProfileIPv6 = parseHeaderBool(resp.Header.Get("Profile-IPv6"))
	return result, nil
}

func remoteTLSConfig(ref string, policy string) (*tls.Config, error) {
	switch policy {
	case "", "auto":
		if isControlPlaneSubscriptionURL(ref) {
			return &tls.Config{InsecureSkipVerify: true}, nil //nolint:gosec
		}
		return nil, nil
	case "insecure":
		return &tls.Config{InsecureSkipVerify: true}, nil //nolint:gosec
	case "verify":
		return nil, nil
	}
	return nil, fmt.Errorf("unknown --tls policy %q (auto, insecure or verify)", policy)
}

// isControlPlaneSubscriptionURL reports whether ref is the control plane's
// subscription endpoint, the same test the app makes (uri.path.contains
// '/v1/sub/'); an anti-probe path may sit in front of it.
func isControlPlaneSubscriptionURL(ref string) bool {
	u, err := url.Parse(strings.TrimSpace(ref))
	return err == nil && strings.Contains(u.Path, "/v1/sub/")
}

// RedactProfileURL hides a subscription token — the URL is echoed in errors.
func RedactProfileURL(ref string) string {
	u, err := url.Parse(strings.TrimSpace(ref))
	if err != nil {
		return "<subscription url>"
	}
	u.User = nil
	u.Fragment, u.RawFragment = "", ""
	const marker = "/v1/sub/"
	i := strings.Index(u.Path, marker)
	if i < 0 {
		// Any other host takes the token in the query: only that there is one
		// is shown.
		if u.RawQuery == "" && !u.ForceQuery {
			return u.String()
		}
		u.RawQuery, u.ForceQuery = "", false
		return u.String() + "?…"
	}
	// "…" is not a URL character: a serialized URL would show it percent-encoded.
	shown := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path[:i+len(marker)]}
	return shown.String() + "…"
}

func httpStatusMessage(code int) string {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Sprintf("access denied (HTTP %d): the link is not valid for this user", code)
	case http.StatusNotFound:
		return "not found (HTTP 404): the link is wrong or the subscription was revoked"
	case http.StatusConflict, http.StatusServiceUnavailable:
		return fmt.Sprintf("the server is not handing out the subscription right now (HTTP %d); try again later", code)
	}
	if code >= 500 {
		return fmt.Sprintf("server error (HTTP %d)", code)
	}
	return fmt.Sprintf("unexpected HTTP status %d", code)
}

func isTimeout(err error) bool {
	var netErr interface{ Timeout() bool }
	return errors.As(err, &netErr) && netErr.Timeout()
}

// httpErrorCause is what a net/http error says without the URL it repeats.
// net/http reports the URL in its own spelling — the request's, which need not
// be the one that was typed — so the token is left out by unwrapping, not by
// searching for the URL as it was passed.
func httpErrorCause(err error) error {
	var urlErr *url.Error
	for errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	return err
}

func parseHeaderBool(value string) bool {
	parsed, err := strconv.ParseBool(strings.TrimSpace(value))
	return err == nil && parsed
}

// configMap decodes a built config for repair; numbers stay as written.
func configMap(raw []byte) (map[string]interface{}, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var root map[string]interface{}
	if err := decoder.Decode(&root); err != nil {
		return nil, err
	}
	return root, nil
}

func extractRefreshInterval(header http.Header, bodyStr string) (int, error) {
	refreshIntervalStr := header.Get("profile-update-interval")
	if refreshIntervalStr != "" {
		refreshInterval, err := strconv.Atoi(refreshIntervalStr)
		if err != nil {
			return 0, fmt.Errorf("failed to parse refresh interval from header: %w", err)
		}
		return refreshInterval, nil
	}

	lines := strings.Split(bodyStr, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "//profile-update-interval:") || strings.HasPrefix(line, "#profile-update-interval:") {
			parts := strings.SplitN(line, ":", 2)
			str := strings.TrimSpace(parts[1])
			refreshInterval, err := strconv.Atoi(str)
			if err != nil {
				return 0, fmt.Errorf("failed to parse refresh interval from body: %w", err)
			}
			return refreshInterval, nil
		}
	}
	return 0, nil
}
