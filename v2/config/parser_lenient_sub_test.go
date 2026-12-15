package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// labSubscriptionJSON mirrors what the subserver renders for a user with every
// protocol enabled: one leaf per protocol, a failover wrapper over two of them,
// a punnel provider detoured through a third, the l3router underlay with its
// endpoint beside a wireguard endpoint, and the x-controlplane-user marker.
// Every value is a fixture.
const labSubscriptionJSON = `{"endpoints":[
	{"type":"wireguard","tag":"wg-hub-client-ipv4","address":["10.8.0.2"],"private_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","mtu":1280,"subnet":"10.8.0.0/24","use_exit_node":true,
	 "peers":[{"address":"127.0.0.1","port":51820,"public_key":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=","persistent_keepalive_interval":25}]},
	{"type":"l3router","tag":"l3router","address":"10.200.0.2","detour":"l3router-underlay","fragment_policy":"allow","password":"pw-l3","subnet":"10.200.0.0/24","underlay_mode":"stream","user":"alice"}],
"outbounds":[
	{"type":"vless","tag":"in-vless-vision-client-ipv4","server":"127.0.0.1","server_port":18543,"uuid":"` + lenientUUID + `","flow":"xray","tls":{"enabled":true,"fragment":false,"fragment_fallback_delay":"250ms","record_fragment":true,"insecure":true,"server_name":"lab.example.com","utls":{"enabled":true,"fingerprint":"chrome"}}},
	{"type":"vless","tag":"in-vless-vision-udp-client-ipv4","server":"127.0.0.1","server_port":18543,"uuid":"` + lenientUUID + `","flow":"xray","tls":{"enabled":true,"fragment":false,"fragment_fallback_delay":"250ms","record_fragment":true,"insecure":true,"server_name":"lab.example.com","utls":{"enabled":true,"fingerprint":"chrome"}}},
	{"type":"vless","tag":"in-reality-vision-client-ipv4","server":"127.0.0.1","server_port":18543,"uuid":"` + lenientUUID + `","flow":"xray","tls":{"enabled":true,"server_name":"lab.example.com","reality":{"enabled":true,"public_key":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8","short_id":"0123456789abcdef"},"utls":{"enabled":true,"fingerprint":"chrome"}}},
	{"type":"vless","tag":"in-ws-client-ipv4","server":"127.0.0.1","server_port":18543,"uuid":"` + lenientUUID + `","tls":{"enabled":true,"insecure":true,"server_name":"lab.example.com","utls":{"enabled":true,"fingerprint":"chrome"}},"transport":{"type":"ws","path":"/ws","headers":{"Host":"lab.example.com"}}},
	{"type":"vmess","tag":"in-vmess-client-ipv4","server":"127.0.0.1","server_port":18543,"uuid":"` + lenientUUID + `","alter_id":0,"security":"auto","tls":{"enabled":true,"insecure":true,"server_name":"lab.example.com","utls":{"enabled":true,"fingerprint":"chrome"}},"transport":{"type":"ws","path":"/vm","headers":{"Host":"lab.example.com"}}},
	{"type":"trojan","tag":"in-trojan-client-ipv4","server":"127.0.0.1","server_port":18543,"password":"pw-trojan","tls":{"enabled":true,"fragment":false,"fragment_fallback_delay":"250ms","record_fragment":true,"insecure":true,"server_name":"lab.example.com","utls":{"enabled":true,"fingerprint":"chrome"}}},
	{"type":"shadowsocks","tag":"in-ss-client-ipv4","server":"127.0.0.1","server_port":18544,"method":"aes-128-gcm","password":"pw-ss"},
	{"type":"hysteria2","tag":"in-hy2-client-ipv4","server":"127.0.0.1","server_port":18543,"password":"pw-hy2","tls":{"enabled":true,"insecure":true,"server_name":"lab.example.com"}},
	{"type":"tuic","tag":"in-tuic-client-ipv4","server":"127.0.0.1","server_port":18543,"uuid":"` + lenientUUID + `","password":"pw-tuic","congestion_control":"bbr","tls":{"enabled":true,"insecure":true,"server_name":"lab.example.com","alpn":["h3"]}},
	{"type":"anytls","tag":"in-anytls-client-ipv4","server":"127.0.0.1","server_port":18543,"password":"pw-anytls","tls":{"enabled":true,"fragment":false,"fragment_fallback_delay":"250ms","record_fragment":true,"insecure":true,"server_name":"lab.example.com","utls":{"enabled":true,"fingerprint":"chrome"}}},
	{"type":"direct","tag":"direct"},
	{"type":"failover","tag":"failover-client-ipv4","outbounds":["in-vless-vision-client-ipv4","in-trojan-client-ipv4"],"psk":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","control_destination":"failover.lx.arpa:444","delay":"300ms","max_rounds":2,"path_recycle":"client","restore_timeout":"15s","strategy":"sequential"},
	{"type":"punnel","tag":"punnel-client-svc1","detour":"in-vless-vision-client-ipv4","parent_tag":"punnel","role":"provider","token":"tok-svc1","services":{"svc1":{"local":"127.0.0.1:18102","network":["tcp"]}}},
	{"type":"vless","tag":"l3router-underlay","server":"127.0.0.1","server_port":18543,"uuid":"` + lenientUUID + `","tls":{"enabled":true,"fragment":false,"fragment_fallback_delay":"250ms","record_fragment":true,"insecure":true,"server_name":"lab.example.com","utls":{"enabled":true,"fingerprint":"chrome"}}}],
"x-controlplane-user":{"devices_online":0,"ipv6":false,"name":"alice","session_allowed":true,"traffic_used_bytes":0}}`

var labLeaves = []string{
	"in-vless-vision-client-ipv4", "in-vless-vision-udp-client-ipv4", "in-reality-vision-client-ipv4",
	"in-ws-client-ipv4", "in-vmess-client-ipv4", "in-trojan-client-ipv4", "in-ss-client-ipv4",
	"in-hy2-client-ipv4", "in-tuic-client-ipv4", "in-anytls-client-ipv4",
}

// labSubscription returns the lab subscription with edit applied. With
// unknownKeys, a key this build does not know sits in a leaf, in the wrapper
// and at the top level — what a newer subserver emits.
func labSubscription(t *testing.T, edit func(root map[string]interface{}), unknownKeys bool) string {
	t.Helper()
	var root map[string]interface{}
	if err := json.Unmarshal([]byte(labSubscriptionJSON), &root); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(root)
	}
	if unknownKeys {
		labObject(t, root, "outbounds", "in-vless-vision-client-ipv4")["future_leaf_opt"] = 1
		labObject(t, root, "outbounds", "failover-client-ipv4")["future_wrapper_opt"] = true
		root["future_section"] = map[string]interface{}{"x": 1}
	}
	raw, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func labObject(t *testing.T, root map[string]interface{}, kind, tag string) map[string]interface{} {
	t.Helper()
	for _, item := range root[kind].([]interface{}) {
		if m, ok := item.(map[string]interface{}); ok && leafTag(m) == tag {
			return m
		}
	}
	t.Fatalf("%s %q is not in the lab subscription", kind, tag)
	return nil
}

func builtRoot(t *testing.T, built []byte) map[string]interface{} {
	t.Helper()
	var root map[string]interface{}
	if err := json.Unmarshal(built, &root); err != nil {
		t.Fatalf("built config is not JSON: %v\n%s", err, built)
	}
	return root
}

// mustCheck passes the built document through the engine's own check, the way
// a start does.
func mustCheck(t *testing.T, root map[string]interface{}) {
	t.Helper()
	options, err := optionsFromJSONMap(lenientCtx(), root)
	if err != nil {
		t.Fatalf("built config does not decode: %v\n%v", err, root)
	}
	if err := CheckConfigOptions(lenientCtx(), options); err != nil {
		t.Fatalf("built config does not pass the engine check: %v", err)
	}
}

// The CLI's whole path — parse, lenient repair, build — on the subscription
// the subserver renders: every leaf, the wrapper and both endpoints come out
// of it, and the result is consistent as built (nothing for the start-time
// scrub to do). The strict parse the app uses loses the leaf that carries the
// unknown key and, with it, the wrapper naming it.
func TestLenientBuildsControlPlaneSubscription(t *testing.T) {
	ctx := lenientCtx()
	built, err := ParseBuildConfigBytes(ctx, DefaultClientOptions(), &ReadOptions{Content: labSubscription(t, nil, true), Lenient: true})
	if err != nil {
		t.Fatalf("lenient build: %v", err)
	}
	root := builtRoot(t, built)
	for _, tag := range append(append([]string{}, labLeaves...), "failover-client-ipv4", "punnel-client-svc1", "l3router-underlay") {
		if configObjectByTag(root, tag) == nil {
			t.Fatalf("%s lost from the built config: %s", tag, built)
		}
	}
	if got := scrubTags(t, root, "endpoints"); got != "wg-hub-client-ipv4,l3router" {
		t.Fatalf("endpoints = %q", got)
	}
	select_ := configObjectByTag(root, OutboundMainDetour)
	if select_ == nil {
		t.Fatalf("the main selector is gone: %s", built)
	}
	if members := fmt.Sprint(select_["outbounds"]); !strings.Contains(members, "failover-client-ipv4") {
		t.Fatalf("the failover wrapper must be selectable: %v", members)
	}
	for _, tag := range labLeaves {
		if members := fmt.Sprint(select_["outbounds"]); !strings.Contains(members, tag) {
			t.Fatalf("leaf %s must be selectable: %v", tag, members)
		}
	}
	fo := configObjectByTag(root, "failover-client-ipv4")
	if members := fmt.Sprint(fo["outbounds"]); members != "[in-vless-vision-client-ipv4 in-trojan-client-ipv4]" {
		t.Fatalf("wrapper members = %s", members)
	}
	if detour := configObjectByTag(root, "punnel-client-svc1")["detour"]; detour != "in-vless-vision-client-ipv4" {
		t.Fatalf("provider detour = %v", detour)
	}
	if detour := configObjectByTag(root, "l3router")["detour"]; detour != "l3router-underlay" {
		t.Fatalf("l3router endpoint detour = %v", detour)
	}
	s := string(built)
	for _, gone := range []string{"future_", "x-controlplane-user"} {
		if strings.Contains(s, gone) {
			t.Fatalf("%s must not reach the engine: %s", gone, s)
		}
	}
	if notes := ScrubDanglingReferences(root); len(notes) != 0 {
		t.Fatalf("the built config must be consistent: %v", notes)
	}
	mustCheck(t, root)

	strict, err := ParseBuildConfigBytes(ctx, DefaultClientOptions(), &ReadOptions{Content: labSubscription(t, nil, true)})
	if err != nil {
		t.Fatalf("strict build: %v", err)
	}
	strictRoot := builtRoot(t, strict)
	for _, gone := range []string{"in-vless-vision-client-ipv4", "failover-client-ipv4"} {
		if configObjectByTag(strictRoot, gone) != nil {
			t.Fatalf("strict parse must lose %s (the reason Lenient exists): %s", gone, strict)
		}
	}
	if configObjectByTag(strictRoot, "in-trojan-client-ipv4") == nil {
		t.Fatalf("strict parse keeps the leaves without unknown keys: %s", strict)
	}
}

// box.New does not resolve a detour, so a provider whose underlay is gone
// survives the build and only fails the start. The scrub then removes the
// provider alone: the wrapper keeps its other member, everything else stays.
func TestScrubAfterBuildDropsOnlyProviderWhoseDetourIsGone(t *testing.T) {
	ctx := lenientCtx()
	// A type this build does not know: nothing can keep the underlay.
	raw := labSubscription(t, func(root map[string]interface{}) {
		labObject(t, root, "outbounds", "in-vless-vision-client-ipv4")["type"] = "futureproto"
	}, false)
	built, err := ParseBuildConfigBytes(ctx, DefaultClientOptions(), &ReadOptions{Content: raw, Lenient: true})
	if err != nil {
		t.Fatalf("lenient build: %v", err)
	}
	root := builtRoot(t, built)
	if members := fmt.Sprint(configObjectByTag(root, "failover-client-ipv4")["outbounds"]); members != "[in-trojan-client-ipv4]" {
		t.Fatalf("wrapper members = %s", members)
	}
	if detour := configObjectByTag(root, "punnel-client-svc1")["detour"]; detour != "in-vless-vision-client-ipv4" {
		t.Fatalf("provider detour = %v", detour)
	}
	notes := ScrubDanglingReferences(root)
	if len(notes) != 1 || !strings.Contains(notes[0], "punnel-client-svc1") {
		t.Fatalf("exactly the provider is removed: %v", notes)
	}
	if configObjectByTag(root, "punnel-client-svc1") != nil || configObjectByTag(root, "l3router") == nil {
		t.Fatalf("only the provider goes: %s", built)
	}
	mustCheck(t, root)
}

// The l3router endpoint goes with its underlay at parse time already — the
// mesh prefix must not route into nothing — so nothing is left for the scrub.
func TestLenientBuildDropsL3RouterEndpointWithoutUnderlay(t *testing.T) {
	ctx := lenientCtx()
	raw := labSubscription(t, func(root map[string]interface{}) {
		labObject(t, root, "outbounds", "l3router-underlay")["type"] = "futureproto"
	}, false)
	built, err := ParseBuildConfigBytes(ctx, DefaultClientOptions(), &ReadOptions{Content: raw, Lenient: true})
	if err != nil {
		t.Fatalf("lenient build: %v", err)
	}
	root := builtRoot(t, built)
	if got := scrubTags(t, root, "endpoints"); got != "wg-hub-client-ipv4" {
		t.Fatalf("endpoints = %q", got)
	}
	for _, item := range root["outbounds"].([]interface{}) {
		if m := item.(map[string]interface{}); leafTag(m) == "l3router" || leafTag(m) == "l3router-underlay" {
			t.Fatalf("the endpoint and its underlay must not reach the engine: %s", built)
		}
	}
	if strings.Contains(fmt.Sprint(root["route"].(map[string]interface{})["rules"]), "l3router") {
		t.Fatalf("no rule may route to the removed endpoint: %v", root["route"])
	}
	if notes := ScrubDanglingReferences(root); len(notes) != 0 {
		t.Fatalf("the built config must be consistent: %v", notes)
	}
	if configObjectByTag(root, "failover-client-ipv4") == nil || configObjectByTag(root, "punnel-client-svc1") == nil {
		t.Fatalf("the rest of the profile stays: %s", built)
	}
	mustCheck(t, root)
}
