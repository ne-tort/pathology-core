package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func scrubDoc(t *testing.T, raw string) map[string]interface{} {
	t.Helper()
	var root map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		t.Fatalf("fixture is not JSON: %v", err)
	}
	return root
}

func scrubTags(t *testing.T, root map[string]interface{}, kind string) string {
	t.Helper()
	var tags []string
	items, _ := root[kind].([]interface{})
	for _, item := range items {
		if m, ok := item.(map[string]interface{}); ok {
			tags = append(tags, leafTag(m))
		}
	}
	return strings.Join(tags, ",")
}

// box.New does not check a detour: the profile passes the check and the whole
// start aborts with "dependency[x] not found for outbound[y]". The dependent
// is dropped — never re-detoured, which would dial outside the tunnel its
// author intended — and so is whatever dials through it.
func TestScrubDropsOutboundWhoseDetourIsMissing(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[
		{"type":"vless","tag":"underlay","server":"1.2.3.4","server_port":443},
		{"type":"vless","tag":"chained","server":"1.2.3.4","server_port":443,"detour":"gone"},
		{"type":"vless","tag":"second","server":"1.2.3.4","server_port":443,"detour":"chained"},
		{"type":"vless","tag":"plain","server":"1.2.3.4","server_port":443,"detour":"underlay"}],
		"endpoints":[
		{"type":"l3router","tag":"l3","detour":"chained"},
		{"type":"wireguard","tag":"wg","detour":"underlay"}]}`)
	notes := ScrubDanglingReferences(root)
	if got := scrubTags(t, root, "outbounds"); got != "underlay,plain" {
		t.Fatalf("outbounds = %q, want underlay,plain", got)
	}
	if got := scrubTags(t, root, "endpoints"); got != "wg" {
		t.Fatalf("endpoints = %q, want wg", got)
	}
	if n := len(notes); n != 3 {
		t.Fatalf("one note per removal, got %d: %v", n, notes)
	}
	for _, tag := range []string{"chained", "second", "l3"} {
		if !strings.Contains(strings.Join(notes, "\n"), fmt.Sprintf("%q", tag)) {
			t.Fatalf("notes must name %q: %v", tag, notes)
		}
	}
}

// Names the builder remaps onto its own tags (proxy, select, …) and endpoints
// are legal detour targets: a detour to either is not a dangling reference.
func TestScrubKeepsDetourToEndpointAndLogicalNames(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[
		{"type":"vless","tag":"via-select","server":"1.2.3.4","server_port":443,"detour":"select"},
		{"type":"vless","tag":"via-wg","server":"1.2.3.4","server_port":443,"detour":"wg"}],
		"endpoints":[{"type":"wireguard","tag":"wg"}]}`)
	if notes := ScrubDanglingReferences(root); len(notes) != 0 {
		t.Fatalf("nothing dangles: %v", notes)
	}
	if got := scrubTags(t, root, "outbounds"); got != "via-select,via-wg" {
		t.Fatalf("outbounds = %q", got)
	}
}

func TestScrubDropsDetourCycle(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,"detour":"b"},
		{"type":"vless","tag":"b","server":"1.2.3.4","server_port":443,"detour":"a"},
		{"type":"vless","tag":"self","server":"1.2.3.4","server_port":443,"detour":"self"},
		{"type":"vless","tag":"behind","server":"1.2.3.4","server_port":443,"detour":"b"},
		{"type":"direct","tag":"direct"}]}`)
	notes := ScrubDanglingReferences(root)
	if got := scrubTags(t, root, "outbounds"); got != "direct" {
		t.Fatalf("outbounds = %q, want direct", got)
	}
	if len(notes) != 4 {
		t.Fatalf("one note per removal, got %d: %v", len(notes), notes)
	}
}

func TestScrubTrimsGroupsAndDropsEmptyOnes(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443},
		{"type":"direct","tag":"direct"},
		{"type":"selector","tag":"pick","outbounds":["a","gone"],"default":"gone"},
		{"type":"urltest","tag":"auto","outbounds":["gone"]},
		{"type":"failover","tag":"fo","outbounds":["auto","a"]},
		{"type":"scatter","tag":"sc","paths":["a","gone"]},
		{"type":"scatter","tag":"sc-dead","uplink_paths":["gone"],"downlink_paths":["gone"]},
		{"type":"selector","tag":"select","outbounds":["pick","fo","sc"],"default":"pick"}],
		"endpoints":[{"type":"wireguard","tag":"wg"}],
		"route":{"rules":[{"outbound":"fo"},{"outbound":"auto"}],"final":"auto"}}`)
	notes := ScrubDanglingReferences(root)
	if got := scrubTags(t, root, "outbounds"); got != "a,direct,pick,fo,sc,select" {
		t.Fatalf("outbounds = %q, want a,direct,pick,fo,sc,select", got)
	}
	pick := configObjectByTag(root, "pick")
	if members, _ := pick["outbounds"].([]interface{}); fmt.Sprint(members) != "[a]" || pick["default"] != "a" {
		t.Fatalf("selector must be trimmed and re-pointed: %v", pick)
	}
	sc := configObjectByTag(root, "sc")
	if paths, _ := sc["paths"].([]interface{}); fmt.Sprint(paths) != "[a]" {
		t.Fatalf("scatter paths must be trimmed: %v", sc)
	}
	fo := configObjectByTag(root, "fo")
	if members, _ := fo["outbounds"].([]interface{}); fmt.Sprint(members) != "[a]" {
		t.Fatalf("a group naming a dropped group loses that member: %v", fo)
	}
	route := root["route"].(map[string]interface{})
	if rules, _ := route["rules"].([]interface{}); len(rules) != 1 {
		t.Fatalf("the rule routed to the dropped group must go, the other must stay: %v", route)
	}
	if route["final"] != OutboundMainDetour {
		t.Fatalf("route.final naming a dropped group falls back to the main selector: %v", route)
	}
	// Two rounds: the first loses "gone" and the groups that named only it,
	// the second what named those groups.
	if len(notes) != 11 {
		t.Fatalf("one note per change, got %d: %v", len(notes), notes)
	}
	// A second pass finds nothing left to do.
	if notes := ScrubDanglingReferences(root); len(notes) != 0 {
		t.Fatalf("scrub must converge: %v", notes)
	}
}

func TestScrubRouteRulesAndFinal(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,
		 "domain_resolver":"gone-dns"},
		{"type":"direct","tag":"direct"}],
		"dns":{"servers":[
			{"type":"udp","tag":"d1","server":"1.1.1.1","server_port":53},
			{"type":"udp","tag":"d2","server":"1.0.0.1","server_port":53,"detour":"gone"},
			{"type":"udp","tag":"d3","server":"8.8.8.8","server_port":53,"detour":"gone"}]},
		"route":{
			"final":"gone-final",
			"default_domain_resolver":"gone-dns",
			"rule_set":[{"type":"local","tag":"geosite"}],
			"rules":[
				{"rule_set":["geosite-yes","defined"],"outbound":"direct"},
				{"rule_set":["not-defined"],"outbound":"a"},
				{"outbound":"gone","domain_suffix":["x.com"]},
				{"type":"logical","mode":"or","rules":[{"outbound":"gone"},{"domain_suffix":["y.com"]}],"outbound":"direct"},
				{"rule_set":["geosite-yes","defined"],"invert":true,"outbound":"direct"},
				{"protocol":"dns","action":"hijack-dns"}]}}`)
	// The subscription names a rule-set the profile does not define.
	root["route"].(map[string]interface{})["rule_set"] = []interface{}{map[string]interface{}{"type": "local", "tag": "defined"}}
	// Before the build there is no select to point dns detours at; declare one
	// the way the built config does.
	root["outbounds"] = append(root["outbounds"].([]interface{}), map[string]interface{}{"type": "selector", "tag": "select", "outbounds": []interface{}{"a"}})
	notes := ScrubDanglingReferences(root)
	a := configObjectByTag(root, "a")
	if _, ok := a["domain_resolver"]; ok {
		t.Fatalf("a resolver naming no dns server must go: %v", a)
	}
	servers := root["dns"].(map[string]interface{})["servers"].([]interface{})
	for _, item := range servers {
		m := item.(map[string]interface{})
		switch leafTag(m) {
		case "d1":
			if _, ok := m["detour"]; ok {
				t.Fatalf("d1 has no detour to begin with: %v", m)
			}
		case "d2":
			if m["detour"] != "select" {
				t.Fatalf("a dns detour naming nothing is pointed at the main selector, not dropped (that would send queries direct): %v", m)
			}
		}
	}
	route := root["route"].(map[string]interface{})
	rules := route["rules"].([]interface{})
	if len(rules) != 2 {
		t.Fatalf("rules = %v", rules)
	}
	if rules[0].(map[string]interface{})["rule_set"].([]interface{})[0] != "defined" {
		t.Fatalf("the first rule must lose only its undefined rule-set: %v", rules[0])
	}
	if route["final"] != "select" {
		t.Fatalf("route.final naming nothing falls back to the main selector: %v", route)
	}
	if _, ok := route["default_domain_resolver"]; ok {
		t.Fatalf("default_domain_resolver naming no dns server must go: %v", route)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{"geosite-yes", "not-defined", "gone", "gone-final", "gone-dns"} {
		if !strings.Contains(joined, fmt.Sprintf("%q", want)) {
			t.Fatalf("notes must name %q: %v", want, notes)
		}
	}
	if !strings.Contains(joined, "no matchers left") || !strings.Contains(joined, "inverted") {
		t.Fatalf("a rule left without matchers and an inverted rule both go whole: %v", notes)
	}
	if notes := ScrubDanglingReferences(root); len(notes) != 0 {
		t.Fatalf("scrub must converge: %v", notes)
	}
}

// box.New does reject a dns rule that names no server and a server whose
// address resolver is missing. Both are repaired in place, so the rest of the
// dns block survives instead of the ladder dropping it whole.
func TestScrubDnsRulesAndResolvers(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[
			{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443},
			{"type":"direct","tag":"direct"}],
		"dns":{"servers":[
			{"type":"udp","tag":"d1","server":"1.1.1.1","server_port":53},
			{"type":"udp","tag":"d2","server":"dns.example","server_port":53,"address_resolver":"gone"},
			{"type":"udp","tag":"d3","server":"1.0.0.1","server_port":53}],
			"rules":[{"server":"d2"},{"domain_suffix":["x.com"],"server":"d3"},{"server":"nope"}],
			"final":"d2"}}`)
	notes := ScrubDanglingReferences(root)
	dns := root["dns"].(map[string]interface{})
	if got := scrubTags(t, dns, "servers"); got != "d1,d3" {
		t.Fatalf("servers = %q, want d1,d3", got)
	}
	rules := dns["rules"].([]interface{})
	if len(rules) != 1 || rules[0].(map[string]interface{})["server"] != "d3" {
		t.Fatalf("rules = %v", rules)
	}
	if _, ok := dns["final"]; ok {
		t.Fatalf("dns.final naming a dropped server must go: %v", dns)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{`"gone"`, `"d2"`, `"nope"`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("notes must name %s: %v", want, notes)
		}
	}
	if len(notes) != 4 {
		t.Fatalf("one note per change, got %d: %v", len(notes), notes)
	}
}

// Pathology legend virtuals ({parent}-{legend}) are engine-synthesised from a
// declared parent, so a group may name them; a legend without an auth entry is
// never expanded, so that virtual is not declared.
func TestScrubCountsLegendVirtualsAsDeclared(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[
		{"type":"pathology","tag":"cp-morph","server":"1.2.3.4","server_port":10443,"uuid":"`+lenientUUID+`",
		 "legends":{"stun":{"underlay":{"branch":"udp","udp":{"frame":"stun"}}},"orphan":{"underlay":{"branch":"udp","udp":{"frame":"stun"}}}},
		 "auth":{"stun":{"method":"morph","psk":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}}},
		{"type":"direct","tag":"direct"},
		{"type":"selector","tag":"cp-morph-auto","outbounds":["cp-morph-stun","cp-morph-orphan"]}]}`)
	notes := ScrubDanglingReferences(root)
	auto := configObjectByTag(root, "cp-morph-auto")
	if members, _ := auto["outbounds"].([]interface{}); fmt.Sprint(members) != "[cp-morph-stun]" {
		t.Fatalf("only the authorised legend virtual is declared: %v", auto)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "cp-morph-orphan") {
		t.Fatalf("notes = %v", notes)
	}
}

// The build passes the subscription's dns block through as it is, so a detour
// the panel wrote as "direct" reached the start as "direct" — a tag nothing in
// the built config has — and the start failed in "outbound detour not found",
// which names no object run could remove. Before the build a logical name is
// left to the build, which remaps it; in the built document nothing remaps
// any more, and the name is moved onto the builder's tag for it.
func TestScrubBuiltMovesLogicalNamesOntoTheBuildersTags(t *testing.T) {
	const doc = `{"outbounds":[
			{"type":"vless","tag":"a","server":"192.0.2.9","server_port":443,"uuid":"` + lenientUUID + `"},
			{"type":"vless","tag":"via-select","server":"192.0.2.9","server_port":443,"uuid":"` + lenientUUID + `","detour":"proxy"},
			{"type":"vless","tag":"via-direct","server":"192.0.2.9","server_port":443,"uuid":"` + lenientUUID + `","detour":"direct"},
			{"type":"selector","tag":"select","outbounds":["a"],"default":"a"},
			{"type":"selector","tag":"pick","outbounds":["proxy","a"],"default":"proxy"},
			{"type":"direct","tag":"direct §hide§"}],
		"route":{"rules":[{"domain_suffix":["x.com"],"outbound":"bypass"}],"final":"direct"},
		"dns":{"servers":[
			{"type":"udp","tag":"d1","server":"192.0.2.53","server_port":53,"detour":"direct"},
			{"type":"udp","tag":"d2","server":"192.0.2.53","server_port":53,"detour":"proxy"}]}}`
	before := scrubDoc(t, doc)
	if notes := ScrubDanglingReferences(before); len(notes) != 0 {
		t.Fatalf("a profile document must be left to the build: %v", notes)
	}
	dns := before["dns"].(map[string]interface{})
	servers := dns["servers"].([]interface{})
	if detour := servers[0].(map[string]interface{})["detour"]; detour != "direct" {
		t.Fatalf("before the build the detour keeps its logical name, got %v", detour)
	}

	built := scrubDoc(t, doc)
	notes := ScrubBuiltReferences(built)
	if got := configObjectByTag(built, "via-select")["detour"]; got != OutboundSelectTag {
		t.Fatalf("an outbound detour must be moved onto the selector, got %v", got)
	}
	pick := configObjectByTag(built, "pick")
	if members, _ := pick["outbounds"].([]interface{}); fmt.Sprint(members) != "[select a]" || pick["default"] != OutboundSelectTag {
		t.Fatalf("a group member and default must be moved onto the selector: %v", pick)
	}
	route := built["route"].(map[string]interface{})
	if rules, _ := route["rules"].([]interface{}); rules[0].(map[string]interface{})["outbound"] != OutboundDirectTag {
		t.Fatalf("a route rule must be moved onto the builder's direct: %v", rules)
	}
	if route["final"] != OutboundDirectTag {
		t.Fatalf("route.final must be moved onto the builder's direct: %v", route)
	}
	dns = built["dns"].(map[string]interface{})
	servers = dns["servers"].([]interface{})
	// The builder's direct outbound sets no dial option, and the engine refuses
	// a detour to such an outbound at start: no detour dials the same way.
	if _, ok := servers[0].(map[string]interface{})["detour"]; ok {
		t.Fatalf("a detour to the builder's direct outbound would be refused at start: %v", servers)
	}
	if _, ok := configObjectByTag(built, "via-direct")["detour"]; ok {
		t.Fatalf("the outbound detour to the builder's direct would be refused at start: %v", configObjectByTag(built, "via-direct"))
	}
	if servers[1].(map[string]interface{})["detour"] != OutboundSelectTag {
		t.Fatalf("the dns detour through the proxy must be moved too: %v", servers)
	}
	if len(notes) != 8 {
		t.Fatalf("one note per change, got %d: %v", len(notes), notes)
	}
	if notes := ScrubBuiltReferences(built); len(notes) != 0 {
		t.Fatalf("scrub must converge: %v", notes)
	}
}

// The engine refuses a detour to a direct outbound that sets no dial option
// at start — "detour to an empty direct outbound makes no sense" — and the
// builder's direct outbound is one. Dropping the detour is the same dial. A
// direct outbound with a dial option stays a detour worth keeping, a rule-set
// download is allowed one the engine would refuse, and a profile document is
// left to the build.
func TestScrubBuiltDropsADetourTheEngineRefuses(t *testing.T) {
	const doc = `{"outbounds":[
			{"type":"vless","tag":"bare","server":"192.0.2.9","server_port":443,"uuid":"` + lenientUUID + `","detour":"` + OutboundDirectTag + `"},
			{"type":"vless","tag":"bound","server":"192.0.2.9","server_port":443,"uuid":"` + lenientUUID + `","detour":"pinned"},
			{"type":"direct","tag":"` + OutboundDirectTag + `"},
			{"type":"direct","tag":"pinned","bind_interface":"eth9"}],
		"endpoints":[{"type":"wireguard","tag":"wg","detour":"` + OutboundDirectTag + `"}],
		"route":{"rule_set":[{"type":"remote","tag":"geo","url":"https://example.invalid/x.srs","download_detour":"` + OutboundDirectTag + `"}]},
		"dns":{"servers":[
			{"type":"udp","tag":"d-bare","server":"192.0.2.53","server_port":53,"detour":"` + OutboundDirectTag + `"},
			{"type":"udp","tag":"d-bound","server":"192.0.2.53","server_port":53,"detour":"pinned"}]}}`
	if notes := ScrubDanglingReferences(scrubDoc(t, doc)); len(notes) != 0 {
		t.Fatalf("a profile document must be left to the build: %v", notes)
	}
	built := scrubDoc(t, doc)
	notes := ScrubBuiltReferences(built)
	for _, object := range []map[string]interface{}{configObjectByTag(built, "bare"), configObjectByTag(built, "wg"), dnsServerByTag(built, "d-bare")} {
		if _, ok := object["detour"]; ok {
			t.Fatalf("a detour the engine would refuse at start must go: %v", object)
		}
	}
	for _, object := range []map[string]interface{}{configObjectByTag(built, "bound"), dnsServerByTag(built, "d-bound")} {
		if object["detour"] != "pinned" {
			t.Fatalf("a detour to a direct outbound with a dial option is worth keeping: %v", object)
		}
	}
	sets := built["route"].(map[string]interface{})["rule_set"].([]interface{})
	if sets[0].(map[string]interface{})["download_detour"] != OutboundDirectTag {
		t.Fatalf("the engine does not refuse an empty direct outbound to a rule-set download: %v", sets)
	}
	if len(notes) != 3 {
		t.Fatalf("one note per change, got %d: %v", len(notes), notes)
	}
	if notes := ScrubBuiltReferences(built); len(notes) != 0 {
		t.Fatalf("scrub must converge: %v", notes)
	}
}

// A logical name the build left no tag to move onto dangles like any other
// name: in a built document it is not waiting for a remap any more. Before the
// build it still is, and the profile document is left alone.
func TestScrubBuiltTreatsAnUnmappedLogicalNameAsDangling(t *testing.T) {
	const doc = `{"outbounds":[{"type":"direct","tag":"direct §hide§"}],
		"route":{"rules":[{"outbound":"proxy","domain_suffix":["x.com"]}],"final":"proxy"},
		"dns":{"servers":[
			{"type":"udp","tag":"d1","server":"192.0.2.53","server_port":53,"detour":"proxy"},
			{"type":"udp","tag":"d2","server":"192.0.2.53","server_port":53}]}}`
	if notes := ScrubDanglingReferences(scrubDoc(t, doc)); len(notes) != 0 {
		t.Fatalf("before the build the names wait for the build: %v", notes)
	}
	built := scrubDoc(t, doc)
	notes := ScrubBuiltReferences(built)
	dns := built["dns"].(map[string]interface{})
	if got := scrubTags(t, dns, "servers"); got != "d2" {
		t.Fatalf("a dns detour nothing can stand in for costs the server, got %q", got)
	}
	route := built["route"].(map[string]interface{})
	if _, ok := route["rules"]; ok {
		t.Fatalf("the rule routed to the name must go: %v", route)
	}
	if _, ok := route["final"]; ok {
		t.Fatalf("route.final has nothing to be routed to instead and must go: %v", route)
	}
	if len(notes) != 3 {
		t.Fatalf("one note per change, got %d: %v", len(notes), notes)
	}
}

// The engine builds the dns rules at start, not in box.New, and refuses a dns
// group with a member that is not a server — or one that cannot fail over.
// Neither reaches the start.
func TestScrubDnsGroupsAndRuleSets(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"rule_set":[{"type":"local","tag":"defined"}]},
		"dns":{"servers":[
			{"type":"udp","tag":"d1","server":"192.0.2.53","server_port":53},
			{"type":"fakeip","tag":"fake"},
			{"type":"group","tag":"g","servers":["d1","no-server","fake"]},
			{"type":"group","tag":"g-dead","servers":["no-server"]}],
			"rules":[
				{"rule_set":["no-set","defined"],"server":"g"},
				{"rule_set":["no-set"],"server":"d1"},
				{"rule_set":["no-set"],"invert":true,"server":"d1"},
				{"type":"logical","mode":"or","rules":[{"rule_set":["no-set"]},{"domain_suffix":["y.com"]}],"server":"d1"},
				{"domain_suffix":["x.com"],"server":"d1"}]}}`)
	notes := ScrubDanglingReferences(root)
	dns := root["dns"].(map[string]interface{})
	if got := scrubTags(t, dns, "servers"); got != "d1,fake,g" {
		t.Fatalf("servers = %q, want d1,fake,g", got)
	}
	if members, _ := dnsServerByTag(root, "g")["servers"].([]interface{}); fmt.Sprint(members) != "[d1]" {
		t.Fatalf("the group must lose the members that are not servers it may name: %v", members)
	}
	rules := dns["rules"].([]interface{})
	if len(rules) != 3 {
		t.Fatalf("rules = %v", rules)
	}
	if sets := rules[0].(map[string]interface{})["rule_set"].([]interface{}); fmt.Sprint(sets) != "[defined]" {
		t.Fatalf("the first rule must lose only its undefined rule-set: %v", rules[0])
	}
	if children := rules[1].(map[string]interface{})["rules"].([]interface{}); len(children) != 1 {
		t.Fatalf("the logical rule must lose only the child that was left without matchers: %v", rules[1])
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{`"no-server"`, `"fake"`, "cannot be in a group", `"g-dead"`, `"no-set"`, "no matchers left", "inverted"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("notes must name %s: %v", want, notes)
		}
	}
	// The child of the logical rule costs two: its undefined rule-set, then itself.
	if len(notes) != 10 {
		t.Fatalf("one note per change, got %d: %v", len(notes), notes)
	}
	if notes := ScrubDanglingReferences(root); len(notes) != 0 {
		t.Fatalf("scrub must converge: %v", notes)
	}
}

// A route rule that resolves through a dns server the config does not have
// passes box.New and fails the first connection that hits it; so does one
// whose preferred_by or dns_server_address matcher names nothing. These are
// read whole: the rule goes.
func TestScrubRouteRulesNamingMissingServers(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[{"type":"direct","tag":"direct"}],
		"dns":{"servers":[{"type":"udp","tag":"d1","server":"192.0.2.53","server_port":53}]},
		"route":{"rules":[
			{"action":"resolve","server":"nope"},
			{"action":"resolve","server":"d1","domain_suffix":["x.com"]},
			{"action":"resolve"},
			{"preferred_by":["direct","gone"],"domain_suffix":["x.com"]},
			{"dns_server_address":{"nope":["192.0.2.0/24"]},"outbound":"direct"},
			{"domain_suffix":["y.com"],"outbound":"direct"}]}}`)
	notes := ScrubDanglingReferences(root)
	rules := root["route"].(map[string]interface{})["rules"].([]interface{})
	if len(rules) != 3 {
		t.Fatalf("rules = %v", rules)
	}
	if rules[0].(map[string]interface{})["server"] != "d1" || rules[2].(map[string]interface{})["domain_suffix"] == nil {
		t.Fatalf("a rule naming what exists, and a resolve through the default server, stay: %v", rules)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{`"nope"`, `"gone"`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("notes must name %s: %v", want, notes)
		}
	}
	if len(notes) != 3 {
		t.Fatalf("one note per change, got %d: %v", len(notes), notes)
	}
}

// The 1.4 key is history once the migration has run: the resolver of a dns
// server is read under domain_resolver, which is also what the built config
// carries. The engine lists it as a dependency whatever the server's address,
// so a resolver naming nothing costs the server when it has an address to
// resolve — and only the option otherwise.
func TestScrubDnsResolverUnderBothKeys(t *testing.T) {
	root := scrubDoc(t, `{"dns":{"servers":[
		{"type":"udp","tag":"d-ip","server":"192.0.2.53","server_port":53,"domain_resolver":"gone"},
		{"type":"udp","tag":"d-legacy","server":"192.0.2.53","server_port":53,"address_resolver":"gone"},
		{"type":"udp","tag":"d-self","server":"192.0.2.53","server_port":53,"domain_resolver":"d-self"},
		{"type":"udp","tag":"d-name","server":"dns.example","server_port":53,"domain_resolver":"gone"},
		{"type":"local","tag":"d-local","domain_resolver":"gone"}],
		"rules":[{"server":"d-name"}]}}`)
	notes := ScrubDanglingReferences(root)
	dns := root["dns"].(map[string]interface{})
	if got := scrubTags(t, dns, "servers"); got != "d-ip,d-legacy,d-self,d-local" {
		t.Fatalf("servers = %q, want d-ip,d-legacy,d-self,d-local", got)
	}
	for _, item := range dns["servers"].([]interface{}) {
		server := item.(map[string]interface{})
		if _, ok := server["domain_resolver"]; ok {
			t.Fatalf("%v still names a resolver that is not there: %v", leafTag(server), server)
		}
		if _, ok := server["address_resolver"]; ok {
			t.Fatalf("%v still names a resolver that is not there: %v", leafTag(server), server)
		}
	}
	if _, ok := dns["rules"]; ok {
		t.Fatalf("the rule naming the dropped server must go: %v", dns)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{`"d-name"`, "closes a dependency cycle"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("notes must name %s: %v", want, notes)
		}
	}
	if len(notes) != 6 {
		t.Fatalf("one note per change, got %d: %v", len(notes), notes)
	}
}

// The engine orders the dns transports by their dependencies and refuses a
// cycle: two servers resolving each other's address, two groups naming each
// other. A server outside the cycle keeps what it needs.
func TestScrubDnsDependencyCycles(t *testing.T) {
	root := scrubDoc(t, `{"dns":{"servers":[
		{"type":"udp","tag":"d-a","server":"dns.example","server_port":53,"domain_resolver":"d-b"},
		{"type":"udp","tag":"d-b","server":"dns.example","server_port":53,"domain_resolver":"d-a"},
		{"type":"group","tag":"g-a","servers":["g-b"]},
		{"type":"group","tag":"g-b","servers":["g-a","d-a"]},
		{"type":"udp","tag":"d-ip","server":"192.0.2.53","server_port":53,"domain_resolver":"d-a"}]}}`)
	notes := ScrubDanglingReferences(root)
	dns := root["dns"].(map[string]interface{})
	if got := scrubTags(t, dns, "servers"); got != "d-ip" {
		t.Fatalf("servers = %q, want d-ip", got)
	}
	if _, ok := dnsServerByTag(root, "d-ip")["domain_resolver"]; ok {
		t.Fatalf("the server left loses the resolver that went with the cycle: %v", dns)
	}
	if len(notes) != 5 {
		t.Fatalf("one note per change, got %d: %v", len(notes), notes)
	}
}

// The option types carry a one-element list as the bare name and marshal it
// back that way (badoption.Listable): a document that went through them — the
// lenient check, the built config — has `"rule_set":"no-set"`, not a list, and
// a dns group its one member as a name. The scrub reads both shapes and
// writes back the one it found.
func TestScrubReadsOneElementListsAsTheEngineWritesThem(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"rules":[
			{"rule_set":"no-set","domain_suffix":["x.com"]},
			{"rule_set":"no-set","invert":true,"outbound":"direct"},
			{"preferred_by":"gone","domain_suffix":["y.com"]}]},
		"dns":{"servers":[
			{"type":"udp","tag":"d1","server":"192.0.2.53","server_port":53},
			{"type":"group","tag":"g","servers":"no-server"},
			{"type":"group","tag":"h","servers":"d1"}],
			"rules":[{"rule_set":"no-set","server":"d1"}]}}`)
	notes := ScrubDanglingReferences(root)
	rules := root["route"].(map[string]interface{})["rules"].([]interface{})
	if len(rules) != 1 {
		t.Fatalf("the first rule stays; one that is inverted on an undefined rule-set and one whose preferred_by names nothing go: %v", rules)
	}
	if _, ok := rules[0].(map[string]interface{})["rule_set"]; ok {
		t.Fatalf("the rule must lose its undefined rule-set: %v", rules[0])
	}
	dns := root["dns"].(map[string]interface{})
	if got := scrubTags(t, dns, "servers"); got != "d1,h" {
		t.Fatalf("servers = %q, want d1,h", got)
	}
	if members := dnsServerByTag(root, "h")["servers"]; members != "d1" {
		t.Fatalf("a member list that came as a bare name must go back as one, got %v", members)
	}
	if _, ok := dns["rules"]; ok {
		t.Fatalf("the rule left without matchers must go: %v", dns)
	}
	if len(notes) != 7 {
		t.Fatalf("one note per change, got %d: %v", len(notes), notes)
	}
	if notes := ScrubDanglingReferences(root); len(notes) != 0 {
		t.Fatalf("scrub must converge: %v", notes)
	}
}

func TestScrubKeepsCleanDocumentAndForeignItems(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":["not an object",{"type":"direct","tag":"direct"}],"route":{"final":"direct","rules":[]}}`)
	if notes := ScrubDanglingReferences(root); len(notes) != 0 {
		t.Fatalf("notes = %v", notes)
	}
	if items := root["outbounds"].([]interface{}); len(items) != 2 || items[0] != "not an object" {
		t.Fatalf("items the scrub does not understand are left alone: %v", items)
	}
	// Empty and unusual documents do not panic.
	for _, raw := range []string{`{}`, `{"outbounds":{}}`, `{"route":"x"}`, `{"dns":{"servers":"x"}}`, `{"route":{"rules":[1,null],"rule_set":[{}]}}`} {
		ScrubDanglingReferences(scrubDoc(t, raw))
	}
}

// The error text is the only thing StartService returns; every form the
// engine prints has to be recognised, and nothing else may be mistaken for
// "one object failed".
func TestStartFailureObject(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want FailedStartObject
		ok   bool
	}{
		{"start outbound", errors.New("start outbound/vless[a]: EOF"), FailedStartObject{Kind: "outbound", Tag: "a", Index: -1, Type: "vless"}, true},
		{"post-start endpoint", errors.New("post-start endpoint/l3router[l3router]: l3router client underlay[0]: EOF"), FailedStartObject{Kind: "endpoint", Tag: "l3router", Index: -1, Type: "l3router"}, true},
		{"wrapped by the service", errors.New("start service: start outbound/hysteria2[hy]: create quic connection: timeout"), FailedStartObject{Kind: "outbound", Tag: "hy", Index: -1, Type: "hysteria2"}, true},
		{"missing dependency", errors.New("dependency[gone] not found for outbound[chained]"), FailedStartObject{Kind: "outbound", Tag: "chained", Index: -1}, true},
		{"rule-set by index", errors.New("initialize rule-set[2]: download: 404"), FailedStartObject{Kind: "rule-set", Index: 2}, true},
		{"inbound is the user's listener", errors.New("initialize inbound/mixed[in]: listen tcp 127.0.0.1:12334: bind: address already in use"), FailedStartObject{}, false},
		{"group is fixed by scrubbing", errors.New("start outbound/failover[fo]: member down"), FailedStartObject{}, false},
		{"utility outbound", errors.New("start outbound/dns[dns-out]: x"), FailedStartObject{}, false},
		{"direct is not a node", errors.New("start outbound/direct[direct]: x"), FailedStartObject{}, false},
		{"block is not a node", errors.New("start outbound/block[block]: x"), FailedStartObject{}, false},
		{"dns server", errors.New("start dns/udp[d]: outbound detour not found: direct"), FailedStartObject{Kind: "server", Tag: "d", Index: -1}, true},
		{"dns group", errors.New("start service: start dns/group[g]: group[g]: DNS server not found: x"), FailedStartObject{Kind: "server", Tag: "g", Index: -1}, true},
		{"dns dependency", errors.New("dependency[gone] not found for server[d]"), FailedStartObject{Kind: "server", Tag: "d", Index: -1}, true},
		{"dns rule by index", errors.New("parse dns rule[3]: rule-set not found: x"), FailedStartObject{Kind: "dns-rule", Index: 3}, true},
		{"dns rule at start", errors.New("initialize DNS rule[12]: DNS server not found: x"), FailedStartObject{Kind: "dns-rule", Index: 12}, true},
		{"circular outbound dependency", errors.New("circular outbound dependency: a -> b -> a"), FailedStartObject{}, false},
		{"circular server dependency", errors.New("circular server dependency: a -> b -> a"), FailedStartObject{}, false},
		{"service", errors.New("start service/derp[derp]: x"), FailedStartObject{}, false},
		{"nil", nil, FailedStartObject{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := StartFailureObject(tc.err)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("got %+v %v, want %+v %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

// A config with nothing but groups and utility outbounds would send the
// traffic straight out — that is what startRepairedWith must not end on after
// removing a failed object. Endpoints count as much as outbounds.
func TestHasProxyPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
		want bool
	}{
		{"a leaf", `{"outbounds":[{"type":"vless","tag":"a"},{"type":"direct","tag":"direct"}]}`, true},
		{"an endpoint", `{"outbounds":[{"type":"direct","tag":"direct"}],"endpoints":[{"type":"l3router","tag":"l3"}]}`, true},
		{"under a group", `{"outbounds":[{"type":"vless","tag":"a"},{"type":"direct","tag":"direct"},{"type":"failover","tag":"fo","outbounds":["a","direct"]}]}`, true},
		{"groups over direct only", `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"select","outbounds":["direct"]},{"type":"failover","tag":"fo","outbounds":["select"]}]}`, false},
		{"utilities only", `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"block","tag":"block"},{"type":"dns","tag":"dns-out"}]}`, false},
		{"a group over nothing", `{"outbounds":[{"type":"selector","tag":"select"}]}`, false},
		{"empty", `{}`, false},
		{"unusual documents", `{"outbounds":[1,null,"x"],"endpoints":"y"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasProxyPath(scrubDoc(t, tc.doc)); got != tc.want {
				t.Fatalf("HasProxyPath = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPruneConfigObject(t *testing.T) {
	root := scrubDoc(t, `{"outbounds":[{"type":"vless","tag":"a"},{"type":"direct","tag":"direct"}],
		"endpoints":[{"type":"wireguard","tag":"wg"}],
		"route":{"rule_set":[{"tag":"one"},{"tag":"two"},{"tag":"three"}]}}`)
	if !PruneConfigObject(root, FailedStartObject{Kind: "outbound", Tag: "a"}) || scrubTags(t, root, "outbounds") != "direct" {
		t.Fatalf("outbound a must go: %v", root["outbounds"])
	}
	if PruneConfigObject(root, FailedStartObject{Kind: "outbound", Tag: "a"}) {
		t.Fatal("a second call must report that nothing was removed")
	}
	if !PruneConfigObject(root, FailedStartObject{Kind: "endpoint", Tag: "wg"}) {
		t.Fatalf("endpoint wg must go: %v", root)
	}
	if _, ok := root["endpoints"]; ok {
		t.Fatalf("the endpoint list must be gone with its last item: %v", root)
	}
	if PruneConfigObject(root, FailedStartObject{Kind: "endpoint", Tag: "wg"}) {
		t.Fatal("nothing left to remove")
	}
	// Rule-sets: by index, then by tag.
	if !PruneConfigObject(root, FailedStartObject{Kind: "rule-set", Index: 1}) {
		t.Fatal("rule-set[1] must go")
	}
	if !PruneConfigObject(root, FailedStartObject{Kind: "rule-set", Index: -1, Tag: "three"}) {
		t.Fatal("rule-set three must go")
	}
	route := root["route"].(map[string]interface{})
	if sets := route["rule_set"].([]interface{}); len(sets) != 1 || leafTag(sets[0].(map[string]interface{})) != "one" {
		t.Fatalf("rule_set = %v", sets)
	}
	if PruneConfigObject(root, FailedStartObject{Kind: "rule-set", Index: 5}) || PruneConfigObject(root, FailedStartObject{Kind: "rule-set", Tag: "nope"}) {
		t.Fatal("an absent rule-set must not be reported as removed")
	}
	if PruneConfigObject(root, FailedStartObject{Kind: "inbound", Tag: "x"}) || PruneConfigObject(root, FailedStartObject{}) {
		t.Fatal("unsupported kinds report false")
	}
	// A rule-set list with a non-object entry does not panic.
	route["rule_set"] = []interface{}{nil, map[string]interface{}{"tag": "z"}}
	if !PruneConfigObject(root, FailedStartObject{Kind: "rule-set", Tag: "z"}) || len(route["rule_set"].([]interface{})) != 1 {
		t.Fatalf("rule_set = %v", route["rule_set"])
	}
	// Dns servers by tag, dns rules by index.
	root = scrubDoc(t, `{"dns":{"servers":[{"type":"udp","tag":"one"},{"type":"udp","tag":"two"},{"type":"udp","tag":"three"}],
		"rules":[{"server":"one"},{"server":"two"},{"server":"three"}]}}`)
	if !PruneConfigObject(root, FailedStartObject{Kind: "server", Tag: "two"}) || scrubTags(t, root["dns"].(map[string]interface{}), "servers") != "one,three" {
		t.Fatalf("dns server two must go: %v", root)
	}
	if PruneConfigObject(root, FailedStartObject{Kind: "server", Tag: "two"}) || PruneConfigObject(root, FailedStartObject{Kind: "server"}) {
		t.Fatal("an absent dns server must not be reported as removed")
	}
	if !PruneConfigObject(root, FailedStartObject{Kind: "dns-rule", Index: 1}) {
		t.Fatal("dns rule[1] must go")
	}
	dns := root["dns"].(map[string]interface{})
	if rules := dns["rules"].([]interface{}); len(rules) != 2 || leafTag(rules[1].(map[string]interface{})) != "" || rules[1].(map[string]interface{})["server"] != "three" {
		t.Fatalf("dns rules = %v", rules)
	}
	if PruneConfigObject(root, FailedStartObject{Kind: "dns-rule", Index: 5}) || PruneConfigObject(root, FailedStartObject{Kind: "dns-rule", Index: -1}) {
		t.Fatal("an absent dns rule must not be reported as removed")
	}
	if !PruneConfigObject(root, FailedStartObject{Kind: "server", Tag: "one"}) || !PruneConfigObject(root, FailedStartObject{Kind: "server", Tag: "three"}) {
		t.Fatal("the last dns servers must go when asked")
	}
	if _, ok := dns["servers"]; ok {
		t.Fatalf("the server list must be gone with its last item: %v", dns)
	}
}
