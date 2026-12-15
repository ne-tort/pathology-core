package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
	SJ "github.com/sagernet/sing/common/json"
)

const lenientUUID = "387c6b84-2e30-4b67-83c9-aa5692550e65"

func lenientCtx() context.Context {
	return libbox.BaseContext(nil)
}

func parseLenient(t *testing.T, ctx context.Context, raw string, hopt *ClientOptions, full, lenient bool) ([]byte, error) {
	t.Helper()
	return ParseConfigBytes(ctx, &ReadOptions{Content: raw, Lenient: lenient}, true, hopt, full)
}

func tagsOf(t *testing.T, doc []byte) []string {
	t.Helper()
	var root map[string]interface{}
	if err := json.Unmarshal(doc, &root); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, doc)
	}
	var tags []string
	for _, item := range root["outbounds"].([]interface{}) {
		tags = append(tags, leafTag(item.(map[string]interface{})))
	}
	return tags
}

func optionOfType(t *testing.T, doc []byte, typ string) map[string]interface{} {
	t.Helper()
	var root map[string]interface{}
	if err := json.Unmarshal(doc, &root); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	for _, item := range root["outbounds"].([]interface{}) {
		m := item.(map[string]interface{})
		if leafType(m) == typ {
			return m
		}
	}
	return nil
}

// The decoder error is the only oracle for "this build does not know the
// key"; the path has to survive every form the strict decoder produces — a
// plain field, a field decoded in place by the same decoder, a value handed
// to a nested UnmarshalJSONContext (fresh decoder, extra link in the chain),
// a map key with "." in it, and a whole document.
func TestUnknownFieldReadsDecoderErrors(t *testing.T) {
	ctx := lenientCtx()
	const psk = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	asOutbound := func(doc string) func([]byte) error {
		return func([]byte) error {
			var o option.Outbound
			return o.UnmarshalJSONContext(ctx, []byte(doc))
		}
	}
	asOptions := func(doc string) func([]byte) error {
		return func([]byte) error {
			var o option.Options
			return o.UnmarshalJSONContext(ctx, []byte(doc))
		}
	}
	leaf := func(extra string) string {
		return `{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,"uuid":"` + lenientUUID + `"` + extra + `}`
	}
	for _, tc := range []struct {
		name   string
		decode func([]byte) error
		key    string
		path   string
		ok     bool
	}{
		{"top-level leaf key", asOutbound(leaf(`,"some_future_option":1`)), "some_future_option", "", true},
		{"nested object", asOutbound(leaf(`,"tls":{"enabled":true,"server_name":"x","future_tls":{"deep":1}}`)), "future_tls", "tls", true},
		{"object behind a custom unmarshaler", asOutbound(leaf(`,"transport":{"type":"ws","path":"/x","headers":{"Host":"a"},"future_t":true}`)), "future_t", "transport", true},
		{"quoted map key", asOutbound(`{"type":"pathology","tag":"p","server":"1.2.3.4","server_port":10443,"uuid":"` + lenientUUID + `","legends":{"a.b":{"underlay":{"branch":"udp","udp":{"frame":"stun"}},"zz":1}},"auth":{"a.b":{"method":"morph","psk":"` + psk + `"}}}`), "zz", `legends["a.b"]`, true},
		{"document section", asOptions(`{"outbounds":[{"type":"direct","tag":"direct"}],"dns":{"servers":[{"type":"udp","tag":"d","server":"1.1.1.1","server_port":53,"zzz":1}]}}`), "zzz", "dns.servers[0]", true},
		{"document inbound", asOptions(`{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":18091,"future_listen_opt":true}]}`), "future_listen_opt", "inbounds[0]", true},
		{"document route rule", asOptions(`{"route":{"rules":[{"protocol":"dns","action":"hijack-dns","future_rule_opt":2}]}}`), "future_rule_opt", "route.rules[0]", true},
		{"top-level section", asOptions(`{"experimental_xyz":{"foo":1}}`), "experimental_xyz", "", true},
		{"unknown type is not an unknown field", asOutbound(`{"type":"nope","tag":"a","zz":1}`), "", "", false},
		{"wrong value type is not an unknown field", asOutbound(`{"type":"vless","tag":"a","server":"1.2.3.4","server_port":"443","uuid":"` + lenientUUID + `"}`), "", "", false},
		{"nil", func([]byte) error { return nil }, "", "", false},
		{"unrelated", func([]byte) error { return errors.New("start outbound/a[x]: EOF") }, "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.decode(nil)
			key, segments, ok := unknownField(err)
			if ok != tc.ok {
				t.Fatalf("ok = %v (want %v) for %v", ok, tc.ok, err)
			}
			if !ok {
				return
			}
			if key != tc.key || joinJSONPath(segments, "") != tc.path {
				t.Fatalf("got %q at %q, want %q at %q", key, joinJSONPath(segments, ""), tc.key, tc.path)
			}
		})
	}
}

// A key this build does not know used to cost the whole object (strict
// unmarshal fails → the leaf filter sees an undecodable leaf). Lenient mode
// drops the key and keeps the leaf, wherever the key sits.
func TestLenientDropsUnknownLeafKeysAndKeepsLeaf(t *testing.T) {
	ctx := lenientCtx()
	raw := `{"outbounds":[
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,"uuid":"` + lenientUUID + `",
		 "some_future_option":1,
		 "tls":{"enabled":true,"server_name":"x","insecure":true,"future_tls":{"deep":1}},
		 "transport":{"type":"ws","path":"/x","headers":{"Host":"a"},"future_t":true}},
		{"type":"direct","tag":"direct"}]}`
	// Strict: the key costs the whole leaf, and with it the profile.
	if _, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, false); err == nil || !strings.Contains(err.Error(), "dropped all") {
		t.Fatalf("strict parse must lose the leaf to the unknown key (leniency is opt-in): %v", err)
	}
	parsed, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, true)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	m := optionOfType(t, parsed, "vless")
	if m == nil {
		t.Fatalf("leaf lost: %s", parsed)
	}
	for _, gone := range []string{"some_future_option", "future_tls", "future_t"} {
		if strings.Contains(string(parsed), gone) {
			t.Fatalf("unknown key %q survived: %s", gone, parsed)
		}
	}
	tls := m["tls"].(map[string]interface{})
	if tls["server_name"] != "x" || tls["enabled"] != true {
		t.Fatalf("known keys beside the unknown one must survive: %v", tls)
	}
	if m["transport"].(map[string]interface{})["path"] != "/x" {
		t.Fatalf("transport lost: %s", parsed)
	}
}

// The leaf pass runs per object on purpose: a leaf that is fatal for another
// reason must not hide an unknown key in the leaf after it. The document
// decoder stops at the first failure, so without the per-leaf pass the second
// leaf would have reached the filter still undecodable and been dropped too.
func TestLenientRepairsLeafAfterFatalOne(t *testing.T) {
	ctx := lenientCtx()
	raw := `{"outbounds":[
		{"type":"futureproto","tag":"dead","server":"1.2.3.4"},
		{"type":"vless","tag":"repaired","server":"1.2.3.4","server_port":443,"uuid":"` + lenientUUID + `","some_future_option":1},
		{"type":"direct","tag":"direct"}]}`
	parsed, err := ParseConfigBytes(ctx, &ReadOptions{Content: raw, Lenient: true}, true, DefaultClientOptions(), false)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	tags := tagsOf(t, parsed)
	if strings.Join(tags, ",") != "repaired,direct" {
		t.Fatalf("want the repaired leaf beside direct, got %v", tags)
	}
}

func TestLenientDropsUnknownDocumentKeys(t *testing.T) {
	ctx := lenientCtx()
	raw := `{
	  "log": {"level":"warn"},
	  "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":18091,"future_listen_opt":true}],
	  "outbounds": [{"type":"direct","tag":"direct"}],
	  "dns": {"servers":[{"type":"udp","tag":"d","server":"1.1.1.1","server_port":53,"future_dns_opt":1}]},
	  "route": {"rules":[{"protocol":"dns","action":"hijack-dns","future_rule_opt":2}]},
	  "experimental_xyz": {"foo": 1}}`
	if _, err := parseLenient(t, ctx, raw, DefaultClientOptions(), true, false); err == nil {
		t.Fatal("strict parse must reject the unknown keys")
	}
	parsed, err := parseLenient(t, ctx, raw, DefaultClientOptions(), true, true)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	for _, gone := range []string{"future_listen_opt", "future_dns_opt", "future_rule_opt"} {
		if strings.Contains(string(parsed), gone) {
			t.Fatalf("unknown key %q survived: %s", gone, parsed)
		}
	}
	var root map[string]interface{}
	if err := json.Unmarshal(parsed, &root); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if len(root["inbounds"].([]interface{})) != 1 || len(root["dns"].(map[string]interface{})["servers"].([]interface{})) != 1 || len(root["route"].(map[string]interface{})["rules"].([]interface{})) != 1 {
		t.Fatalf("objects must be kept without the unknown keys: %s", parsed)
	}
}

// The key sits inside a keyed map of a leaf (a pathology legend): one decode
// step further than a plain nested object.
func TestLenientPrunesInsideKeyedMapOfLeaf(t *testing.T) {
	ctx := lenientCtx()
	const psk = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	raw := `{"outbounds":[
		{"type":"pathology","tag":"cp-morph","server":"1.2.3.4","server_port":10443,"uuid":"` + lenientUUID + `",
		 "legends":{"stun":{"underlay":{"branch":"udp","udp":{"frame":"stun"}},"future_legend_opt":1}},
		 "auth":{"stun":{"method":"morph","psk":"` + psk + `"}}},
		{"type":"direct","tag":"direct"}]}`
	if _, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, false); err == nil || !strings.Contains(err.Error(), "dropped all") {
		t.Fatalf("strict parse must lose the legend parent to the unknown key: %v", err)
	}
	parsed, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, true)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	s := string(parsed)
	if strings.Contains(s, "future_legend_opt") {
		t.Fatalf("unknown key inside the legend survived: %s", s)
	}
	m := optionOfType(t, parsed, "pathology")
	if m == nil {
		t.Fatalf("legend parent lost: %s", s)
	}
	if _, ok := m["legends"].(map[string]interface{})["stun"]; !ok {
		t.Fatalf("the legend itself must stay: %s", s)
	}
	if _, ok := m["auth"].(map[string]interface{})["stun"]; !ok {
		t.Fatalf("the legend auth must stay: %s", s)
	}
}

// A map key containing ".[]" is one path segment (items["a.b"]); splitting the
// decoder's path on "." would look for items → "a" and give up. No option
// type has such a key today (legend ids are [a-zA-Z0-9_-]), so the repair is
// driven through the same strict decoder on a purpose-built shape.
func TestPruneUnknownFieldsUnderQuotedMapKey(t *testing.T) {
	type inner struct {
		Known int `json:"known"`
	}
	type holder struct {
		Items map[string]inner `json:"items"`
		Top   inner            `json:"top"`
	}
	decode := func(raw []byte) error {
		var v holder
		return SJ.UnmarshalContextDisallowUnknownFields(lenientCtx(), raw, &v)
	}
	node := map[string]interface{}{}
	if err := json.Unmarshal([]byte(`{"top":{"known":1,"zz":4},"items":{"a.b":{"known":1,"zz":2},"c]d":{"zz":3}}}`), &node); err != nil {
		t.Fatal(err)
	}
	removed := pruneUnknownFieldsIn(node, decode, lenientMaxLeafPrunes)
	sort.Strings(removed)
	if want := []string{`items["a.b"].zz`, `items["c]d"].zz`, "top.zz"}; strings.Join(removed, ",") != strings.Join(want, ",") {
		t.Fatalf("removed %v, want %v", removed, want)
	}
	if err := decode([]byte(`{"top":{"known":1},"items":{"a.b":{"known":1},"c]d":{}}}`)); err != nil {
		t.Fatalf("unexpected decode behaviour: %v", err)
	}
	items := node["items"].(map[string]interface{})
	if len(items) != 2 || len(items["a.b"].(map[string]interface{})) != 1 || len(items["c]d"].(map[string]interface{})) != 0 {
		t.Fatalf("only the unknown keys must go: %v", node)
	}
	if len(node["top"].(map[string]interface{})) != 1 {
		t.Fatalf("only the unknown key must go: %v", node)
	}
}

// The repair stops instead of deleting something else when the node is not
// what the decoder's path names: the limit is reached, the node already
// decodes, or it cannot be handed to the decoder at all.
func TestPruneUnknownFieldsStopsWhenKeyIsNotThere(t *testing.T) {
	type holder struct {
		Known int `json:"known"`
	}
	decodeHolder := func(raw []byte) error {
		var v holder
		return SJ.UnmarshalContextDisallowUnknownFields(lenientCtx(), raw, &v)
	}
	node := map[string]interface{}{"known": 1, "zz": 2}
	// The limit stops the loop before the first removal.
	if removed := pruneUnknownFieldsIn(node, decodeHolder, 0); len(removed) != 0 || len(node) != 2 {
		t.Fatalf("limit 0 must not touch the node: %v %v", removed, node)
	}
	if removed := pruneUnknownFieldsIn(node, decodeHolder, 1); len(removed) != 1 || len(node) != 1 {
		t.Fatalf("limit 1 must remove exactly the unknown key: %v %v", removed, node)
	}
	// Already decodable: nothing to do.
	if removed := pruneUnknownFieldsIn(node, decodeHolder, 4); len(removed) != 0 {
		t.Fatalf("a decodable node must stay: %v", removed)
	}
	// Not JSON-marshalable: the node is left as is.
	bad := map[string]interface{}{"known": make(chan int)}
	if removed := pruneUnknownFieldsIn(bad, decodeHolder, 4); len(removed) != 0 || len(bad) != 1 {
		t.Fatalf("an unmarshalable node must stay: %v", removed)
	}
}

// A 1.4 key is "unknown" to the strict decoder exactly like a key from a
// newer server. Lenient mode must not throw it away: the 1.4→1.5 rewrite runs
// first and keeps the value, and only what no rewrite knows is dropped.
func TestLenientMigratesLegacyKeysInsteadOfPruningThem(t *testing.T) {
	ctx := lenientCtx()
	raw := `{"outbounds":[
		{"type":"hysteria","tag":"hy","server":"1.2.3.4","server_port":443,
		 "up_mbps":50,"down_mbps":500,"chrome_parrot":true,"future_option":1},
		{"type":"direct","tag":"direct"}]}`
	parsed, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, true)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	s := string(parsed)
	if optionOfType(t, parsed, "hysteria") == nil {
		t.Fatalf("legacy leaf lost: %s", s)
	}
	for _, gone := range []string{"up_mbps", "down_mbps", "chrome_parrot", "future_option"} {
		if strings.Contains(s, gone) {
			t.Fatalf("%s must not survive: %s", gone, s)
		}
	}
	if !strings.Contains(s, "brutal_mbps") || !strings.Contains(s, `"fingerprint":"chrome"`) {
		t.Fatalf("the legacy values must be rewritten, not dropped: %s", s)
	}
}

// Groups in lenient mode are order-independent: a selector may be rendered
// before the urltest group it names. Strict parse drops such a selector (its
// members are checked against what precedes it); lenient parse keeps it whole.
func TestLenientKeepsGroupThatNamesLaterGroup(t *testing.T) {
	ctx := lenientCtx()
	raw := `{"outbounds":[
		{"type":"selector","tag":"proxy","outbounds":["auto","a","gone"],"default":"auto"},
		{"type":"urltest","tag":"auto","outbounds":["a","b"]},
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,"uuid":"` + lenientUUID + `"},
		{"type":"vless","tag":"b","server":"5.6.7.8","server_port":443,"uuid":"` + lenientUUID + `"},
		{"type":"direct","tag":"direct"}]}`
	parsed, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, true)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	proxy := optionOfType(t, parsed, "selector")
	if proxy == nil {
		t.Fatalf("selector lost: %s", parsed)
	}
	members, _ := proxy["outbounds"].([]interface{})
	if fmt.Sprint(members) != "[auto a]" || proxy["default"] != "auto" {
		t.Fatalf("selector must keep the later group and lose only the missing tag: %s", parsed)
	}
	if optionOfType(t, parsed, "urltest") == nil {
		t.Fatalf("urltest group lost: %s", parsed)
	}
}

// A group that is dropped (here: a type this build does not know) is pruned
// from the groups that name it, and a group left without members goes too.
func TestLenientSettlesGroupsAfterDroppedOne(t *testing.T) {
	ctx := lenientCtx()
	raw := `{"outbounds":[
		{"type":"selector","tag":"proxy","outbounds":["futuregroup","a"],"default":"futuregroup"},
		{"type":"urltest","tag":"only-member","outbounds":["futuregroup"]},
		{"type":"futuregroup","tag":"futuregroup","outbounds":["a"]},
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,"uuid":"` + lenientUUID + `"},
		{"type":"direct","tag":"direct"}]}`
	parsed, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, true)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	s := string(parsed)
	if strings.Contains(s, "futuregroup") || strings.Contains(s, "only-member") {
		t.Fatalf("the dropped group and the group it alone fed must not leave references: %s", s)
	}
	proxy := optionOfType(t, parsed, "selector")
	if proxy == nil {
		t.Fatalf("selector lost: %s", s)
	}
	if members, _ := proxy["outbounds"].([]interface{}); fmt.Sprint(members) != "[a]" || proxy["default"] != "a" {
		t.Fatalf("selector must be trimmed to its live member and re-pointed at it: %s", s)
	}
}

// The control-plane subscription shape the subserver hands out: a `direct`
// leaf next to groups and wrappers, leaves the user has no credentials for
// are absent, and a provider detoured through one of them. Strict parse
// fails on the wrapper's unknown key; lenient parse keeps the profile, and
// the wrapper keeps its live member instead of vanishing with the dropped one.
func TestLenientKeepsValidHalfOfBrokenSubscription(t *testing.T) {
	ctx := lenientCtx()
	const psk = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	raw := `{"outbounds":[
		{"type":"vless","tag":"alive","server":"1.2.3.4","server_port":443,"uuid":"` + lenientUUID + `"},
		{"type":"futureproto","tag":"dead","server":"1.2.3.4"},
		{"type":"direct","tag":"direct"},
		{"type":"failover","tag":"fo","outbounds":["alive","dead"],"psk":"` + psk + `","future_wrapper_opt":true},
		{"type":"selector","tag":"pick","outbounds":["alive","dead","direct"],"default":"dead"}]}`
	parsed, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, true)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	s := string(parsed)
	for _, want := range []string{`"tag":"alive"`, `"tag":"direct"`, `"tag":"pick"`, `"tag":"fo"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("%s lost: %s", want, s)
		}
	}
	if strings.Contains(s, "future_wrapper_opt") || strings.Contains(s, `"dead"`) {
		t.Fatalf("unknown key / dropped member must not survive: %s", s)
	}
	// A selector whose default is gone falls back to its first member.
	if pick := optionOfType(t, parsed, "selector"); pick["default"] != "alive" {
		t.Fatalf("selector default must move to a live member: %s", s)
	}
}

// validateResultLenient: a document that decodes but names a dns server that
// is not there is repaired by the reference scrub, not rejected.
func TestLenientRepairsDanglingDnsRule(t *testing.T) {
	ctx := lenientCtx()
	raw := `{"outbounds":[
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,"uuid":"` + lenientUUID + `","domain_resolver":"gone"},
		{"type":"direct","tag":"direct"}],
		"dns":{"servers":[{"type":"udp","tag":"d1","server":"1.1.1.1","server_port":53}],
			"rules":[{"domain_suffix":["x.com"],"server":"gone"}]},
		"route":{"final":"a","default_domain_resolver":{"server":"gone"}}}`
	if _, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, false); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("strict parse must reject the dangling resolver reference: %v", err)
	}
	parsed, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, true)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	s := string(parsed)
	for _, gone := range []string{`"gone"`, `"domain_resolver"`, `"default_domain_resolver"`} {
		if strings.Contains(s, gone) {
			t.Fatalf("dangling reference %s survived: %s", gone, s)
		}
	}
	if !strings.Contains(s, `"tag":"d1"`) || !strings.Contains(s, `"tag":"a"`) {
		t.Fatalf("unrelated objects must be kept: %s", s)
	}
}

// The document decoder stops at the first failure, like the leaf one does. A
// section broken for another reason — a dns server of a type this build does
// not know — sorts before an unknown key in a later section, and the document
// pass used to stop there: the key survived the pruning, the dns block was
// isolated without the server, and the parse then failed on the key that had
// been there all along.
func TestLenientDropsUnknownKeyAfterFatalSection(t *testing.T) {
	ctx := lenientCtx()
	raw := `{"outbounds":[
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,"uuid":"` + lenientUUID + `"},
		{"type":"direct","tag":"direct"}],
		"dns":{"servers":[{"type":"future-dns","tag":"d","server":"1.1.1.1"},
			{"type":"udp","tag":"d2","server":"1.1.1.1","server_port":53,"future_dns_opt":1}],
			"future_dns_key":true},
		"route":{"rules":[{"zz_rule":1,"outbound":"a"},{"domain_suffix":["x.com"],"outbound":"direct"}],"zz_future":1},
		"ntp":{"enabled":false,"zz":1},
		"experimental":{"cache_file":{"enabled":true,"zz":1},"zz":2}}`
	parsed, err := parseLenient(t, ctx, raw, DefaultClientOptions(), true, true)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	s := string(parsed)
	for _, gone := range []string{"zz_future", "zz_rule", `"zz"`, "future_dns_opt", "future_dns_key", "future-dns"} {
		if strings.Contains(s, gone) {
			t.Fatalf("%s must not survive: %s", gone, s)
		}
	}
	// A single value of a listable option comes back from the engine as the
	// bare value, and an option left false is not written at all.
	for _, want := range []string{`"tag":"a"`, `"tag":"d2"`, `"domain_suffix":"x.com"`, `"ntp":{`, `"cache_file":{"enabled":true}`} {
		if !strings.Contains(s, want) {
			t.Fatalf("%s must be kept: %s", want, s)
		}
	}
}

// The section passes, on a purpose-built shape: the document is broken before
// the section (a type error no pruning repairs), the section has an unknown
// key of its own — a bare one, an object and a list of objects —, and so has
// a list element after one that is fatal, and an entry of a keyed map, one
// under a name the decoder writes quoted. Everything unknown goes, everything
// else stays as it was — including the fatal parts themselves.
func TestPruneUnknownSectionReachesPastFatalObjects(t *testing.T) {
	type leaf struct {
		Type  string `json:"type"`
		Known int    `json:"known"`
	}
	type section struct {
		Known  int             `json:"known"`
		Things []leaf          `json:"things"`
		ByName map[string]leaf `json:"by_name"`
	}
	type holder struct {
		Dead    string   `json:"dead"`
		Section *section `json:"section"`
	}
	decode := func(raw []byte) error {
		var v holder
		return SJ.UnmarshalContextDisallowUnknownFields(lenientCtx(), raw, &v)
	}
	var root map[string]interface{}
	doc := `{"dead":{"oops":1},
		"section":{"known":1,"zz":2,"zz_obj":{"known":1,"zz":3},"zz_list":[{"known":1,"zz":7}],
			"things":["str",{"type":"a","known":1,"zz":4}],
			"by_name":{"a":{"type":"a","known":1,"zz":5},"b.c":{"zz":6}}}}`
	if err := json.Unmarshal([]byte(doc), &root); err != nil {
		t.Fatal(err)
	}
	removed := pruneUnknownSection(decode, root, "section")
	sort.Strings(removed)
	want := []string{"section.by_name.a.zz", `section.by_name["b.c"].zz`, "section.things[1].zz", "section.zz", "section.zz_list", "section.zz_obj"}
	if strings.Join(removed, ",") != strings.Join(want, ",") {
		t.Fatalf("removed %v, want %v", removed, want)
	}
	got, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	const wantDoc = `{"dead":{"oops":1},"section":{"by_name":{"a":{"known":1,"type":"a"},"b.c":{}},"known":1,"things":["str",{"known":1,"type":"a"}]}}`
	if string(got) != wantDoc {
		t.Fatalf("got  %s\nwant %s", got, wantDoc)
	}
	// An unknown section key is the section's own to lose.
	unknown := map[string]interface{}{"holder": map[string]interface{}{"known": 1}}
	if removed := pruneUnknownSection(decode, unknown, "holder"); len(removed) != 1 || removed[0] != "holder" {
		t.Fatalf("removed %v, want [holder]", removed)
	}
	if len(unknown) != 0 {
		t.Fatalf("the unknown section must be gone: %v", unknown)
	}
}

// A group is trimmed when a group it names is dropped, and the trimmed group
// was never checked again: a scatter over [failover, a] lost the failover and
// kept going with one path — a wrapper the engine refuses to construct.
func TestLenientDropsGroupTrimmedPastWhatTheEngineAccepts(t *testing.T) {
	ctx := lenientCtx()
	raw := `{"outbounds":[
		{"type":"scatter","tag":"sc","paths":["fo","a"]},
		{"type":"failover","tag":"fo","outbounds":["a"]},
		{"type":"vless","tag":"a","server":"1.2.3.4","server_port":443,"uuid":"` + lenientUUID + `"},
		{"type":"direct","tag":"direct"}]}`
	// The failover has no psk: the engine refuses to construct it.
	strict, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, false)
	if err != nil {
		t.Fatalf("strict parse: %v", err)
	}
	if s := string(strict); strings.Contains(s, `"sc"`) || strings.Contains(s, `"fo"`) {
		t.Fatalf("strict parse must drop both wrappers: %s", s)
	}
	parsed, err := parseLenient(t, ctx, raw, DefaultClientOptions(), false, true)
	if err != nil {
		t.Fatalf("lenient parse: %v", err)
	}
	s := string(parsed)
	if strings.Contains(s, `"sc"`) || strings.Contains(s, `"fo"`) {
		t.Fatalf("the refused wrapper and the scatter it alone fed must not survive: %s", s)
	}
	if tags := tagsOf(t, parsed); strings.Join(tags, ",") != "a,direct" {
		t.Fatalf("the leaves must be kept, got %v", tags)
	}
}
