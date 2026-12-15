package config

// scrub.go — reference repair for a config the engine is about to receive.
//
// box.New (CheckConfigOptions) does not resolve most references: a detour or a
// group member naming nothing, a route rule routed to nothing — all pass the
// check and then abort the whole start ("dependency[x] not found for
// outbound[y]", "start dns/udp[tag]: outbound detour not found: x") or fail
// the first connection that hits the rule. Used by the standalone CLI
// (lenient mode) only; the app keeps its own compile-time guarantees.

import (
	"fmt"
	"net"
	"regexp"
	"strings"

	C "github.com/sagernet/sing-box/constant"
)

// scrubMaxRounds bounds the fixpoint; each round removes at least one object
// or reference, so it ends long before this in practice.
const scrubMaxRounds = 32

// configObjectKinds are the top-level lists whose items share the outbound tag
// namespace (as do the items themselves: "outbound"/"endpoint").
var configObjectKinds = [2]string{"outbounds", "endpoints"}

// ScrubDanglingReferences removes, from a profile document the builder is
// about to receive, every reference the engine only rejects at start — or on
// the first connection:
//
//   - an outbound/endpoint whose detour names no declared object, or closes a
//     detour cycle. The dependent is dropped, never re-detoured: a chained
//     proxy dialled on its own would leave the tunnel its author intended.
//   - group members naming no declared object, and groups left without members;
//   - route rules routed to a missing outbound, resolving through a missing
//     dns server, or naming a missing server or outbound in a matcher. A rule
//     naming an undefined rule-set loses only that name (names in one matcher
//     are OR'ed), unless that leaves it nothing to match on or the rule is
//     inverted;
//   - a route.final that names nothing: routed to the main proxy path
//     (OutboundMainDetour) when the config has one;
//   - a domain_resolver option naming no dns server;
//   - dns servers whose detour names nothing, whose resolver names nothing,
//     whose group members name nothing or cannot be in a group, and whose dns
//     dependencies close a cycle. A detour to a missing outbound is pointed at
//     the main proxy path instead: dropping the server would cascade into dns
//     rules and final, dropping only the detour would send queries direct. A
//     resolver naming nothing costs a server with an address to resolve, and
//     only the option otherwise;
//   - dns rules naming no server or an undefined rule-set, and a dns.final
//     naming none.
//
// Pathology legend virtuals ({parent}-{legend}) are engine-synthesised from a
// declared parent, so they count as declared. Logical names the builder remaps
// onto its own tags (proxy, direct, ...) are left alone: the build turns them
// into tags that exist. Returns one note per change.
func ScrubDanglingReferences(root map[string]interface{}) []string {
	return (&referenceScrubber{root: root}).run()
}

// ScrubBuiltReferences is ScrubDanglingReferences for the document the builder
// emitted. Nothing remaps a name from here on, so a logical name that survived
// the build — a dns server detour written as "direct", which the build passes
// through as it is — is moved onto the builder's tag for it when the build
// declares that tag, and otherwise counts as a dangling reference.
func ScrubBuiltReferences(root map[string]interface{}) []string {
	return (&referenceScrubber{root: root, built: true}).run()
}

// referenceScrubber is one scrub of one document: the tags a reference may
// name, as they stand in the round being run, and what the rounds changed.
type referenceScrubber struct {
	root  map[string]interface{}
	built bool
	// declared, resolvers and ruleSets are read at the start of each round, so
	// that an object removed in this round is still a legal target for the rest
	// of the round and is gone for the next one.
	declared  map[string]bool
	resolvers map[string]bool
	ruleSets  map[string]bool
	notes     []string
	changed   bool
}

func (s *referenceScrubber) run() []string {
	for round := 0; round < scrubMaxRounds; round++ {
		s.changed = false
		s.declared = declaredConfigTags(s.root)
		s.resolvers = dnsServerTags(s.root)
		route, _ := s.root["route"].(map[string]interface{})
		s.ruleSets = definedRuleSetTags(route)
		s.scrubObjects()
		s.scrubGroups()
		s.scrubRoute()
		s.scrubDNS()
		if !s.changed {
			return s.notes
		}
	}
	return s.notes
}

// note records a change; every change is one note, and a round without one is
// the last.
func (s *referenceScrubber) note(format string, args ...any) {
	s.notes = append(s.notes, fmt.Sprintf(format, args...))
	s.changed = true
}

// outboundRef reports whether a reference to an outbound may keep the name it
// has, and the tag to write it as: the name itself when it is declared, or
// when the build is still to remap it (a logical name in a profile document);
// in a built document a logical name stays only as the builder's tag for it,
// and only when the build declared that tag.
func (s *referenceScrubber) outboundRef(name string) (string, bool) {
	if name == "" || s.declared[name] {
		return name, true
	}
	if !isLogicalOutboundName(name) {
		return "", false
	}
	if !s.built {
		return name, true
	}
	mapped, reject := RemapLogicalOutbound(name)
	if reject || !s.declared[mapped] {
		return "", false
	}
	return mapped, true
}

// fixRef rewrites holder[key] to the tag its reference may keep and reports
// whether there is one. what names the reference in a note, as in
// `outbound "a" (vless) detour`.
func (s *referenceScrubber) fixRef(holder map[string]interface{}, key, what string) bool {
	name, _ := holder[key].(string)
	target, ok := s.outboundRef(strings.TrimSpace(name))
	if !ok {
		return false
	}
	if target != name {
		holder[key] = target
		s.note("re-pointed %s from %q at %q: the build did not remap the logical name", what, name, target)
	}
	return true
}

// dialerOptionKeys are the keys the engine reads as dial options. A direct
// outbound that sets none of them is, to the engine, an "empty direct
// outbound": it refuses a detour to it at start — "detour to an empty direct
// outbound makes no sense" — and means it, because dialling through it is
// what no detour does.
var dialerOptionKeys = []string{
	"bind_interface", "inet4_bind_address", "inet6_bind_address", "bind_address_no_port",
	"protect_path", "routing_mark", "reuse_addr", "netns", "connect_timeout",
	"tcp_fast_open", "tcp_multi_path", "disable_tcp_keep_alive", "tcp_keep_alive",
	"tcp_keep_alive_interval", "udp_fragment", "domain_resolver", "domain_strategy",
	"network_strategy", "network_type", "fallback_network_type", "fallback_delay",
}

// isEmptyDirectOutbound reports whether m is a direct outbound the engine
// refuses as a detour.
func isEmptyDirectOutbound(m map[string]interface{}) bool {
	if m == nil || leafType(m) != C.TypeDirect {
		return false
	}
	for _, key := range dialerOptionKeys {
		if value, ok := m[key]; ok && value != nil {
			return false
		}
	}
	return true
}

// fixDetour is fixRef for a detour, with the rule the engine adds to it.
func (s *referenceScrubber) fixDetour(holder map[string]interface{}, what string) bool {
	name, _ := holder["detour"].(string)
	name = strings.TrimSpace(name)
	target, ok := s.outboundRef(name)
	if !ok {
		return false
	}
	if s.refusesEmptyDirect(target) {
		s.dropDetour(holder, what, name)
		return true
	}
	return s.fixRef(holder, "detour", what+" detour")
}

// refusesEmptyDirect reports whether the engine refuses target as a detour at
// start: in a built document, a direct outbound that sets no dial option.
func (s *referenceScrubber) refusesEmptyDirect(target string) bool {
	return s.built && isEmptyDirectOutbound(configObjectByTag(s.root, target))
}

// dropDetour removes a detour the engine refuses at start, naming it as the
// document had it. A profile document is never touched: which outbound a
// logical name becomes is known only once the build has run, and the built
// document is scrubbed again.
func (s *referenceScrubber) dropDetour(holder map[string]interface{}, what, name string) {
	delete(holder, "detour")
	s.note("dropped %s detour %q: the engine refuses a detour to a direct outbound that sets no dial option, and without a detour it dials the same way", what, name)
}

// refNames reads a list-shaped reference field as the engine's option types
// carry it: a list — or, since a one-element list marshals as the bare name
// (badoption.Listable), a single name. single reports the latter, so that what
// is left of the list goes back in the shape it came in.
func refNames(holder map[string]interface{}, key string) (names []string, single bool) {
	switch value := holder[key].(type) {
	case string:
		return []string{value}, true
	case []interface{}:
		for _, item := range value {
			names = append(names, fmt.Sprint(item))
		}
	}
	return names, false
}

// storeRefNames writes names back in the shape refNames found them in: no key
// for none, the bare name for one that came as one, a list otherwise.
func storeRefNames(holder map[string]interface{}, key string, names []string, single bool) {
	switch {
	case len(names) == 0:
		delete(holder, key)
	case single && len(names) == 1:
		holder[key] = names[0]
	default:
		list := make([]interface{}, len(names))
		for i, name := range names {
			list[i] = name
		}
		holder[key] = list
	}
}

// refListFix is what a pass over a list of references came to.
type refListFix struct {
	live    []string    // the names that may stay, as they are to be written
	dropped []string    // the names that named nothing
	moved   [][2]string // from and to: the logical names moved onto the builder's tags
	single  bool        // the list came as a bare name
}

// fixRefList is fixRef for a list of references (group members, preferred_by).
// It does not write the list back or note anything: the caller knows what a
// removed member means where the list is.
func (s *referenceScrubber) fixRefList(names []string, ref func(string) (string, bool)) refListFix {
	var fix refListFix
	fix.live = make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		target, ok := ref(name)
		switch {
		case !ok:
			fix.dropped = append(fix.dropped, name)
		case target != name:
			fix.live = append(fix.live, target)
			fix.moved = append(fix.moved, [2]string{name, target})
		default:
			fix.live = append(fix.live, name)
		}
	}
	return fix
}

// storeRefList writes a fixed reference list back, an empty one as no key.
func storeRefList(holder map[string]interface{}, key string, fix refListFix) {
	storeRefNames(holder, key, fix.live, fix.single)
}

// scrubObjects drops the outbounds and endpoints that cannot dial.
func (s *referenceScrubber) scrubObjects() {
	for _, kind := range configObjectKinds {
		list, _ := s.root[kind].([]interface{})
		kept := make([]interface{}, 0, len(list))
		for _, item := range list {
			m, ok := item.(map[string]interface{})
			if !ok {
				kept = append(kept, item)
				continue
			}
			what := fmt.Sprintf("%s %q (%s)", strings.TrimSuffix(kind, "s"), leafTag(m), leafType(m))
			if !s.fixDetour(m, what) {
				s.note("dropped %s: its detour %q is not in this config", what, m["detour"])
				continue
			}
			if closesDetourCycle(s.root, m) {
				s.note("dropped %s: its detour closes a dependency cycle", what)
				continue
			}
			for _, key := range resolverRefKeys(m) {
				if name := resolverName(m[key]); name != "" && !s.resolvers[name] {
					delete(m, key)
					s.note("dropped %s option %s: dns server %q is not in this config", what, key, name)
				}
			}
			kept = append(kept, m)
		}
		storeConfigList(s.root, kind, list, kept)
	}
}

// scrubGroups trims the member lists of what dangles, drops the groups left
// without members and moves a default that names nothing.
func (s *referenceScrubber) scrubGroups() {
	for _, kind := range configObjectKinds {
		list, _ := s.root[kind].([]interface{})
		kept := make([]interface{}, 0, len(list))
		for _, item := range list {
			m, ok := item.(map[string]interface{})
			if !ok {
				kept = append(kept, item)
				continue
			}
			typ, tag := leafType(m), leafTag(m)
			if !isGroupType(typ) {
				kept = append(kept, m)
				continue
			}
			what := fmt.Sprintf("%s %q", typ, tag)
			hadMembers := groupHasMembers(m)
			for _, key := range groupMemberRefKeys(typ) {
				names, single := refNames(m, key)
				if len(names) == 0 {
					continue
				}
				fix := s.fixRefList(names, s.outboundRef)
				fix.single = single
				for _, name := range fix.dropped {
					s.note("removed member %q from %s: not in this config", name, what)
				}
				for _, move := range fix.moved {
					s.note("re-pointed %s member from %q at %q: the build did not remap the logical name", what, move[0], move[1])
				}
				if len(fix.dropped)+len(fix.moved) > 0 {
					storeRefList(m, key, fix)
				}
			}
			if hadMembers && !groupHasMembers(m) {
				s.note("dropped %s: no members left", what)
				continue
			}
			if def, ok := m["default"]; ok && !s.fixRef(m, "default", what+" default") {
				members, _ := m["outbounds"].([]interface{})
				if len(members) == 0 {
					delete(m, "default")
					s.note("dropped %s default %q: not in this config, and the group has no member to point at", what, def)
				} else {
					m["default"] = members[0]
					s.note("re-pointed %s default at its first live member %q: the default is not in this config", what, members[0])
				}
			}
			kept = append(kept, m)
		}
		storeConfigList(s.root, kind, list, kept)
	}
}

// scrubRoute drops the route rules that cannot be repaired in place, trims
// the rule-set names that dangle and moves a final that names nothing.
func (s *referenceScrubber) scrubRoute() {
	route, ok := s.root["route"].(map[string]interface{})
	if !ok {
		return
	}
	if rules, ok := route["rules"].([]interface{}); ok {
		live := make([]interface{}, 0, len(rules))
		for _, item := range rules {
			if m, ok := item.(map[string]interface{}); ok {
				if why := s.routeRuleDangles(m); why != "" {
					s.note("dropped route rule %s: %s", describeRule(m), why)
					continue
				}
				s.rewriteRouteRuleRefs(m)
				if s.trimRuleSets(m, "route rule") && !ruleHasMatcher(m) {
					s.note("dropped route rule %s: no matchers left", describeRule(m))
					continue
				}
			}
			live = append(live, item)
		}
		storeConfigList(route, "rules", rules, live)
	}
	if final, ok := route["final"]; ok && !s.fixRef(route, "final", "route.final") {
		if s.declared[OutboundMainDetour] {
			route["final"] = OutboundMainDetour
			s.note("route.final %q is not in this config; routed to %q instead", final, OutboundMainDetour)
		} else {
			delete(route, "final")
			s.note("dropped route.final %q: not in this config", final)
		}
	}
	for _, key := range resolverRefKeys(route) {
		if name := resolverName(route[key]); name != "" && !s.resolvers[name] {
			delete(route, key)
			s.note("dropped route.%s: dns server %q is not in this config", key, name)
		}
	}
}

// ruleAction reads a rule's action, lowercased.
func ruleAction(rule map[string]interface{}) string {
	action, _ := rule["action"].(string)
	return strings.ToLower(strings.TrimSpace(action))
}

// routeRuleDangles says why a route rule must go, or "" if it can stay. It
// changes nothing. A logical rule goes when any of its children does:
// dropping a child from an "and" rule widens what it matches.
func (s *referenceScrubber) routeRuleDangles(rule map[string]interface{}) string {
	if action := ruleAction(rule); action == "" || action == "route" {
		if name, ok := rule["outbound"].(string); ok {
			if _, ok := s.outboundRef(strings.TrimSpace(name)); !ok {
				return fmt.Sprintf("outbound %q is not in this config", name)
			}
		}
	}
	if ruleAction(rule) == "resolve" {
		// The engine fails the first connection that hits the rule.
		if name, _ := rule["server"].(string); name != "" && !s.resolvers[strings.TrimSpace(name)] {
			return fmt.Sprintf("dns server %q is not in this config", name)
		}
	}
	if why := s.matcherRefsDangle(rule); why != "" {
		return why
	}
	if why := ruleSetDangles(rule, s.ruleSets); why != "" {
		return why
	}
	if children, ok := rule["rules"].([]interface{}); ok {
		for _, item := range children {
			if child, ok := item.(map[string]interface{}); ok {
				if why := s.routeRuleDangles(child); why != "" {
					return why
				}
			}
		}
	}
	return ""
}

// rewriteRouteRuleRefs moves the references of a rule that stays onto the tags
// they may keep in a built document.
func (s *referenceScrubber) rewriteRouteRuleRefs(rule map[string]interface{}) {
	what := "route rule " + describeRule(rule)
	if action := ruleAction(rule); action == "" || action == "route" {
		if _, ok := rule["outbound"]; ok {
			s.fixRef(rule, "outbound", what+" outbound")
		}
	}
	s.rewriteMatcherRefs(rule, what)
	if children, ok := rule["rules"].([]interface{}); ok {
		for _, item := range children {
			if child, ok := item.(map[string]interface{}); ok {
				s.rewriteRouteRuleRefs(child)
			}
		}
	}
}

// matcherRefsDangles says why the matchers of a route or dns rule name
// something the config does not have, or "". These cannot be trimmed: they
// are read whole.
func (s *referenceScrubber) matcherRefsDangle(rule map[string]interface{}) string {
	names, _ := refNames(rule, "preferred_by")
	for _, name := range names {
		name = strings.TrimSpace(name)
		if _, ok := s.outboundRef(name); !ok {
			return fmt.Sprintf("outbound %q in preferred_by is not in this config", name)
		}
	}
	for _, key := range []string{"dns_server_address", "dns_search_domain"} {
		refs, _ := rule[key].(map[string]interface{})
		for tag := range refs {
			if !s.resolvers[strings.TrimSpace(tag)] {
				return fmt.Sprintf("dns server %q in %s is not in this config", tag, key)
			}
		}
	}
	return ""
}

// rewriteMatcherRefs is rewriteRouteRuleRefs for the matchers that hold
// outbound references.
func (s *referenceScrubber) rewriteMatcherRefs(rule map[string]interface{}, what string) {
	names, single := refNames(rule, "preferred_by")
	fix := s.fixRefList(names, s.outboundRef)
	fix.single = single
	if len(fix.dropped)+len(fix.moved) == 0 {
		return
	}
	for _, move := range fix.moved {
		s.note("re-pointed %s preferred_by from %q at %q: the build did not remap the logical name", what, move[0], move[1])
	}
	storeRefList(rule, "preferred_by", fix)
}

// ruleSetDangles says why a rule naming an undefined rule-set cannot be
// trimmed instead — it is inverted: fewer names in an inverted match match
// more traffic — or "".
func ruleSetDangles(rule map[string]interface{}, ruleSets map[string]bool) string {
	invert, _ := rule["invert"].(bool)
	if !invert {
		return ""
	}
	sets, _ := refNames(rule, "rule_set")
	for _, ref := range sets {
		if name := strings.TrimSpace(ref); name != "" && !ruleSets[name] {
			return fmt.Sprintf("rule-set %q is not defined in this config and the rule is inverted", name)
		}
	}
	return ""
}

// trimRuleSets removes the names of undefined rule-sets from a rule's rule_set
// matcher — the names in one matcher are OR'ed, so the rule keeps matching
// what it still can — and reports whether it changed anything. kind names the
// rule list for a note.
func (s *referenceScrubber) trimRuleSets(rule map[string]interface{}, kind string) bool {
	sets, single := refNames(rule, "rule_set")
	live := make([]string, 0, len(sets))
	changed := false
	for _, ref := range sets {
		name := strings.TrimSpace(ref)
		if name != "" && !s.ruleSets[name] {
			s.note("removed rule-set %q from %s %s: not defined in this config", name, kind, describeRule(rule))
			changed = true
			continue
		}
		live = append(live, name)
	}
	if !changed {
		return false
	}
	storeRefNames(rule, "rule_set", live, single)
	return true
}

// scrubDNS drops the dns servers and rules that cannot be repaired in place,
// and trims what dangles from the rest.
func (s *referenceScrubber) scrubDNS() {
	dns, ok := s.root["dns"].(map[string]interface{})
	if !ok {
		return
	}
	if servers, ok := dns["servers"].([]interface{}); ok {
		kept := make([]interface{}, 0, len(servers))
		for _, item := range servers {
			m, ok := item.(map[string]interface{})
			if !ok {
				kept = append(kept, item)
				continue
			}
			if s.dnsServerStays(m) {
				kept = append(kept, m)
			}
		}
		storeConfigList(dns, "servers", servers, kept)
	}
	if rules, ok := dns["rules"].([]interface{}); ok {
		live := make([]interface{}, 0, len(rules))
		for _, item := range rules {
			if m, ok := item.(map[string]interface{}); ok && !s.dnsRuleStays(m) {
				continue
			}
			live = append(live, item)
		}
		storeConfigList(dns, "rules", rules, live)
	}
	if final, _ := dns["final"].(string); final != "" && !s.resolvers[final] {
		delete(dns, "final")
		s.note("dropped dns.final %q: dns server is not in this config", final)
	}
}

// dnsServerStays says whether a dns server may stay once what could be
// repaired in place has been.
func (s *referenceScrubber) dnsServerStays(server map[string]interface{}) bool {
	typ, tag := leafType(server), leafTag(server)
	what := fmt.Sprintf("dns server %q (%s)", tag, typ)
	if typ == C.DNSTypeGroup {
		members, single := refNames(server, "servers")
		live := make([]string, 0, len(members))
		for _, ref := range members {
			name := strings.TrimSpace(ref)
			member := dnsServerByTag(s.root, name)
			switch memberType := leafType(member); {
			case member == nil:
				s.note("removed member %q from %s: not in this config", name, what)
			case memberType == C.DNSTypeFakeIP || memberType == C.DNSTypeHosts:
				// The engine refuses the group at start: a local source cannot
				// fail over the network.
				s.note("removed member %q from %s: a %s server cannot be in a group", name, what, memberType)
			default:
				live = append(live, name)
			}
		}
		if len(members) > 0 {
			if len(live) == 0 {
				s.note("dropped %s: no members left", what)
				return false
			}
			storeRefNames(server, "servers", live, single)
		}
	}
	if detour, _ := server["detour"].(string); detour != "" {
		if target, ok := s.outboundRef(strings.TrimSpace(detour)); ok {
			if s.refusesEmptyDirect(target) {
				s.dropDetour(server, what, detour)
			} else if target != detour {
				server["detour"] = target
				s.note("dns server %q detour is a name the build did not remap; re-pointed from %q at %q", tag, detour, target)
			}
		} else if s.declared[OutboundMainDetour] {
			server["detour"] = OutboundMainDetour
			s.note("dns server %q detour %q is not in this config; routed to %q instead", tag, detour, OutboundMainDetour)
		} else if s.built {
			// The start would fail on it: "outbound detour not found".
			s.note("dropped %s: its detour %q is not in this config", what, detour)
			return false
		}
	}
	if closesDNSCycle(s.root, server) {
		// The engine refuses the start: "circular server dependency".
		if typ == C.DNSTypeGroup || !dnsServerNeedsNoResolver(server) {
			s.note("dropped %s: its dns dependencies close a cycle", what)
			return false
		}
		for _, key := range resolverRefKeys(server) {
			delete(server, key)
		}
		s.note("dropped %s option domain_resolver: it closes a dependency cycle", what)
	}
	for _, key := range resolverRefKeys(server) {
		name := resolverName(server[key])
		if name == "" || s.resolvers[name] {
			continue
		}
		// The engine lists the resolver as a dependency whatever the address,
		// so the option cannot stay; a server with an address to resolve
		// cannot stay without it.
		if dnsServerNeedsNoResolver(server) {
			delete(server, key)
			s.note("dropped %s option %s: dns server %q is not in this config", what, key, name)
		} else {
			s.note("dropped %s: its %s %q is not in this config", what, resolverWord(key), name)
			return false
		}
	}
	return true
}

// dnsRuleStays says whether a dns rule may stay, its children first.
func (s *referenceScrubber) dnsRuleStays(rule map[string]interface{}) bool {
	if why := s.dnsRuleDangles(rule); why != "" {
		s.note("dropped dns rule %s: %s", describeRule(rule), why)
		return false
	}
	if children, ok := rule["rules"].([]interface{}); ok {
		live := make([]interface{}, 0, len(children))
		for _, item := range children {
			if child, ok := item.(map[string]interface{}); ok && !s.dnsRuleStays(child) {
				continue
			}
			live = append(live, item)
		}
		if len(live) == 0 {
			s.note("dropped dns rule %s: no rules left", describeRule(rule))
			return false
		}
		rule["rules"] = live
	}
	s.rewriteMatcherRefs(rule, "dns rule "+describeRule(rule))
	if s.trimRuleSets(rule, "dns rule") && !dnsRuleHasMatcher(rule) {
		s.note("dropped dns rule %s: no matchers left", describeRule(rule))
		return false
	}
	return true
}

// dnsRuleDangles is routeRuleDangles for a dns rule. The engine builds the
// dns rules at start, not in box.New, so nothing else catches these.
func (s *referenceScrubber) dnsRuleDangles(rule map[string]interface{}) string {
	switch action := ruleAction(rule); action {
	case "", "route", "evaluate":
		if name, _ := rule["server"].(string); strings.TrimSpace(name) != "" && !s.resolvers[strings.TrimSpace(name)] {
			return fmt.Sprintf("dns server %q is not in this config", name)
		}
	}
	if why := s.matcherRefsDangle(rule); why != "" {
		return why
	}
	return ruleSetDangles(rule, s.ruleSets)
}

// FailedStartObject is the config object an engine start error blames.
type FailedStartObject struct {
	// Kind is "outbound", "endpoint", "server", "rule-set" or "dns-rule".
	Kind string
	// Tag of the outbound/endpoint/dns server, or of the rule-set when the
	// error named one.
	Tag string
	// Index is the position in route.rule_set or dns.rules, -1 otherwise.
	Index int
	// Type of the outbound/endpoint as the engine reports it.
	Type string
}

var (
	// The engine names the stage and the object that failed it: "initialize
	// outbound/x[vless]: ", "start dns/udp[tag]: ", "parse dns rule[1]: ".
	startFailureRe   = regexp.MustCompile(`(?:^|: )(?:initialize|start|post-start|finish-start) (outbound|endpoint|inbound)/([A-Za-z0-9_-]+)\[([^\]]*)\]: `)
	dnsFailureRe     = regexp.MustCompile(`(?:^|: )start dns/[a-z0-9_-]+\[([^\]]*)\]: `)
	ruleSetFailureRe = regexp.MustCompile(`(?:^|: )(?:initialize|start|post-start|finish-start) rule-set\[(\d+)\]: `)
	dnsRuleFailureRe = regexp.MustCompile(`(?:^|: )(?:parse|initialize) [dD][nN][sS] rule\[(\d+)\]: `)
	dependencyRe     = regexp.MustCompile(`dependency\[([^\]]*)\] not found for (outbound|endpoint|server)\[([^\]]*)\]`)
)

// StartFailureObject inspects the error StartService returned and names the
// object to remove for a retry. ok is false when the error is not about one
// object (port in use, a listener, a service) — nothing can be dropped then.
func StartFailureObject(err error) (obj FailedStartObject, ok bool) {
	if err == nil {
		return FailedStartObject{}, false
	}
	msg := err.Error()
	if m := startFailureRe.FindStringSubmatch(msg); m != nil {
		kind, typ, tag := m[1], m[2], m[3]
		if kind == "inbound" || isGroupType(typ) || isUtilityType(typ) {
			// A listener is the user's own port; a group or a utility outbound
			// is fixed by scrubbing its references, not by removing it.
			return FailedStartObject{}, false
		}
		return FailedStartObject{Kind: kind, Tag: tag, Index: -1, Type: typ}, true
	}
	if m := dnsFailureRe.FindStringSubmatch(msg); m != nil {
		// One transport that cannot start.
		return FailedStartObject{Kind: "server", Tag: m[1], Index: -1}, true
	}
	if m := ruleSetFailureRe.FindStringSubmatch(msg); m != nil {
		return FailedStartObject{Kind: "rule-set", Index: digits(m[1])}, true
	}
	if m := dnsRuleFailureRe.FindStringSubmatch(msg); m != nil {
		return FailedStartObject{Kind: "dns-rule", Index: digits(m[1])}, true
	}
	if m := dependencyRe.FindStringSubmatch(msg); m != nil {
		// The dependency itself is gone; its dependent is what cannot start.
		return FailedStartObject{Kind: m[2], Tag: m[3], Index: -1}, true
	}
	return FailedStartObject{}, false
}

// digits reads the decimal number the engine printed in an index.
func digits(s string) int {
	index := 0
	for _, c := range s {
		index = index*10 + int(c-'0')
	}
	return index
}

// Describe names the object for a note.
func (o FailedStartObject) Describe() string {
	switch o.Kind {
	case "rule-set":
		if o.Tag != "" {
			return fmt.Sprintf("rule-set %q", o.Tag)
		}
		return fmt.Sprintf("rule-set[%d]", o.Index)
	case "dns-rule":
		return fmt.Sprintf("dns rule[%d]", o.Index)
	case "server":
		return fmt.Sprintf("dns server %q", o.Tag)
	case "outbound", "endpoint":
		if o.Type != "" {
			return fmt.Sprintf("%s %q (%s)", o.Kind, o.Tag, o.Type)
		}
		return fmt.Sprintf("%s %q", o.Kind, o.Tag)
	}
	return strings.TrimSpace(o.Kind + " " + o.Tag)
}

// isUtilityType reports whether the type names an outbound that cannot take
// the traffic anywhere: out, nowhere, or to the resolver.
func isUtilityType(typ string) bool {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "direct", "block", "dns":
		return true
	default:
		return false
	}
}

// HasProxyPath reports whether the config still has an outbound or endpoint
// that can take the traffic anywhere but out: one that is neither a group nor
// a utility outbound. Groups are not counted — they only choose among leaves —
// so a config left with a selector over direct alone says false.
func HasProxyPath(root map[string]interface{}) bool {
	for _, kind := range configObjectKinds {
		list, _ := root[kind].([]interface{})
		for _, item := range list {
			m, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			typ := leafType(m)
			if !isGroupType(typ) && !isUtilityType(typ) {
				return true
			}
		}
	}
	return false
}

// DNSServerCount counts the servers of the dns block.
func DNSServerCount(root map[string]interface{}) int {
	return len(dnsServerTags(root))
}

// PruneConfigObject removes obj from root. The caller follows up with a scrub
// for everything that referenced obj.
func PruneConfigObject(root map[string]interface{}, obj FailedStartObject) bool {
	switch obj.Kind {
	case "rule-set":
		route, ok := root["route"].(map[string]interface{})
		if !ok {
			return false
		}
		sets, _ := route["rule_set"].([]interface{})
		for i, item := range sets {
			m, _ := item.(map[string]interface{})
			var tag string
			if m != nil {
				tag = leafTag(m)
			}
			if (obj.Tag != "" && tag == obj.Tag) || (obj.Tag == "" && obj.Index >= 0 && i == obj.Index) {
				storeConfigList(route, "rule_set", sets, append(sets[:i:i], sets[i+1:]...))
				return true
			}
		}
	case "dns-rule":
		dns, ok := root["dns"].(map[string]interface{})
		if !ok || obj.Index < 0 {
			return false
		}
		rules, _ := dns["rules"].([]interface{})
		if obj.Index >= len(rules) {
			return false
		}
		storeConfigList(dns, "rules", rules, append(rules[:obj.Index:obj.Index], rules[obj.Index+1:]...))
		return true
	case "server":
		dns, ok := root["dns"].(map[string]interface{})
		if !ok || obj.Tag == "" {
			return false
		}
		servers, _ := dns["servers"].([]interface{})
		for i, item := range servers {
			m, _ := item.(map[string]interface{})
			if m != nil && leafTag(m) == obj.Tag {
				storeConfigList(dns, "servers", servers, append(servers[:i:i], servers[i+1:]...))
				return true
			}
		}
	case "outbound", "endpoint":
		if obj.Tag == "" {
			return false
		}
		kind := obj.Kind + "s"
		list, _ := root[kind].([]interface{})
		for i, item := range list {
			m, _ := item.(map[string]interface{})
			if m != nil && leafTag(m) == obj.Tag {
				storeConfigList(root, kind, list, append(list[:i:i], list[i+1:]...))
				return true
			}
		}
	}
	return false
}

// storeConfigList writes a scrubbed list back to its owner. A list that had
// items and lost the last of them takes its key along; a document's own empty
// list stays as it was written.
func storeConfigList(owner map[string]interface{}, key string, before, now []interface{}) {
	if before == nil {
		return
	}
	if len(now) > 0 {
		owner[key] = now
	} else if len(before) > 0 {
		delete(owner, key)
	}
}

// closesDetourCycle follows m's detour chain and reports whether it returns
// to m. A missing link is not a cycle: the dangling detour is reported first.
func closesDetourCycle(root map[string]interface{}, m map[string]interface{}) bool {
	start := leafTag(m)
	if start == "" {
		return false
	}
	seen := map[string]bool{start: true}
	cur := m
	for i := 0; i < scrubMaxRounds*4; i++ {
		detour, _ := cur["detour"].(string)
		if detour == "" {
			return false
		}
		if seen[detour] {
			return true
		}
		next := configObjectByTag(root, detour)
		if next == nil {
			return false
		}
		seen[detour] = true
		cur = next
	}
	return true
}

// closesDNSCycle reports whether the dns servers server depends on — the one
// resolving its address, the members of a group — lead back to it.
func closesDNSCycle(root map[string]interface{}, server map[string]interface{}) bool {
	start := leafTag(server)
	if start == "" {
		return false
	}
	seen := map[string]bool{}
	var leadsBack func(tag string) bool
	leadsBack = func(tag string) bool {
		if tag == start {
			return true
		}
		if seen[tag] {
			return false
		}
		seen[tag] = true
		next := dnsServerByTag(root, tag)
		if next == nil {
			return false
		}
		for _, dependency := range dnsServerDependencies(next) {
			if leadsBack(dependency) {
				return true
			}
		}
		return false
	}
	for _, dependency := range dnsServerDependencies(server) {
		if leadsBack(dependency) {
			return true
		}
	}
	return false
}

// dnsServerDependencies lists the dns servers a server depends on: the one
// resolving its address and, for a group, its members.
func dnsServerDependencies(server map[string]interface{}) []string {
	var dependencies []string
	for _, key := range resolverRefKeys(server) {
		if name := resolverName(server[key]); name != "" {
			dependencies = append(dependencies, name)
		}
	}
	if leafType(server) == C.DNSTypeGroup {
		members, _ := refNames(server, "servers")
		for _, name := range members {
			if name = strings.TrimSpace(name); name != "" {
				dependencies = append(dependencies, name)
			}
		}
	}
	return dependencies
}

// dnsServerNeedsNoResolver reports whether a dns server has no address a
// resolver would be asked for: none at all (local, hosts, fakeip, dhcp) or an
// IP literal.
func dnsServerNeedsNoResolver(server map[string]interface{}) bool {
	host, _ := server["server"].(string)
	host = strings.TrimSpace(host)
	if host == "" {
		return true
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return net.ParseIP(strings.Trim(host, "[]")) != nil
}

func configObjectByTag(root map[string]interface{}, tag string) map[string]interface{} {
	for _, kind := range configObjectKinds {
		list, _ := root[kind].([]interface{})
		for _, item := range list {
			m, ok := item.(map[string]interface{})
			if ok && leafTag(m) == tag {
				return m
			}
		}
	}
	return nil
}

func dnsServerByTag(root map[string]interface{}, tag string) map[string]interface{} {
	dns, _ := root["dns"].(map[string]interface{})
	if dns == nil {
		return nil
	}
	servers, _ := dns["servers"].([]interface{})
	for _, item := range servers {
		if m, ok := item.(map[string]interface{}); ok && leafTag(m) == tag {
			return m
		}
	}
	return nil
}

func groupHasMembers(group map[string]interface{}) bool {
	if leafType(group) == "scatter" {
		if paths, _ := group["paths"].([]interface{}); len(paths) > 0 {
			return true
		}
		up, _ := group["uplink_paths"].([]interface{})
		down, _ := group["downlink_paths"].([]interface{})
		return len(up) > 0 && len(down) > 0
	}
	members, _ := group["outbounds"].([]interface{})
	return len(members) > 0
}

func dnsServerTags(root map[string]interface{}) map[string]bool {
	tags := map[string]bool{}
	dns, _ := root["dns"].(map[string]interface{})
	if dns == nil {
		return tags
	}
	servers, _ := dns["servers"].([]interface{})
	for _, item := range servers {
		if m, ok := item.(map[string]interface{}); ok {
			if tag := leafTag(m); tag != "" {
				tags[tag] = true
			}
		}
	}
	return tags
}

func definedRuleSetTags(route map[string]interface{}) map[string]bool {
	tags := map[string]bool{}
	sets, _ := route["rule_set"].([]interface{})
	for _, item := range sets {
		if m, ok := item.(map[string]interface{}); ok {
			if tag := leafTag(m); tag != "" {
				tags[tag] = true
			}
		}
	}
	return tags
}

// isLogicalOutboundName reports whether the builder remaps name onto one of its
// own tags (RemapLogicalOutbound / RemapDialerDetour), so a profile document
// never has to declare it.
func isLogicalOutboundName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "proxy", "select", "lowest", "balance", "direct", "bypass":
		return true
	}
	return false
}

// declaredConfigTags lists the tags a reference may legally name: every
// outbound and endpoint tag plus the {parent}-{legend} virtuals the engine
// synthesises for a pathology legend parent.
func declaredConfigTags(root map[string]interface{}) map[string]bool {
	declared := map[string]bool{}
	for _, kind := range configObjectKinds {
		list, _ := root[kind].([]interface{})
		for _, item := range list {
			m, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			if tag := leafTag(m); tag != "" {
				declared[tag] = true
			}
			// The engine expands a virtual only for a legend that has an auth.
			if leafType(m) == C.TypePathology && pathologyLegendParent(m) {
				auth, _ := m["auth"].(map[string]interface{})
				legends, _ := m["legends"].(map[string]interface{})
				for id := range legends {
					if _, hasAuth := auth[id]; hasAuth {
						declared[leafTag(m)+"-"+id] = true
					}
				}
			}
		}
	}
	return declared
}

// resolverRefKeys lists the keys of holder that name a dns server: the 1.5
// ones, and the 1.4 one on a document the migration has not run over.
func resolverRefKeys(holder map[string]interface{}) []string {
	var keys []string
	for _, key := range []string{"domain_resolver", "default_domain_resolver", "address_resolver"} {
		if _, ok := holder[key]; ok {
			keys = append(keys, key)
		}
	}
	return keys
}

// resolverWord names the option in a note.
func resolverWord(key string) string {
	return strings.ReplaceAll(strings.TrimSuffix(key, "_resolver"), "_", " ") + " resolver"
}

// resolverName reads a domain_resolver or address_resolver value, which is
// either a dns server tag or an object naming one in "server".
func resolverName(resolver interface{}) string {
	switch v := resolver.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]interface{}:
		name, _ := v["server"].(string)
		return strings.TrimSpace(name)
	}
	return ""
}

// dnsRuleActionKeys are the keys of a dns rule that say what to do, not what
// to match (option.DNSRuleAction and the rule wrappers).
var dnsRuleActionKeys = map[string]bool{
	"type": true, "action": true, "server": true, "speculative": true, "tag": true,
	"strategy": true, "timeout": true, "disable_cache": true, "disable_optimistic_cache": true,
	"rewrite_ttl": true, "client_subnet": true, "remove_client_subnet": true, "race": true,
	"invert": true, "method": true, "no_drop": true, "mode": true,
	"rcode": true, "answer": true, "ns": true, "extra": true,
}

// ruleHasMatcher reports whether rule still has a match condition: a rule
// without one matches everything, which is not what its author wrote.
func ruleHasMatcher(rule map[string]interface{}) bool {
	for key := range rule {
		switch key {
		case "type", "action", "outbound", "invert", "server":
		default:
			return true
		}
	}
	return false
}

// dnsRuleHasMatcher is ruleHasMatcher for a dns rule; a logical rule matches
// through its children.
func dnsRuleHasMatcher(rule map[string]interface{}) bool {
	if leafType(rule) == "logical" {
		children, _ := rule["rules"].([]interface{})
		return len(children) > 0
	}
	for key := range rule {
		if !dnsRuleActionKeys[key] {
			return true
		}
	}
	return false
}

// describeRule names a rule for notes: its tag, or the matchers it uses.
func describeRule(rule map[string]interface{}) string {
	if tag := leafTag(rule); tag != "" {
		return fmt.Sprintf("%q", tag)
	}
	for _, key := range []string{"domain", "domain_suffix", "ip_cidr", "rule_set", "protocol", "port", "outbound", "server"} {
		if v, ok := rule[key]; ok {
			return fmt.Sprintf("(%s %v)", key, v)
		}
	}
	return "(unnamed)"
}
