package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/option"
)

// parser_lenient.go — opt-in leniency for the standalone CLI (`PathologyCli
// run/build`), selected with ReadOptions.Lenient. The app import path is
// deliberately forgiving about *leaves* (filterValidLeavesJSON) but strict
// about the document: one key this build does not know inside what is decoded
// as a whole — a route or dns block, with --full-config the document itself —
// fails the whole unmarshal. The CLI has no UI to surface a partial import, so
// lenient mode
// repairs what can be repaired (drop the unknown key, keep the object) and
// degrades what cannot be (drop the object, keep the profile). Flutter never
// sets Lenient, so its behaviour is unchanged.

// The repair loops remove exactly one key per round; the limits only stop a
// pathologically mismatched document from spinning.
const (
	lenientMaxLeafPrunes = 100
	lenientMaxDocPrunes  = 500
)

// pruneUnknownFields removes from root the keys the strict decoder rejects
// with `json: unknown field`: in every outbound/endpoint object (and inbound,
// when withInbounds) first and on its own, then in every other section of the
// document and in every object it holds, then in the document as a whole.
// Returns the removed paths, in decoder notation (outbounds[0].tls.utls).
//
// The per-object passes exist because the document decoder stops at the first
// failure: a leaf that is fatal for another reason (missing field, unknown
// type) must not hide an unknown key in the leaf after it, and an unknown key
// must not cost the object around it — that is exactly what it costs the
// strict decoder, which the leaf filter and the dns isolation run. The same
// holds one level up: a dns server of an unknown type sorts before `route`,
// and a document decoded as a whole never reached an unknown key there.
func pruneUnknownFields(ctx context.Context, root map[string]interface{}, withInbounds bool) []string {
	type leafList struct {
		key    string
		decode func([]byte) error
	}
	lists := []leafList{
		{"outbounds", func(raw []byte) error { var v option.Outbound; return v.UnmarshalJSONContext(ctx, raw) }},
		{"endpoints", func(raw []byte) error { var v option.Endpoint; return v.UnmarshalJSONContext(ctx, raw) }},
	}
	if withInbounds {
		lists = append(lists, leafList{"inbounds", func(raw []byte) error { var v option.Inbound; return v.UnmarshalJSONContext(ctx, raw) }})
	}
	var removed []string
	ownPass := make(map[string]bool, len(lists))
	for _, list := range lists {
		ownPass[list.key] = true
		items, _ := root[list.key].([]interface{})
		for i, item := range items {
			m, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			for _, p := range pruneUnknownFieldsIn(m, list.decode, lenientMaxLeafPrunes) {
				removed = append(removed, fmt.Sprintf("%s[%d].%s", list.key, i, p))
			}
		}
	}
	decodeDoc := func(raw []byte) error {
		var v option.Options
		return v.UnmarshalJSONContext(ctx, raw)
	}
	for _, key := range sortedJSONKeys(root) {
		if !ownPass[key] {
			removed = append(removed, pruneUnknownSection(decodeDoc, root, key)...)
		}
	}
	return append(removed, pruneUnknownFieldsIn(root, decodeDoc, lenientMaxDocPrunes)...)
}

// pruneUnknownSection is pruneUnknownFieldsIn for one section of the document,
// decoded under its own key, in passes that each hide nothing from the next:
// the section without the objects it lists — its own keys, whatever state
// those objects are in —, then every listed object on its own, element i of a
// list (dns.servers[i]) as `{key: {list: [element]}}`, an entry of a keyed
// map as `{key: {map: {name: entry}}}`, then the section whole for whatever
// nests deeper than either reaches. The synthetic documents share their maps
// with the real one, so a deletion through them is a deletion in the document.
// Returns the removed paths.
func pruneUnknownSection(decode func([]byte) error, root map[string]interface{}, key string) []string {
	section, ok := root[key].(map[string]interface{})
	if !ok {
		return nil
	}
	// The section as the decoder is to see it first: every object it lists
	// taken out, the key that lists them kept — an unknown one is the
	// section's to lose too —, so that a listed object which is fatal hides
	// no key of the section's own.
	objects := map[string]interface{}{}
	skeleton := map[string]interface{}{}
	for name, value := range section {
		if listed, empty := listsObjects(value); listed {
			objects[name] = value
			skeleton[name] = empty
		} else {
			skeleton[name] = value
		}
	}
	removed := pruneUnknownFieldsIn(map[string]interface{}{key: skeleton}, decode, lenientMaxDocPrunes)
	// The unknown key can be the section's own: the synthetic document lost
	// it, the real one still has it.
	if len(removed) == 1 && removed[0] == key {
		delete(root, key)
		return removed
	}
	// A removed key of the section itself lives in the copy; one deeper
	// already went from the map both share.
	prefix := key + "."
	for _, p := range removed {
		if name, ok := strings.CutPrefix(p, prefix); ok && !strings.ContainsAny(name, ".[") {
			delete(section, name)
			delete(objects, name)
		}
	}
	for _, name := range sortedJSONKeys(objects) {
		prefix := prefix + name
		switch typed := objects[name].(type) {
		case []interface{}:
			// Element 0 where the decoder names it, i where the document
			// keeps it.
			from := prefix + "[0]"
			for i, item := range typed {
				m, ok := item.(map[string]interface{})
				if !ok {
					continue
				}
				for _, p := range pruneUnknownFieldsIn(map[string]interface{}{key: map[string]interface{}{name: []interface{}{m}}}, decode, lenientMaxLeafPrunes) {
					if strings.HasPrefix(p, from) {
						removed = append(removed, fmt.Sprintf("%s[%d]%s", prefix, i, strings.TrimPrefix(p, from)))
					}
				}
			}
		case map[string]interface{}:
			// The decoder writes a name with ".[]" in it quoted; the path it
			// reports is right as it is.
			from := prefix
			for _, entry := range sortedJSONKeys(typed) {
				m, ok := typed[entry].(map[string]interface{})
				if !ok {
					continue
				}
				for _, p := range pruneUnknownFieldsIn(map[string]interface{}{key: map[string]interface{}{name: map[string]interface{}{entry: m}}}, decode, lenientMaxLeafPrunes) {
					if rest, ok := strings.CutPrefix(p, from); ok && (strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "[")) {
						removed = append(removed, p)
					}
				}
			}
		}
	}
	return append(removed, pruneUnknownFieldsIn(map[string]interface{}{key: section}, decode, lenientMaxDocPrunes)...)
}

// listsObjects reports whether value is a list, or a keyed map whose entries
// are all objects — what pruneUnknownSection gives a pass of each own —, and
// the empty container to decode in its place.
func listsObjects(value interface{}) (bool, interface{}) {
	switch typed := value.(type) {
	case []interface{}:
		return true, []interface{}{}
	case map[string]interface{}:
		if len(typed) == 0 {
			return false, nil
		}
		for _, entry := range typed {
			if _, ok := entry.(map[string]interface{}); !ok {
				return false, nil
			}
		}
		return true, map[string]interface{}{}
	}
	return false, nil
}

func sortedJSONKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// pruneUnknownFieldsIn decodes node with decode and removes every key the
// decoder reports as unknown, one per round, until node decodes or fails for a
// reason that is not an unknown key. Returns the removed paths, relative to
// node; an empty result means node was already decodable or beyond repair.
func pruneUnknownFieldsIn(node map[string]interface{}, decode func([]byte) error, limit int) []string {
	var removed []string
	for len(removed) < limit {
		raw, err := json.Marshal(node)
		if err != nil {
			return removed
		}
		err = decode(raw)
		if err == nil {
			return removed
		}
		key, segments, ok := unknownField(err)
		if !ok {
			return removed
		}
		holder, ok := resolveJSONPath(node, segments)
		if !ok {
			return removed
		}
		if _, present := holder[key]; !present {
			return removed
		}
		delete(holder, key)
		removed = append(removed, joinJSONPath(segments, key))
	}
	return removed
}

// unknownField recognises the strict decoder's `json: unknown field "k"` and
// returns the key plus the path of the object holding it, relative to the
// value that was decoded (outermost first).
//
// The decoder (sing/common/json) records where an error happened by wrapping
// it in contextError links, one per decoder that took part: a struct field
// decoded in place adds its key to the same decoder's prefix, while a custom
// UnmarshalJSONContext in between starts a fresh decoder and so a fresh link.
// The full path is the concatenation of the links' prefixes, split back into
// segments by the formatter's own rules — hence a map key that itself
// contains ".[]" stays one segment (legends["a.b"]).
func unknownField(err error) (key string, segments []string, ok bool) {
	var prefixes []string
	cur := err
	// Wrappers in front of the path (fmt.Errorf("decode config: %w")).
	for cur != nil && !isContextError(cur) {
		cur = errors.Unwrap(cur)
	}
	for isContextError(cur) {
		prefix, _ := contextErrorPrefix(cur)
		prefixes = append(prefixes, prefix)
		cur = errors.Unwrap(cur)
	}
	// Plain wrappers down to the cause. A path link this deep means a wrapper
	// cut the path in two, and a partial path must not direct a delete.
	for cur != nil {
		next := errors.Unwrap(cur)
		if next == nil {
			break
		}
		if isContextError(next) {
			return "", nil, false
		}
		cur = next
	}
	if len(prefixes) == 0 || cur == nil {
		return "", nil, false
	}
	const prefix = "json: unknown field "
	msg := cur.Error()
	if !strings.HasPrefix(msg, prefix) {
		return "", nil, false
	}
	key, qErr := strconv.Unquote(strings.TrimPrefix(msg, prefix))
	if qErr != nil {
		return "", nil, false
	}
	path, split := splitContextPath(strings.Join(prefixes, "."))
	if !split {
		return "", nil, false
	}
	// The offending key itself is the innermost segment.
	if n := len(path); n > 0 && (path[n-1] == key || path[n-1] == "["+strconv.Quote(key)+"]") {
		path = path[:n-1]
	}
	return key, path, true
}

// contextErrorPrefix returns the path prefix carried by a decoder path link.
// The type is unexported in sing; reading its field through reflection is the
// only way to the path that does not depend on message wording. Should the
// upstream layout change, unknownField reports "not an unknown field", i.e.
// lenient pruning degrades to the strict behaviour — and
// TestUnknownFieldReadsDecoderErrors fails here.
func contextErrorPrefix(err error) (string, bool) {
	t := reflect.TypeOf(err)
	if t == nil || t.Kind() != reflect.Ptr || t.Elem().Kind() != reflect.Struct {
		return "", false
	}
	// Name and package live on the pointed-to type, not on the pointer.
	if elem := t.Elem(); elem.Name() != "contextError" || !strings.HasSuffix(elem.PkgPath(), "/common/json/internal/contextjson") {
		return "", false
	}
	field := reflect.ValueOf(err).Elem().FieldByName("context")
	if !field.IsValid() || field.Kind() != reflect.String {
		return "", false
	}
	return field.String(), true
}

func isContextError(err error) bool {
	_, ok := contextErrorPrefix(err)
	return ok
}

// splitContextPath splits a decoder prefix into segments resolveJSONPath
// takes, by the formatter's rules: a simple key is written as is, a key
// containing ".[]" as ["quoted"], an index as [n]; keys are separated by "."
// and a bracket follows directly. ok is false for anything else.
func splitContextPath(s string) ([]string, bool) {
	var segments []string
	for s != "" {
		i := 0
		if s[0] == '[' {
			i = 1
			if i < len(s) && s[i] == '"' {
				i++
				for i < len(s) && s[i] != '"' {
					if s[i] == '\\' {
						i++
					}
					i++
				}
				if i >= len(s) {
					return nil, false
				}
				i++
			}
			for i < len(s) && s[i] != ']' {
				i++
			}
			if i >= len(s) {
				return nil, false
			}
			i++
		} else {
			for i < len(s) && s[i] != '.' && s[i] != '[' {
				i++
			}
		}
		segments = append(segments, s[:i])
		s = s[i:]
		if s != "" && s[0] == '.' {
			s = s[1:]
		}
	}
	return segments, len(segments) > 0
}

// resolveJSONPath walks root along decoder path segments (`key`, `["quoted
// key"]`, `[index]`) and returns the object the path names.
func resolveJSONPath(root interface{}, segments []string) (map[string]interface{}, bool) {
	node := root
	for _, seg := range segments {
		switch {
		case strings.HasPrefix(seg, `["`) && strings.HasSuffix(seg, `]`):
			k, err := strconv.Unquote(seg[1 : len(seg)-1])
			if err != nil {
				return nil, false
			}
			m, ok := node.(map[string]interface{})
			if !ok {
				return nil, false
			}
			if node, ok = m[k]; !ok {
				return nil, false
			}
		case strings.HasPrefix(seg, "[") && strings.HasSuffix(seg, "]"):
			i, err := strconv.Atoi(seg[1 : len(seg)-1])
			if err != nil {
				return nil, false
			}
			list, ok := node.([]interface{})
			if !ok || i < 0 || i >= len(list) {
				return nil, false
			}
			node = list[i]
		default:
			m, ok := node.(map[string]interface{})
			if !ok {
				return nil, false
			}
			if node, ok = m[seg]; !ok {
				return nil, false
			}
		}
	}
	holder, ok := node.(map[string]interface{})
	return holder, ok
}

// joinJSONPath renders segments (plus key, when not empty) the way the
// decoder prints them.
func joinJSONPath(segments []string, key string) string {
	var b strings.Builder
	for _, seg := range append(append([]string{}, segments...), key) {
		if seg == "" {
			continue
		}
		if strings.HasPrefix(seg, "[") {
			b.WriteString(seg)
		} else {
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(seg)
		}
	}
	return b.String()
}

// validateResultLenient is validateResult for ReadOptions.Lenient. A document
// that decodes but does not build is degraded step by step — references to
// objects the profile does not have go first, then the subscription's route
// policy, then its dns block (the client template takes over) — and re-checked
// after each step. The first error is returned when nothing helps, so the
// user sees the real cause rather than the last degradation.
func validateResultLenient(ctx context.Context, options *option.Options, name string) (*option.Options, error) {
	err := CheckConfigOptions(ctx, options)
	if err == nil {
		return options, nil
	}
	root, mErr := optionsJSONMap(ctx, options)
	if mErr != nil {
		return nil, fmt.Errorf("[%s] invalid sing-box config: %w", name, err)
	}
	dropRouteRules := func(root map[string]interface{}) bool {
		route, _ := root["route"].(map[string]interface{})
		_, hasRules := route["rules"]
		_, hasSets := route["rule_set"]
		if !hasRules && !hasSets {
			return false
		}
		delete(route, "rules")
		delete(route, "rule_set")
		return true
	}
	dropKey := func(key string) func(map[string]interface{}) bool {
		return func(root map[string]interface{}) bool {
			if _, ok := root[key]; !ok {
				return false
			}
			delete(root, key)
			return true
		}
	}
	for _, step := range []struct {
		what  string
		apply func(map[string]interface{}) bool
	}{
		{"references to objects missing from the profile", func(root map[string]interface{}) bool {
			notes := ScrubDanglingReferences(root)
			for _, note := range notes {
				// One line per change, as the standalone client reports the
				// repairs it makes to the built config.
				fmt.Printf("[SingboxParser] lenient: repaired: %s\n", note)
			}
			return len(notes) > 0
		}},
		{"the subscription route rules", dropRouteRules},
		{"the subscription route block", dropKey("route")},
		{"the subscription dns block", dropKey("dns")},
	} {
		if !step.apply(root) {
			continue
		}
		fmt.Printf("[SingboxParser] lenient: dropping %s after: %v\n", step.what, err)
		repaired, dErr := optionsFromJSONMap(ctx, root)
		if dErr != nil {
			continue
		}
		if err = CheckConfigOptions(ctx, repaired); err == nil {
			return repaired, nil
		}
	}
	return nil, fmt.Errorf("[%s] invalid sing-box config: %w", name, err)
}

func optionsJSONMap(ctx context.Context, options *option.Options) (map[string]interface{}, error) {
	raw, err := options.MarshalJSONContext(ctx)
	if err != nil {
		return nil, err
	}
	var root map[string]interface{}
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	return root, nil
}

func optionsFromJSONMap(ctx context.Context, root map[string]interface{}) (*option.Options, error) {
	raw, err := json.Marshal(root)
	if err != nil {
		return nil, err
	}
	var options option.Options
	if err := options.UnmarshalJSONContext(ctx, raw); err != nil {
		return nil, err
	}
	return &options, nil
}
