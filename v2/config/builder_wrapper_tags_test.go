package config

import (
	"reflect"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func wrapperTagsTestInput(leafTags ...string) *option.Options {
	input := &option.Options{}
	for _, tag := range leafTags {
		input.Outbounds = append(input.Outbounds, option.Outbound{
			Type:    C.TypeVLESS,
			Tag:     tag,
			Options: &option.VLESSOutboundOptions{},
		})
	}
	input.Outbounds = append(input.Outbounds,
		option.Outbound{
			Type: C.TypeFailover,
			Tag:  "fo",
			Options: &option.FailoverOutboundOptions{
				Outbounds: append([]string(nil), leafTags...),
			},
		},
		option.Outbound{
			Type: C.TypeScatter,
			Tag:  "sc",
			Options: &option.ScatterOutboundOptions{
				Paths: append([]string(nil), leafTags...),
			},
		},
	)
	return input
}

func wrapperTagsSelector(t *testing.T, out option.Options) *option.SelectorOutboundOptions {
	t.Helper()
	for _, outbound := range out.Outbounds {
		if outbound.Tag != OutboundSelectTag {
			continue
		}
		selector, ok := outbound.Options.(*option.SelectorOutboundOptions)
		if !ok {
			t.Fatalf("select options have type %T", outbound.Options)
		}
		return selector
	}
	t.Fatal("select outbound missing")
	return nil
}

func TestWrapperTagsJoinSelectorWithoutChangingDefaultsOrBalancerPools(t *testing.T) {
	tests := []struct {
		name             string
		leafTags         []string
		wantSelectorTags []string
		wantDefault      string
	}{
		{
			// A scatter over one path is refused by the engine at creation
			// ("scatter: need at least 2 paths"), so the build drops it.
			name:             "single leaf remains the default",
			leafTags:         []string{"node-a"},
			wantSelectorTags: []string{"node-a", "fo"},
			wantDefault:      "node-a",
		},
		{
			name:             "multiple leaves keep automatic balance default",
			leafTags:         []string{"node-a", "node-b"},
			wantSelectorTags: []string{OutboundURLTestTag, OutboundRoundRobinTag, "node-a", "node-b", "fo", "sc"},
			wantDefault:      OutboundRoundRobinTag,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var out option.Options
			if err := setOutbounds(&out, wrapperTagsTestInput(test.leafTags...), DefaultClientOptions(), &map[string][]string{}); err != nil {
				t.Fatal(err)
			}
			selector := wrapperTagsSelector(t, out)
			if !reflect.DeepEqual(selector.Outbounds, test.wantSelectorTags) {
				t.Fatalf("select outbounds=%v want %v", selector.Outbounds, test.wantSelectorTags)
			}
			if selector.Default != test.wantDefault {
				t.Fatalf("select default=%q want %q", selector.Default, test.wantDefault)
			}
			for _, outbound := range out.Outbounds {
				if outbound.Tag != OutboundURLTestTag && outbound.Tag != OutboundRoundRobinTag {
					continue
				}
				balancer, ok := outbound.Options.(*option.BalancerOutboundOptions)
				if !ok {
					t.Fatalf("%s options have type %T", outbound.Tag, outbound.Options)
				}
				if !reflect.DeepEqual(balancer.Outbounds, test.leafTags) {
					t.Fatalf("%s outbounds=%v want leaves only %v", outbound.Tag, balancer.Outbounds, test.leafTags)
				}
			}
		})
	}
}

func TestWrapperTagsJoinTestModeProbePool(t *testing.T) {
	opt := DefaultClientOptions()
	opt.TestMode = true
	var out option.Options
	// Two leaves: the scatter needs both for the engine to construct it.
	if err := setOutbounds(&out, wrapperTagsTestInput("node-a", "node-b"), opt, &map[string][]string{}); err != nil {
		t.Fatal(err)
	}
	selector := wrapperTagsSelector(t, out)
	want := []string{"node-a", "node-b", "fo", "sc"}
	if !reflect.DeepEqual(selector.Outbounds, want) {
		t.Fatalf("TestMode probe pool=%v want %v", selector.Outbounds, want)
	}
	if selector.Default != "node-a" {
		t.Fatalf("TestMode default=%q want node-a", selector.Default)
	}
}

func TestTestModeSlimOutboundTagTargetsWrapper(t *testing.T) {
	for _, wrapperTag := range []string{"fo", "sc"} {
		t.Run(wrapperTag, func(t *testing.T) {
			opt := DefaultClientOptions()
			opt.TestMode = true
			opt.TestOutboundTag = wrapperTag
			var out option.Options
			if err := setOutbounds(&out, wrapperTagsTestInput("node-a", "node-b"), opt, &map[string][]string{}); err != nil {
				t.Fatal(err)
			}
			selector := wrapperTagsSelector(t, out)
			want := []string{wrapperTag}
			if !reflect.DeepEqual(selector.Outbounds, want) {
				t.Fatalf("slim TestMode probe pool=%v want %v", selector.Outbounds, want)
			}
			if selector.Default != wrapperTag {
				t.Fatalf("slim TestMode default=%q want %q", selector.Default, wrapperTag)
			}
		})
	}
}

func TestDroppedWrapperDoesNotJoinSelector(t *testing.T) {
	input := &option.Options{Outbounds: []option.Outbound{
		testVLESSLeaf("node-a"),
		pathologyLegendOutbound("path-dead", []string{"stun"}, nil),
		{
			Type:    C.TypeFailover,
			Tag:     "fo",
			Options: &option.FailoverOutboundOptions{Outbounds: []string{"path-dead"}},
		},
	}}
	out, _ := buildOutbounds(t, input)
	selector := wrapperTagsSelector(t, out)
	want := []string{"node-a"}
	if !reflect.DeepEqual(selector.Outbounds, want) {
		t.Fatalf("select outbounds=%v want %v without the dropped empty wrapper", selector.Outbounds, want)
	}
	assertGroupsReferenceLiveTags(t, out)
}
