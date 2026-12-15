// A failover/scatter wrapper may legally name, in the subscription, a leaf the
// build then does not emit: a leaf tagged direct/bypass/block (the builder
// appends its own direct), an IPv6 leaf in a profile that keeps none, an
// endpoint the import filter keeps and the builder drops. Nothing is wrong
// with the wrapper at import — it was checked against the subscription as
// written — so it reached the engine with the dead member still in its list,
// and the dependency resolution in box.New refused the whole profile:
//
//	dependency[direct] not found for outbound[fo]
//
// The builder is the only place that knows what survives its filters, so it
// trims the member lists against what it emits, and drops a wrapper the engine
// would reject anyway (a failover without a member, a scatter with fewer than
// two paths).
package config_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ne-tort/pathology-core/v2/config"
	"github.com/sagernet/sing-box/option"
)

// wrapperTrimLeaves: two proxies, two leaves under the builder's own names, and
// an IPv6 leaf. DefaultClientOptions keeps no IPv6 leaf (SubscriptionIPv6 is
// false), whatever the host has.
const wrapperTrimLeaves = `
    {"type":"vless","tag":"node-a","server":"198.51.100.9","server_port":443,"uuid":"` + smokeUUID + `"},
    {"type":"vless","tag":"node-b","server":"198.51.100.10","server_port":443,"uuid":"` + smokeUUID + `"},
    {"type":"direct","tag":"direct"},
    {"type":"direct","tag":"bypass"},
    {"type":"vless","tag":"node-b-ipv6","server":"198.51.100.11","server_port":443,"uuid":"` + smokeUUID + `"}`

const wrapperTrimFailover = `{"type":"failover","tag":"fo","outbounds":[%s],"psk":"` + smokePSK + `"}`
const wrapperTrimScatter = `{"type":"scatter","tag":"sc","paths":[%s]}`

// wrapperTrimProfile assembles a profile out of the leaves above, the given
// wrappers and the given endpoints.
func wrapperTrimProfile(endpoints, wrappers string) string {
	profile := `{"outbounds":[` + wrapperTrimLeaves
	if wrappers != "" {
		profile += `,` + wrappers
	}
	profile += `]`
	if endpoints != "" {
		profile += `,"endpoints":[` + endpoints + `]`
	}
	return profile + `}`
}

func wrapperTrimEndpoint(tag string) string {
	return strings.Replace(softParseWireGuardEndpoint, `"tag":"cp-wg"`, `"tag":"`+tag+`"`, 1)
}

// scatterPaths are the path lists of a scatter wrapper, for comparisons.
func scatterPaths(o *option.ScatterOutboundOptions) []string {
	return append(append(append([]string{}, o.Paths...), o.UplinkPaths...), o.DownlinkPaths...)
}

// assertWrappersValid runs the engine's own option validation on every wrapper
// the build emitted: box.New runs it on each outbound it creates.
func assertWrappersValid(t *testing.T, opts *option.Options) {
	t.Helper()
	for _, ob := range opts.Outbounds {
		switch o := ob.Options.(type) {
		case *option.FailoverOutboundOptions:
			if err := o.Validate(); err != nil {
				t.Fatalf("the build emitted a failover the engine rejects: %v", err)
			}
		case *option.ScatterOutboundOptions:
			if err := o.Validate(); err != nil {
				t.Fatalf("the build emitted a scatter the engine rejects: %v", err)
			}
		}
	}
}

func TestSmokeWrapperNamesALeafTheBuildDrops(t *testing.T) {
	for _, tc := range []struct {
		name      string
		endpoints string
		wrappers  string
		// want names the wrappers that must survive, with their member list
		// (failover: outbounds; scatter: every path list); wantWeights is the
		// path_weights of the surviving scatter when it had any.
		want        map[string][]string
		wantWeights []int
	}{
		{
			name:     "failover beside the subscription's direct",
			wrappers: strings.Replace(wrapperTrimFailover, "%s", `"node-a","node-b","direct","bypass"`, 1),
			want:     map[string][]string{"fo": {"node-a", "node-b"}},
		},
		{
			name:     "scatter beside the subscription's direct",
			wrappers: strings.Replace(wrapperTrimScatter, "%s", `"node-a","direct","node-b","bypass"`, 1),
			want:     map[string][]string{"sc": {"node-a", "node-b"}},
		},
		{
			name:     "scatter with split paths",
			wrappers: `{"type":"scatter","tag":"sc","paths":["node-a","direct"],"uplink_paths":["node-a","bypass"],"downlink_paths":["node-b","direct"]}`,
			want:     map[string][]string{"sc": {"node-a", "node-a", "node-b"}},
		},
		{
			name:        "weighted scatter keeps its weights aligned",
			wrappers:    `{"type":"scatter","tag":"sc","paths":["node-a","direct","node-b"],"path_weights":[3,9,5],"strategy":"weighted"}`,
			want:        map[string][]string{"sc": {"node-a", "node-b"}},
			wantWeights: []int{3, 5},
		},
		{
			name:     "failover names an IPv6 leaf",
			wrappers: strings.Replace(wrapperTrimFailover, "%s", `"node-a","node-b-ipv6"`, 1),
			want:     map[string][]string{"fo": {"node-a"}},
		},
		{
			name:      "failover names an IPv6 endpoint",
			endpoints: wrapperTrimEndpoint("wg-ipv6"),
			wrappers:  strings.Replace(wrapperTrimFailover, "%s", `"node-a","wg-ipv6"`, 1),
			want:      map[string][]string{"fo": {"node-a"}},
		},
		{
			name:     "failover left with nothing is dropped",
			wrappers: strings.Replace(wrapperTrimFailover, "%s", `"direct","bypass"`, 1),
			want:     map[string][]string{},
		},
		{
			name:     "scatter left with one path is dropped",
			wrappers: strings.Replace(wrapperTrimScatter, "%s", `"node-a","direct"`, 1),
			want:     map[string][]string{},
		},
		{
			name:     "scatter left with one split path is dropped",
			wrappers: `{"type":"scatter","tag":"sc","uplink_paths":["direct"],"downlink_paths":["node-a"]}`,
			want:     map[string][]string{},
		},
		{
			name:     "weighted scatter left without a weighted path is dropped",
			wrappers: `{"type":"scatter","tag":"sc","paths":["direct"],"uplink_paths":["node-a"],"downlink_paths":["node-b"],"path_weights":[3],"strategy":"weighted"}`,
			want:     map[string][]string{},
		},
		{
			name:     "scatter keeps a split pair and drops an unused path",
			wrappers: `{"type":"scatter","tag":"sc","paths":["direct"],"uplink_paths":["node-a"],"downlink_paths":["node-b"]}`,
			want:     map[string][]string{"sc": {"node-a", "node-b"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := smokeContext(t)
			opts := buildProfile(t, ctx, wrapperTrimProfile(tc.endpoints, tc.wrappers))
			// The engine first: a scatter the trim left invalid is refused here.
			if _, err := newBox(t, opts); err != nil {
				t.Fatalf("box.New rejected the built config: %v", err)
			}
			// box.New resolves no dependencies; this is the check the
			// pre-start runs, and the refusal the user saw.
			assertNoDanglingReferences(t, opts)
			assertGroupsNonEmpty(t, opts)
			assertWrappersValid(t, opts)

			got := make(map[string][]string)
			var weights []int
			for _, ob := range opts.Outbounds {
				switch o := ob.Options.(type) {
				case *option.FailoverOutboundOptions:
					got[ob.Tag] = o.Outbounds
				case *option.ScatterOutboundOptions:
					got[ob.Tag] = scatterPaths(o)
					weights = o.PathWeights
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("wrappers:\n got %v\nwant %v", got, tc.want)
			}
			if tc.wantWeights != nil && !reflect.DeepEqual(weights, tc.wantWeights) {
				t.Fatalf("path_weights must follow the paths that were removed: got %v, want %v", weights, tc.wantWeights)
			}
			// A wrapper the build dropped must not stay selectable either (every
			// wrapper in these profiles is named by its wrapperTrim* constant).
			for _, selectable := range members(opts, config.OutboundSelectTag) {
				if selectable != "fo" && selectable != "sc" {
					continue
				}
				if _, survived := tc.want[selectable]; !survived {
					t.Fatalf("a dropped wrapper is still selectable: %v", members(opts, config.OutboundSelectTag))
				}
			}
		})
	}
}
