package config

import (
	"context"
	"fmt"

	"github.com/sagernet/sing-box/option"
)

// wrapper_members.go — a failover/scatter wrapper names its members by tag,
// and the build does not emit everything a subscription may legally name:
//
//   - a leaf tagged direct, bypass or block: the builder appends its own direct;
//   - an endpoint under one of the builder's own names (PredefinedOutboundTags);
//   - an IPv6 leaf, in a profile that keeps none (no IPv6, or SubscriptionIPv6
//     off).
//
// None of that is wrong at import. The wrapper is checked there against the
// subscription as written, and box.New resolves no dependencies — they are
// resolved when the box is pre-started, so the dead member fails the whole
// profile at start:
//
//	dependency[direct] not found for outbound[fo]
//
// The builder is the only place that knows what survives its filters, so it
// owns the trim.

// trimWrapperMembers removes, from every failover/scatter wrapper, the member
// tags the build does not emit, and drops a wrapper the engine would reject
// afterwards: a failover without a member, a scatter with fewer than two paths.
// plans are the legend-parent plans expandLegendParentRefs was run with — their
// virtuals exist only once the engine expands the parent, so they count as
// emitted.
func trimWrapperMembers(ctx context.Context, outbounds []option.Outbound, endpoints []option.Endpoint, plans map[string]legendRefPlan) []option.Outbound {
	emitted := make(map[string]bool, len(outbounds)+len(endpoints)+len(plans)+2)
	for _, ob := range outbounds {
		emitted[ob.Tag] = true
	}
	for _, ep := range endpoints {
		emitted[ep.Tag] = true
	}
	for _, plan := range plans {
		for _, virtual := range plan.virtuals {
			emitted[virtual] = true
		}
	}
	// setOutboundsContext appends its own direct leaves. The selector groups it
	// synthesizes are left out on purpose: they name the wrappers, so a wrapper
	// naming one of them back would be a dependency cycle.
	emitted[OutboundDirectTag] = true
	emitted[OutboundDirectFragmentTag] = true

	kept := make([]option.Outbound, 0, len(outbounds))
	for _, ob := range outbounds {
		var removed []string
		var reason string
		switch o := ob.Options.(type) {
		case *option.FailoverOutboundOptions:
			o.Outbounds, removed = dropUnemittedTags(o.Outbounds, emitted)
			if len(o.Outbounds) == 0 {
				reason = "every member was dropped by the build"
			}
		case *option.ScatterOutboundOptions:
			removed = trimScatterPaths(o, emitted)
			reason = scatterPathsLeft(o)
		default:
			kept = append(kept, ob)
			continue
		}
		if len(removed) > 0 {
			fmt.Printf("[SingboxParser] group %q: members %s are not emitted by the build and are removed from it\n", ob.Tag, quoteTagList(removed))
		}
		if reason != "" {
			// The engine rejects the wrapper at start ("missing outbounds", "need
			// at least 2 paths"), which costs the whole profile.
			fmt.Printf("[SingboxParser] skip outbound group type=%q tag=%q: %s\n", ob.Type, ob.Tag, reason)
			parseWarningsFrom(ctx).addDrop("group", ob.Type, ob.Tag, reason)
			continue
		}
		kept = append(kept, ob)
	}
	return kept
}

// trimScatterPaths trims the three path lists of a scatter wrapper and returns
// every tag that was removed. path_weights are aligned with paths
// (validateScatterStrategy), so they follow the paths that were removed.
func trimScatterPaths(o *option.ScatterOutboundOptions, emitted map[string]bool) []string {
	paths, weights := o.Paths, o.PathWeights
	var removed []string
	o.Paths, removed = dropUnemittedTags(paths, emitted)
	if len(removed) > 0 && len(weights) == len(paths) {
		o.PathWeights = make([]int, 0, len(o.Paths))
		for i, tag := range paths {
			if emitted[tag] {
				o.PathWeights = append(o.PathWeights, weights[i])
			}
		}
	}
	var more []string
	o.UplinkPaths, more = dropUnemittedTags(o.UplinkPaths, emitted)
	removed = append(removed, more...)
	o.DownlinkPaths, more = dropUnemittedTags(o.DownlinkPaths, emitted)
	removed = append(removed, more...)
	return removed
}

// dropUnemittedTags removes the tags emitted does not declare from list and
// returns them. An untouched list is returned as it is.
func dropUnemittedTags(list []string, emitted map[string]bool) ([]string, []string) {
	var removed []string
	for _, tag := range list {
		if !emitted[tag] {
			removed = append(removed, tag)
		}
	}
	if len(removed) == 0 {
		return list, nil
	}
	kept := make([]string, 0, len(list))
	for _, tag := range list {
		if emitted[tag] {
			kept = append(kept, tag)
		}
	}
	return kept, removed
}

// scatterPathsLeft says why the engine would reject the wrapper's path lists,
// mirroring validateScatterPathOptions and validateScatterStrategy: without the
// split pair it needs two paths, with it two paths between uplink and
// downlink, and a weighted wrapper a weight to go by. "" when they pass.
func scatterPathsLeft(o *option.ScatterOutboundOptions) string {
	if len(o.UplinkPaths) == 0 && len(o.DownlinkPaths) == 0 {
		if len(o.Paths) >= 2 {
			return ""
		}
	} else if len(o.UplinkPaths)+len(o.DownlinkPaths) >= 2 {
		if o.Strategy != option.ScatterStrategyWeighted || len(o.PathWeights) > 0 {
			return ""
		}
		return "its weighted strategy is left without a path_weights entry"
	}
	if len(o.Paths)+len(o.UplinkPaths)+len(o.DownlinkPaths) == 0 {
		return "every path was dropped by the build"
	}
	return "one path is left and a scatter needs two"
}
