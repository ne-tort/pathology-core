package config

import (
	context "context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/ne-tort/pathology-core/v2/hutils"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/json/badoption"
)

func normalizeBalancerStrategy(strategy string) string {
	switch strings.TrimSpace(strategy) {
	case "", "roundRobin":
		return "round-robin"
	case "lowestDelay":
		return "lowest-delay"
	case "leastLoad":
		return "least-load"
	case "stickySession":
		return "sticky-sessions"
	case "consistentHash":
		return "consistent-hashing"
	case "leastConnections":
		return "least-connections"
	case "sourceHash":
		return "source-hash"
	case "firstAlive":
		return "first-alive"
	case "round-robin", "lowest-delay", "least-load", "sticky-sessions",
		"consistent-hashing", "least-connections", "source-hash", "first-alive":
		return strategy
	default:
		// Unknown → engine-safe default for the balance outbound (distinct from `lowest`).
		return "round-robin"
	}
}

const (
	DNSRemoteTag         = "dns-remote"
	DNSRemoteTagFallback = "dns-remote-fallback" // legacy unused
	DNSLocalTag          = "dns-local"
	DNSStaticTag         = "dns-static"
	DNSBootstrapTag      = "dns-bootstrap"
	DNSDirectTag         = DNSBootstrapTag // bootstrap resolves outbound server addresses
	DNSFakeTag           = "dns-fake"
	DNSTricksDirectTag   = "dns-trick-direct" // legacy unused
	DNSMultiDirectTag    = DNSBootstrapTag
	DNSMultiRemoteTag    = DNSRemoteTag

	OutboundDirectTag = "direct §hide§"
	OutboundBypassTag = "bypass §hide§"
	// OutboundBlockTag          = "block §hide§"
	OutboundSelectTag         = "select"
	OutboundURLTestTag        = "lowest"
	OutboundRoundRobinTag     = "balance"
	OutboundDNSTag            = "dns-out §hide§"
	OutboundDirectFragmentTag = "direct-fragment §hide§"

	InboundTUNTag    = "tun-in"
	InboundMixedTag  = "mixed-in"
	InboundTProxy    = "tproxy-in"
	InboundRedirect  = "redirect-in"
	InboundDirectTag = "dns-in"
)

var (
	OutboundMainDetour     = OutboundSelectTag
	PredefinedOutboundTags = []string{OutboundDirectTag, OutboundBypassTag, OutboundSelectTag, OutboundURLTestTag, OutboundDNSTag, OutboundDirectFragmentTag}
)

// BuildConfig merges layers:
//
//	L1 plane — outbounds/endpoints + selector (setOutbounds)
//	L2 dns — subscription dns as-is, or simple/advanced client template (setDns)
//	L3 client hooks — sniff; optional hijack-dns (setRoutingOptions)
//	L4 route policy — local RoutingProfile + subscription route merge (setRoutingOptions)
func BuildConfig(ctx context.Context, hopts *ClientOptions, inputOpt *ReadOptions) (*option.Options, error) {

	input, err := ReadSingOptions(ctx, inputOpt)
	if err != nil {
		return nil, err
	}

	var options option.Options
	if hopts.EnableFullConfig {
		options.Inbounds = input.Inbounds
		options.DNS = input.DNS
		// input.Route is not assigned here: setRoutingOptions owns route
		// assembly and carries the profile's route-level fields forward (see
		// carryFullConfigRouteFields). A plain `options.Route = input.Route`
		// used to be discarded wholesale one call later.
	}

	setExperimental(&options, hopts)

	setLog(&options, hopts)
	setInbound(&options, hopts)
	staticIPs := make(map[string][]string)
	if err := setOutboundsContext(ctx, &options, input, hopts, &staticIPs); err != nil {
		return nil, err
	}
	// l3router overlays: the TUN must own the mesh prefixes before any route
	// rule can steer overlay traffic into the endpoints.
	applyL3RouterTunAddresses(&options, hopts)

	useSubDNS := input.DNS != nil && len(input.DNS.Servers) > 0 && !hopts.IgnoreSubscriptionDNS
	if useSubDNS {
		options.DNS = input.DNS
	} else if err := setDns(&options, hopts, &staticIPs); err != nil {
		return nil, err
	}

	if err := setRoutingOptions(&options, input, hopts, useSubDNS); err != nil {
		return nil, err
	}

	return &options, nil
}

func setNTP(options *option.Options) {
	options.NTP = &option.NTPOptions{
		Enabled:       true,
		ServerOptions: option.ServerOptions{ServerPort: 123, Server: "time.apple.com"},
		Interval:      badoption.Duration(12 * time.Hour),
		DialerOptions: option.DialerOptions{
			Detour: OutboundDirectTag,
		},
	}
}

func getHostnameIfNotIP(inp string) (string, error) {
	if inp == "" {
		return "", fmt.Errorf("empty hostname: %s", inp)
	}
	if net.ParseIP(strings.Trim(inp, "[]")) == nil {
		inp2 := inp
		if !strings.Contains(inp, "://") {
			inp2 = "http://" + inp
		}
		u, err := url.Parse(inp2)
		if err != nil {
			return inp, nil
		}
		if net.ParseIP(strings.Trim(u.Host, "[]")) == nil {
			return u.Host, nil
		}
	}
	return "", fmt.Errorf("not a hostname: %s", inp)
}

func isOutboundDisabled(tag string, disabled []string) bool {
	return contains(disabled, tag)
}

// reservedAutoLegendID is the legend id the builder must never turn into a
// virtual: the {parent}-auto rotation-group tag is exactly the
// {parent}-{legend} virtual tag the engine derives for a legend named "auto".
const reservedAutoLegendID = "auto"

// authorisedLegendIDs returns the sorted legend ids that actually become
// {parent}-{legend} virtual outbounds. The engine expands a legend only when an
// auth entry exists for it (option/pathology_expand.go skips the rest), and its
// own validation never requires the reverse — so this list, not po.Legends, is
// the truth the synthesized group must name.
func authorisedLegendIDs(po *option.PathologyOutboundOptions) []string {
	if po == nil {
		return nil
	}
	ids := make([]string, 0, len(po.Legends))
	for id := range po.Legends {
		if _, hasAuth := po.Auth[id]; !hasAuth {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// unauthorisedLegendIDs returns the sorted legend ids that will NOT become
// virtuals because they have no auth entry — the ids a rotation group must
// never name.
func unauthorisedLegendIDs(po *option.PathologyOutboundOptions) []string {
	if po == nil {
		return nil
	}
	ids := make([]string, 0, len(po.Legends))
	for id := range po.Legends {
		if _, hasAuth := po.Auth[id]; !hasAuth {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// legendParentUnusable reports why a pathology legend parent can contribute
// nothing to the built profile, so the builder must drop it whole rather than
// emit a group over virtuals that will not exist. Every case below is one the
// engine rejects at box.New, i.e. a profile that could not start at all:
//   - no authorised legend. The engine expands a virtual only per auth entry,
//     so there is nothing to dial, and it rejects the parent itself ("legends
//     require at least one auth entry"). This is why the parent cannot simply
//     be kept while the rotation group is omitted.
//   - an auth entry with no legend ("auth[x] missing legends entry").
//   - a legend named "auto" WITH auth: its virtual tag is precisely the
//     synthesized {parent}-auto group tag. adapter/outbound/manager.go replaces
//     duplicate tags instead of erroring, so the group used to name itself and
//     self-dial/hang.
//
// parser_soft.checkPathologyLegends mirrors these at import time; this is the
// start-path backstop for a profile that was already persisted.
func legendParentUnusable(po *option.PathologyOutboundOptions, parent string) (string, bool) {
	if po == nil {
		return "", false
	}
	for id := range po.Legends {
		if !strings.EqualFold(strings.TrimSpace(id), reservedAutoLegendID) {
			continue
		}
		if _, hasAuth := po.Auth[id]; hasAuth {
			return fmt.Sprintf("legend id %q is reserved for the synthesized rotation group %q: its virtual tag would be the same string", id, parent+"-"+reservedAutoLegendID), true
		}
	}
	if len(authorisedLegendIDs(po)) == 0 {
		return "no legend has an auth entry, so the engine expands no virtual outbound and rejects this parent (add auth for every legend, or drop the legends block)", true
	}
	if orphan := authWithoutLegendIDs(po); len(orphan) > 0 {
		return fmt.Sprintf("auth %s has no legends entry and the engine rejects the parent for it", quoteTagList(orphan)), true
	}
	return "", false
}

// authWithoutLegendIDs returns the sorted auth keys that name no legend.
func authWithoutLegendIDs(po *option.PathologyOutboundOptions) []string {
	if po == nil {
		return nil
	}
	ids := make([]string, 0, len(po.Auth))
	for id := range po.Auth {
		if _, ok := po.Legends[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// warnLegendParentNotEmitted surfaces a legend parent that produced no rotation
// group. Silent skipping is what made Defect A invisible: the leaf passed parse
// validation in isolation and died at box.New. The record goes through the same
// parse-warning channel as every other soft-parse drop so the UI can surface it.
func warnLegendParentNotEmitted(ctx context.Context, tag, reason string) {
	fmt.Printf("[SingboxParser] pathology legend parent %q: %s\n", tag, reason)
	parseWarningsFrom(ctx).addDrop("outbound", C.TypePathology, tag, reason)
}

// setOutbounds is the context-free entry point: callers that do not carry a
// parse-warning collector (tests, helpers) still build, they just lose the UI
// snackbar text. BuildConfig goes through setOutboundsContext so legend-parent
// warnings reach the same channel as every other soft-parse drop.
func setOutbounds(options *option.Options, input *option.Options, opt *ClientOptions, staticIPs *map[string][]string) error {
	return setOutboundsContext(context.Background(), options, input, opt, staticIPs)
}

func setOutboundsContext(ctx context.Context, options *option.Options, input *option.Options, opt *ClientOptions, staticIPs *map[string][]string) error {
	var outbounds []option.Outbound
	var endpoints []option.Endpoint
	var tags []string
	// rotationTags are first-alive groups synthesized for pathology legend
	// parents: user-selectable (selector), but never members of lowest/balance
	// (a rotation group is not an exit leaf).
	var rotationTags []string
	// wrapperTags are engine-1.5 group wrappers (failover/scatter) imported from
	// a subscription: kept for selection, never treated as dialable leaves.
	var wrapperTags []string
	// legendParentVirtuals maps a legend-parent tag to the tags that replace it
	// at engine start (nil = the parent was dropped whole). Any surviving
	// reference to it — a wrapper's member list, a chain detour — must be
	// rewritten before the engine deletes the parent, otherwise box.New fails
	// with "dependency[...] not found" (proved by the engine's
	// pathology_legend_group_lx test).
	legendParentVirtuals := make(map[string]legendRefPlan)
	// skippedLegendParents names legend parents that produced no rotation group
	// (no authorised legend / reserved group tag). Tracked so the Direct-fallback
	// guard can explain itself instead of blaming the IPv6/disabled filters.
	var skippedLegendParents []string
	OutboundMainDetour = OutboundSelectTag
	detours := resolvedChainDetours(opt.Chain)
	knownExits := chainKnownExitSet(input)
	keepIPv6 := KeepIPv6Leaves(hasUsableGlobalIPv6(), opt.SubscriptionIPv6)
	// TestEngine must probe the same leaf set the UI shows; do not drop IPv6 leaves
	// based on the main core's SubscriptionIPv6 / OS probe.
	if opt.TestMode {
		keepIPv6 = true
	}
	// l3router underlay outbounds carry the mesh transport; they are dialed by
	// the endpoint, not picked as proxies.
	meshUnderlayTags := l3routerUnderlayTags(input.Endpoints)
	for _, out := range input.Outbounds {

		if contains(PredefinedOutboundTags, out.Tag) {
			continue
		}
		if !keepIPv6 && IsIPv6Leaf(out.Tag, outboundServerHost(out)) {
			continue
		}
		outbound, err := patchOutbound(out, *opt, staticIPs)
		if err != nil {
			return err
		}
		out = *outbound
		if exit := chainExitFor(out.Tag, detours, knownExits); exit != "" {
			out = applyDetourToOutbound(out, exit)
		}

		switch out.Type {
		case C.TypeBlock, C.TypeDNS:
			continue
		case C.TypeSelector, C.TypeURLTest, C.TypeBalancer:
			continue
		case "failover", "scatter":
			// Engine-1.5 group wrappers: they wrap leaves (failover.outbounds,
			// scatter.paths/uplink_paths/downlink_paths) and only dial through
			// their members. Appending their tag to `tags` would put the wrapper
			// itself into lowest/balance, i.e. a "leaf" that can never be
			// dialed directly — the config agent then resolves it through the
			// group's Selected() and a dead group silently takes the whole
			// selection with it. They stay in `outbounds` (so a chain exit or a
			// user selection can still name them) but never in the leaf lists.
			if contains([]string{"direct", "bypass", "block"}, out.Tag) {
				continue
			}
			outbounds = append(outbounds, out)
			wrapperTags = append(wrapperTags, out.Tag)
			continue
		case "custom": // LX-STUB: C.TypeCustom absent in sing-box-lx
			continue
		case "punnel": // reverse provider — keep outbound, never a dialable leaf
			// ExpandPunnel removes the parent tag; putting it in lowest/balance
			// would yield dependency[…punnel…] not found for outbound[lowest].
			//
			// Drop provider clones whose detour is an IPv6 leaf when IPv6 leaves
			// are filtered — otherwise start fails with dependency[…-ipv6] not
			// found (legacy subs that node-expanded punnel via detour {node:suffix}).
			if !keepIPv6 && dialerDetourIsIPv6Leaf(out.Options) {
				continue
			}
			// The side box must not run a second provider: the hub keeps one
			// session and replaces it on every auth, so a TestEngine provider
			// ping-pongs the main core's session for the whole probe window.
			if opt.TestMode {
				continue
			}
			outbounds = append(outbounds, out)
			continue
		case C.TypePathology:
			// Legend parent: box.ExpandPathologyOutbounds replaces it with
			// {parent}-{legend} virtuals at engine start, so the parent tag
			// must not land in lowest/balance (same dangling-dependency trap
			// as punnel). A pathology outbound WITHOUT legends is a plain leaf.
			if po, ok := out.Options.(*option.PathologyOutboundOptions); ok && po != nil && len(po.Legends) > 0 {
				// Failure-rotation group over the legend virtuals: the CP emits
				// only the parent; the group's members ({parent}-{legend}) exist
				// after the engine's ExpandPathologyOutbounds (box.New expands
				// before resolving dependencies, proven by the engine's
				// pathology_legend_group test).
				//
				// Only legends WITH an auth entry become virtuals: the engine's
				// expand skips legends without auth (option/pathology_expand.go
				// "if !hasAuth { continue }"). Naming every legend here is the P0
				// start failure — balancer.Start() then reports
				// "outbound N not found: {parent}-{legend}" and box.New fails, so
				// the whole profile cannot start.
				legendIDs := authorisedLegendIDs(po)
				if reason, unusable := legendParentUnusable(po, out.Tag); unusable {
					// Nothing usable can come out of this parent, so it is
					// dropped whole — not just the group. Keeping it would still
					// kill the profile: the engine rejects the parent itself at
					// box.New ("legends require at least one auth entry"), and a
					// legend named "auto" makes its virtual tag identical to the
					// group tag. Either way nothing may reference it, and the
					// warning reaches the UI through the parse-warning channel.
					warnLegendParentNotEmitted(ctx, out.Tag, "dropped: "+reason)
					skippedLegendParents = append(skippedLegendParents, out.Tag+": "+reason)
					legendParentVirtuals[out.Tag] = legendRefPlan{dropped: true}
					continue
				}
				// The parent tag itself is never dialable: ExpandPathologyOutbounds
				// replaces it with the virtuals and drops the parent, so the tag
				// must not land in tags or lowest/balance either.
				outbounds = append(outbounds, out)
				if unauthorised := unauthorisedLegendIDs(po); len(unauthorised) > 0 {
					// Auth present but a legend lacks it. parser_soft rejects
					// that leaf, so this only reaches the start path for an
					// already-persisted profile: log it, but do not mark the
					// surviving parent as dropped.
					fmt.Printf("[SingboxParser] pathology legend parent %q: legend %s has no auth entry and is left out of the rotation group (the engine expands no virtual for it)\n", out.Tag, quoteTagList(unauthorised))
				}
				virtuals := make([]string, 0, len(legendIDs))
				for _, id := range legendIDs {
					virtuals = append(virtuals, out.Tag+"-"+id)
				}
				groupTag := out.Tag + "-auto"
				outbounds = append(outbounds, option.Outbound{
					Type: C.TypeBalancer,
					Tag:  groupTag,
					Options: &option.BalancerOutboundOptions{
						Strategy:                  "first-alive",
						Outbounds:                 virtuals,
						InterruptExistConnections: true,
					},
				})
				rotationTags = append(rotationTags, groupTag)
				legendParentVirtuals[out.Tag] = legendRefPlan{virtuals: virtuals}
				continue
			}
			if contains([]string{"direct", "bypass", "block"}, out.Tag) {
				continue
			}
			if !strings.Contains(out.Tag, "§hide§") && !isOutboundDisabled(out.Tag, opt.DisabledOutboundTags) && !isMeshUnderlayTag(meshUnderlayTags, out.Tag) {
				tags = append(tags, out.Tag)
			}
			outbounds = append(outbounds, out)
		default:

			if contains([]string{"direct", "bypass", "block"}, out.Tag) {
				continue
			}
			if !strings.Contains(out.Tag, "§hide§") && !isOutboundDisabled(out.Tag, opt.DisabledOutboundTags) && !isMeshUnderlayTag(meshUnderlayTags, out.Tag) {
				tags = append(tags, out.Tag)
			}
			outbounds = append(outbounds, out)
		}
	}

	for _, end := range input.Endpoints {
		if contains(PredefinedOutboundTags, end.Tag) {
			continue
		}
		if isL3RouterEndpoint(&end) {
			// An l3router endpoint is a network interface, never a proxy leaf:
			// its tag stays out of the pool lists below. The side TestEngine
			// skips it entirely — a second underlay session replaces the main
			// core's on the hub (same trap as punnel).
			if opt.TestMode {
				continue
			}
			if isV6, known := l3routerFamilyV6(&end); known && isV6 && !keepIPv6 {
				continue
			}
			if isOutboundDisabled(end.Tag, opt.DisabledOutboundTags) {
				continue
			}
			out, err := patchEndpoint(&end, *opt, staticIPs)
			if err != nil {
				return err
			}
			endpoints = append(endpoints, *out)
			continue
		}
		if !keepIPv6 && IsIPv6Leaf(end.Tag, "") {
			continue
		}

		out, err := patchEndpoint(&end, *opt, staticIPs)
		if err != nil {
			return err
		}
		if exit := chainExitFor(out.Tag, detours, knownExits); exit != "" {
			applyDetourToEndpoint(out, exit)
		}

		if !strings.Contains(out.Tag, "§hide§") && !isOutboundDisabled(out.Tag, opt.DisabledOutboundTags) {
			tags = append(tags, out.Tag)
		}

		endpoints = append(endpoints, *out)
	}

	// An l3router endpoint dials through its mesh transport outbound; if that
	// outbound was filtered out, keeping the endpoint fails the whole profile at
	// box.New ("dependency[...] not found").
	endpoints = dropL3RouterEndpointsWithDeadDetour(endpoints, outbounds)

	// A legend parent is replaced by its virtuals at engine start, so every
	// reference to it must be rewritten here or the engine cannot resolve it.
	outbounds = expandLegendParentRefs(ctx, outbounds, legendParentVirtuals)
	endpoints = expandLegendParentRefsInEndpoints(ctx, endpoints, legendParentVirtuals)

	// The filters above drop leaves a kept wrapper may still name (see
	// trimWrapperMembers). This has to follow the legend rewrite: the virtuals
	// it puts into a member list are the tags the engine will have.
	outbounds = trimWrapperMembers(ctx, outbounds, endpoints, legendParentVirtuals)

	// The rewrite can drop a wrapper whose members all disappeared with their
	// legend parent. Selector/TestMode membership must follow the post-expansion
	// outbound set, or it would add the empty wrapper back as a dangling tag.
	liveOutbounds := make(map[string]bool, len(outbounds))
	for _, outbound := range outbounds {
		liveOutbounds[outbound.Tag] = true
	}
	keptWrapperTags := wrapperTags[:0]
	for _, tag := range wrapperTags {
		if liveOutbounds[tag] {
			keptWrapperTags = append(keptWrapperTags, tag)
		}
	}
	wrapperTags = keptWrapperTags

	// WARP nodes live in a dedicated local profile (Flutter WarpAutoProfileSync).
	// Do not mix them into other profiles — multi-select merge covers composition.
	// Empty ConnectionTestUrls means latency checks are disabled — do not backfill
	// from ConnectionTestUrl (that singular is DNS/compat only).
	// urlTest := option.Outbound{
	// 	Type: C.TypeURLTest,
	// 	Tag:  OutboundURLTestTag,
	// 	Options: &option.URLTestOutboundOptions{
	// 		Outbounds: tags,
	// 		URL:       opt.ConnectionTestUrl,
	// 		URLs:      opt.ConnectionTestUrls,
	// 		Interval:  badoption.Duration(opt.URLTestInterval.Duration()),
	// 		// IdleTimeout: badoption.Duration(opt.URLTestIdleTimeout.Duration()),
	// 		Tolerance:                 1,
	// 		IdleTimeout:               badoption.Duration(opt.URLTestInterval.Duration().Nanoseconds() * 3),
	// 		InterruptExistConnections: true,
	// 	},
	// }
	// Preferred node from subscription marker (exact tag, not the marker alone).
	preferred := ""
	for _, tag := range tags {
		if strings.Contains(tag, "§default§") {
			preferred = tag
			break
		}
	}

	// TestMode (side TestEngine): omit balancers; select = leaves only.
	if opt.TestMode {
		// rotationTags join the probe pool too: the legend-set group (and the
		// virtuals behind it) must be visible to the TestEngine, otherwise a
		// pathology-only profile probes an empty pool here.
		selectTags := append([]string{}, tags...)
		selectTags = append(selectTags, rotationTags...)
		selectTags = append(selectTags, wrapperTags...)
		if slim := strings.TrimSpace(opt.TestOutboundTag); slim != "" {
			found := false
			for _, t := range selectTags {
				if t == slim {
					found = true
					break
				}
			}
			if found {
				selectTags = []string{slim}
			}
		}
		defaultSelect := ""
		if len(selectTags) > 0 {
			defaultSelect = selectTags[0]
		}
		if preferred != "" {
			for _, t := range selectTags {
				if t == preferred {
					defaultSelect = preferred
					break
				}
			}
		}
		if len(selectTags) == 0 {
			return fmt.Errorf("test mode: no probe outbounds (refusing Direct fallback)")
		}
		selector := option.Outbound{
			Type: C.TypeSelector,
			Tag:  OutboundSelectTag,
			Options: &option.SelectorOutboundOptions{
				Outbounds:                 selectTags,
				Default:                   defaultSelect,
				InterruptExistConnections: true,
			},
		}
		options.Endpoints = endpoints
		options.Outbounds = append(
			[]option.Outbound{selector},
			append(outbounds,
				option.Outbound{
					Tag:     OutboundDirectTag,
					Type:    C.TypeDirect,
					Options: &option.DirectOutboundOptions{},
				},
				option.Outbound{
					Tag:  OutboundDirectFragmentTag,
					Type: C.TypeDirect,
					Options: &option.DirectOutboundOptions{
						DialerOptions: option.DialerOptions{
							AbstractDialerOptions: option.AbstractDialerOptions{
								TCPFastOpen: false,
							},
						},
					},
				},
			)...,
		)
		return nil
	}

	// Two balancers as selectable modes under `select` (not route.final):
	//   lowest  — lowest-delay (latency)
	//   balance — user strategy (round-robin / least-load / sticky / first-alive / …); SPEC 102
	// lx balancer.default: pin while Alive; Dead → strategy among the rest.
	// Shared tuning: user probe interval / rate-limit / URLs drive both
	// balancers; `expected` trims only the user-strategy candidate pool.
	var balancerInterval, balancerIdle, balancerProbeDelay badoption.Duration
	if opt.BalancerIntervalS > 0 {
		balancerInterval = badoption.Duration(time.Duration(opt.BalancerIntervalS) * time.Second)
		// Engine requires idle_timeout >= interval; give the checker a few
		// quiet rounds of headroom without probing forever when unused.
		balancerIdle = balancerInterval * 4
	}
	if opt.BalancerTestDelayMs > 0 {
		balancerProbeDelay = badoption.Duration(time.Duration(opt.BalancerTestDelayMs) * time.Millisecond)
	}
	var probeLinks badoption.Listable[string]
	if len(opt.ConnectionTestUrls) > 0 {
		probeLinks = badoption.Listable[string](opt.ConnectionTestUrls)
	} else if opt.ConnectionTestUrl != "" {
		probeLinks = badoption.Listable[string]{opt.ConnectionTestUrl}
	}
	var balanceExpected uint
	if opt.BalancerCandidates > 0 {
		balanceExpected = uint(opt.BalancerCandidates)
	}
	// lowest/balance probe DIALABLE leaves. A pathology legend parent is not one
	// (the engine replaces it with {parent}-{legend} virtuals), so the rotation
	// group is what a pathology-only profile can actually dial — and with an
	// empty member list box.New rejects the whole config with
	// "initialize outbound[1]: missing tags", because both balancers are appended
	// unconditionally. So: leaves when there are any, rotation groups only as the
	// fallback pool.
	balancerTags := tags
	if len(balancerTags) == 0 {
		balancerTags = rotationTags
	}
	lowestOpts := &option.BalancerOutboundOptions{
		Outbounds:                 balancerTags,
		Default:                   preferred,
		Strategy:                  "lowest-delay",
		DelayAcceptableRatio:      2,
		Tolerance:                 1,
		InterruptExistConnections: true,
		Interval:                  balancerInterval,
		IdleTimeout:               balancerIdle,
		ProbeDelay:                balancerProbeDelay,
		URLs:                      probeLinks,
	}
	balanceOpts := &option.BalancerOutboundOptions{
		Outbounds:                 balancerTags,
		Default:                   preferred,
		Strategy:                  normalizeBalancerStrategy(opt.BalancerStrategy),
		DelayAcceptableRatio:      2,
		Tolerance:                 1,
		InterruptExistConnections: true,
		Interval:                  balancerInterval,
		IdleTimeout:               balancerIdle,
		ProbeDelay:                balancerProbeDelay,
		URLs:                      probeLinks,
		Expected:                  balanceExpected,
	}
	urlTest := option.Outbound{
		Type:    C.TypeBalancer,
		Tag:     OutboundURLTestTag,
		Options: lowestOpts,
	}
	balancer := option.Outbound{
		Type:    C.TypeBalancer,
		Tag:     OutboundRoundRobinTag,
		Options: balanceOpts,
	}

	// Traffic path: route.final → select → (balance|lowest|node) → nodes.
	// Keep final on select so UI/SelectOutbound can switch modes and nodes.
	// rotationTags counts as selectable output: a pathology legend parent is not
	// a leaf (the engine expands it into {parent}-{legend} virtuals), so a
	// pathology-only profile would otherwise fall into the Direct-fallback guard
	// and refuse to build.
	if len(tags) == 0 && len(rotationTags) == 0 {
		// Never silently turn a VPN profile into Direct. Only allow Direct-only
		// when the input itself had no proxy leaves (explicit Direct / empty stub).
		if n := countInputProxyLeaves(input); n > 0 {
			// Every leaf was a legend parent we could not group: name the real
			// cause instead of blaming the IPv6/disabled filters.
			if len(skippedLegendParents) == n {
				return fmt.Errorf("refusing Direct fallback: every proxy leaf is a pathology legend parent without a usable rotation group (%s)", strings.Join(skippedLegendParents, "; "))
			}
			return fmt.Errorf("refusing Direct fallback: %d proxy leaf(ves) were dropped (IPv6 filter, disabled tags, or parse)", n)
		}
		selector := option.Outbound{
			Type: C.TypeSelector,
			Tag:  OutboundSelectTag,
			Options: &option.SelectorOutboundOptions{
				Outbounds:                 []string{OutboundDirectTag},
				Default:                   OutboundDirectTag,
				InterruptExistConnections: true,
			},
		}
		options.Endpoints = endpoints
		options.Outbounds = append(
			[]option.Outbound{selector},
			append(outbounds,
				option.Outbound{
					Tag:     OutboundDirectTag,
					Type:    C.TypeDirect,
					Options: &option.DirectOutboundOptions{},
				},
				option.Outbound{
					Tag:  OutboundDirectFragmentTag,
					Type: C.TypeDirect,
					Options: &option.DirectOutboundOptions{
						DialerOptions: option.DialerOptions{
							AbstractDialerOptions: option.AbstractDialerOptions{
								TCPFastOpen: false,
							},
						},
					},
				},
			)...,
		)
		return nil
	}

	defaultSelect := ""
	if len(tags) > 0 {
		defaultSelect = tags[0]
	}
	selectorTags := append([]string{}, tags...)
	selectorTags = append(selectorTags, rotationTags...)
	selectorTags = append(selectorTags, wrapperTags...)
	if len(tags) > 1 {
		selectorTags = append([]string{urlTest.Tag, balancer.Tag}, selectorTags...)
		defaultSelect = balancer.Tag // auto load-balance until user picks otherwise
	}
	if defaultSelect == "" && len(rotationTags) > 0 {
		// pathology-only profile: the rotation group is the only dialable exit.
		defaultSelect = rotationTags[0]
	}
	if preferred != "" {
		defaultSelect = preferred // explicit §default§ wins over auto balance
	}

	selector := option.Outbound{
		Type: C.TypeSelector,
		Tag:  OutboundSelectTag,
		Options: &option.SelectorOutboundOptions{
			Outbounds:                 selectorTags,
			Default:                   defaultSelect,
			InterruptExistConnections: true,
		},
	}
	outbounds = append([]option.Outbound{selector, urlTest, balancer}, outbounds...)
	options.Endpoints = endpoints
	options.Outbounds = append(
		outbounds,
		[]option.Outbound{
			{
				Tag:     OutboundDirectTag,
				Type:    C.TypeDirect,
				Options: &option.DirectOutboundOptions{},
			},
			{
				Tag:  OutboundDirectFragmentTag,
				Type: C.TypeDirect,
				Options: &option.DirectOutboundOptions{
					DialerOptions: option.DialerOptions{
						AbstractDialerOptions: option.AbstractDialerOptions{
							TCPFastOpen: false,
						},
					},
				},
			},
		}...,
	)

	return nil
}

// countInputProxyLeaves counts user proxy outbounds/endpoints in the profile pool
// before setOutbounds filtering (IPv6 / disabled / groups).
func countInputProxyLeaves(input *option.Options) int {
	if input == nil {
		return 0
	}
	n := 0
	for _, out := range input.Outbounds {
		switch out.Type {
		case C.TypeBlock, C.TypeDNS, C.TypeSelector, C.TypeURLTest, C.TypeBalancer:
			continue
		case C.TypeDirect:
			if contains([]string{"direct", "bypass", "block"}, out.Tag) || strings.Contains(out.Tag, "§hide§") {
				continue
			}
			n++
		default:
			if contains([]string{"direct", "bypass", "block"}, out.Tag) || strings.Contains(out.Tag, "§hide§") {
				continue
			}
			if contains(PredefinedOutboundTags, out.Tag) {
				continue
			}
			n++
		}
	}
	for _, end := range input.Endpoints {
		if contains(PredefinedOutboundTags, end.Tag) || strings.Contains(end.Tag, "§hide§") {
			continue
		}
		// An l3router endpoint is an overlay interface, not a proxy exit: a
		// mesh-only profile must fall through to the Direct-only branch instead
		// of tripping the "refusing Direct fallback" guard.
		if isL3RouterEndpoint(&end) {
			continue
		}
		n++
	}
	return n
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func setExperimental(options *option.Options, hopt *ClientOptions) {
	cachePath := "data/clash.db"
	if p := strings.TrimSpace(hopt.CacheFilePath); p != "" {
		cachePath = p
	}
	enableCache := hopt.EnableCacheFile
	if hopt.TestMode {
		// Side TestEngine always needs its own cache file (separate path).
		enableCache = true
	}
	exp := &option.ExperimentalOptions{
		CacheFile: &option.CacheFileOptions{
			Enabled:     enableCache,
			Path:        cachePath,
			StoreFakeIP: enableCache && hopt.CacheFileStoreFakeIP,
			StoreDNS:    enableCache && hopt.CacheFileStoreDNS,
		},
		// LX-STUB: MonitoringOptions (URL-test monitor) absent in sing-box-lx ExperimentalOptions
	}
	// Clash API retired: builds omit with_clash_api; never emit experimental.clash_api.
	_ = hopt.EnableClashApi
	_ = hopt.ClashApiPort
	_ = hopt.ClashApiSecret
	options.Experimental = exp
}

func setLog(options *option.Options, opt *ClientOptions) {
	logOutput := opt.LogFile
	logDisabled := strings.TrimSpace(logOutput) == ""
	options.Log = &option.LogOptions{
		Level:        opt.LogLevel,
		Output:       logOutput,
		Disabled:     logDisabled,
		Timestamp:    false,
		DisableColor: true,
	}
}

// hasUsableGlobalIPv6 reports a non-loopback, non-link-local IPv6 on an UP iface.
// Used for IPv6 leaf filtering so UI and connect stay aligned (loopback alone is not enough).
// Excludes Teredo / 6to4 / ULA — same policy as Flutter OsIpv6 (Windows Teredo ≠ WAN IPv6).
func hasUsableGlobalIPv6() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if strings.Contains(name, "teredo") ||
			strings.Contains(name, "6to4") ||
			strings.Contains(name, "isatap") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if !isUsableGlobalIPv6Addr(ip) {
				continue
			}
			return true
		}
	}
	return false
}

func isUsableGlobalIPv6Addr(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	// ULA fc00::/7 (Go IsPrivate covers IPv6 ULA).
	if ip.IsPrivate() {
		return false
	}
	return !isIPv6TransitionTunnel(ip)
}

// Teredo 2001:0::/32 and 6to4 2002::/16 are not real ISP IPv6.
func isIPv6TransitionTunnel(ip net.IP) bool {
	v6 := ip.To16()
	if v6 == nil {
		return false
	}
	// Teredo 2001:0000::/32
	if v6[0] == 0x20 && v6[1] == 0x01 && v6[2] == 0x00 && v6[3] == 0x00 {
		return true
	}
	// 6to4 2002::/16
	if v6[0] == 0x20 && v6[1] == 0x02 {
		return true
	}
	return false
}

func isIPv6Supported() bool {
	// Soft probe for TUN addressing: loopback bind OR usable global IPv6.
	c, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err == nil {
		_ = c.Close()
		return true
	}
	return hasUsableGlobalIPv6()
}

func tunAddressesForIPv6Mode(mode option.DomainStrategy, ipv6Supported bool) []netip.Prefix {
	v4Prefix := netip.MustParsePrefix("172.19.0.1/28")
	v6Prefix := netip.MustParsePrefix("fdfe:dcba:9876::1/126")

	switch mode {
	case option.DomainStrategy(C.DomainStrategyIPv4Only):
		return []netip.Prefix{v4Prefix}
	case option.DomainStrategy(C.DomainStrategyIPv6Only):
		if ipv6Supported {
			return []netip.Prefix{v6Prefix}
		}
		return []netip.Prefix{v4Prefix}
	default:
		addresses := []netip.Prefix{v4Prefix}
		if ipv6Supported {
			addresses = append(addresses, v6Prefix)
		}
		return addresses
	}
}

func defaultNetworkStrategyForIPv6Mode(mode option.DomainStrategy) *option.NetworkStrategy {
	switch mode {
	case option.DomainStrategy(C.DomainStrategyPreferIPv4),
		option.DomainStrategy(C.DomainStrategyIPv4Only),
		option.DomainStrategy(C.DomainStrategyPreferIPv6),
		option.DomainStrategy(C.DomainStrategyIPv6Only):
		strategy := option.NetworkStrategy(C.NetworkStrategyFallback)
		return &strategy
	default:
		return nil
	}
}

func setInbound(options *option.Options, hopt *ClientOptions) {
	ipv6Enable := isIPv6Supported()
	if hopt.EnableTun {

		opts := option.TunInboundOptions{
			Stack:         hopt.TUNStack,
			MTU:           hopt.MTU,
			AutoRoute:     true,
			StrictRoute:   hopt.StrictRoute,
			InterfaceName: hutils.TunInterfaceName,
			// Align with UI DNS hijack: lx default dns_mode is hijack; when UI hijack is off
			// keep TUN from silently hijacking :53 (route rule also omitted).
			DNSMode: map[bool]string{true: "hijack", false: "native"}[hopt.EnableDnsHijack],
			Address: tunAddressesForIPv6Mode(hopt.IPv6Mode, ipv6Enable),
		}
		tunInbound := option.Inbound{
			Type: C.TypeTun,
			Tag:  InboundTUNTag,

			Options: &opts,
		}

		options.Inbounds = append(options.Inbounds, tunInbound)

	}

	binds := []string{}

	if hopt.AllowConnectionFromLAN {
		if ipv6Enable {
			binds = append(binds, "::")
		} else {
			binds = append(binds, "0.0.0.0")
		}
	} else {
		if ipv6Enable {
			binds = append(binds, "::1")
		}
		binds = append(binds, "127.0.0.1")
	}

	for _, bind := range binds {
		addr := badoption.Addr(netip.MustParseAddr(bind))

		// Always expose mixed-port when configured: required for system-proxy, app IP
		// probes, and TUN-side localhost checks. Without it, configs had zero inbounds.
		// MixedPort == 0 with EnableMixedPort (TestMode): ListenPort 0 → kernel assign.
		if hopt.MixedPort > 0 || (hopt.EnableMixedPort && hopt.TestMode) {
			mixedOpts := &option.HTTPMixedInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     &addr,
					ListenPort: hopt.MixedPort,
				},
				SetSystemProxy: hopt.SetSystemProxy,
			}
			if pw := strings.TrimSpace(hopt.LanSharingPassword); pw != "" && !hopt.SetSystemProxy {
				user := strings.TrimSpace(hopt.MixedProxyUsername)
				if user == "" {
					user = "pathology"
				}
				mixedOpts.Users = []auth.User{{
					Username: user,
					Password: pw,
				}}
			}
			options.Inbounds = append(
				options.Inbounds,
				option.Inbound{
					Type:    C.TypeMixed,
					Tag:     InboundMixedTag + bind,
					Options: mixedOpts,
				},
			)
		}
		if C.IsLinux && !C.IsAndroid && hopt.EnableTProxyPort && hopt.TProxyPort > 0 && hutils.IsAdmin() {
			options.Inbounds = append(
				options.Inbounds,
				option.Inbound{
					Type: C.TypeTProxy,
					Tag:  InboundTProxy + bind,
					Options: &option.TProxyInboundOptions{
						ListenOptions: option.ListenOptions{
							Listen:     &addr,
							ListenPort: hopt.TProxyPort,
						},
					},
				},
			)
		}
		if (C.IsLinux || C.IsDarwin) && !C.IsAndroid && hopt.EnableRedirectPort && hopt.RedirectPort > 0 {
			options.Inbounds = append(
				options.Inbounds,
				option.Inbound{
					Type: C.TypeRedirect,
					Tag:  InboundRedirect + bind,
					Options: &option.RedirectInboundOptions{
						ListenOptions: option.ListenOptions{
							Listen:     &addr,
							ListenPort: hopt.RedirectPort,
						},
					},
				},
			)
		}
		if hopt.EnableDirectPort && hopt.DirectPort > 0 {
			options.Inbounds = append(
				options.Inbounds,
				option.Inbound{
					Type: C.TypeDirect,
					Tag:  InboundDirectTag + bind,
					Options: &option.DirectInboundOptions{
						ListenOptions: option.ListenOptions{
							Listen:     &addr,
							ListenPort: hopt.DirectPort,
						},
					},
				},
			)
		}
	}
}

func setRoutingOptions(options *option.Options, input *option.Options, hopt *ClientOptions, useSubDNS bool) error {
	dnsRules := []option.DefaultDNSRule{}
	routeRules := []option.Rule{}
	rulesets := []option.RuleSet{}

	if !useSubDNS {
		forceDirectRules, err := addForceDirect(options, hopt)
		if err != nil {
			return err
		}
		dnsRules = append(dnsRules, forceDirectRules...)
	}

	// L3: sniff always; hijack-dns only when UI enables it (default off).
	routeRules = append(routeRules, option.Rule{
		Type: C.RuleTypeDefault,
		DefaultOptions: option.DefaultRule{
			RuleAction: option.RuleAction{
				Action: C.RuleActionTypeSniff,
			},
		},
	})
	if hopt.EnableDnsHijack {
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					Protocol: []string{C.ProtocolDNS},
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeHijackDNS,
				},
			},
		})
	}

	// l3router overlay subnets are RFC1918/ULA space: their rules must precede
	// the 10.10.34.0/24 and BypassLAN rules below, or every mesh packet is
	// routed Direct and the overlay is unreachable while looking healthy.
	routeRules = append(routeRules, l3routerOverlayRules(options.Endpoints)...)

	routeRules = append(routeRules, option.Rule{
		Type: C.RuleTypeDefault,

		DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{
				IPCIDR: prefixableCIDRs([]string{
					"10.10.34.0/24",
					"2001:4188:2:600:10:10:34:0/120",
				}),
			},
			RuleAction: option.RuleAction{
				Action: C.RuleActionTypeRoute,
				RouteOptions: option.RouteActionOptions{
					Outbound: OutboundMainDetour,
				},
			},
		},
	})

	if hopt.BypassLAN {
		// Before profile: private RFC1918/ULA/link-local/loopback (sing IPIsPrivate).
		routeRules = append(
			routeRules,
			option.Rule{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{
						IPIsPrivate: true,
					},
					RuleAction: option.RuleAction{
						Action: C.RuleActionTypeRoute,
						RouteOptions: option.RouteActionOptions{
							Outbound: OutboundDirectTag,
						},
					},
				},
			},
			// CGNAT (RFC 6598) — not covered by Go netip.IsPrivate / IPIsPrivate.
			option.Rule{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{
						IPCIDR: prefixableCIDRs([]string{"100.64.0.0/10"}),
					},
					RuleAction: option.RuleAction{
						Action: C.RuleActionTypeRoute,
						RouteOptions: option.RouteActionOptions{
							Outbound: OutboundDirectTag,
						},
					},
				},
			},
		)
	}

	forceDirectRoute := make([]string, 0)
	if options.NTP != nil && options.NTP.Enabled {
		forceDirectRoute = append(forceDirectRoute, options.NTP.Server)
	}

	if len(forceDirectRoute) > 0 {

		dnsRules = append(dnsRules, option.DefaultDNSRule{
			RawDefaultDNSRule: option.RawDefaultDNSRule{
				Domain: forceDirectRoute,
			},
			DNSRuleAction: option.DNSRuleAction{
				Action:       C.RuleActionTypeRoute,
				RouteOptions: dnsRouteWithOptionalStrategy(DNSMultiDirectTag, hopt.DirectDnsDomainStrategy, hopt.EnableFakeDNS, &DEFAULT_DNS_TTL, false),
			},
		})
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					Domain: forceDirectRoute,
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.RouteActionOptions{
						Outbound: OutboundDirectTag,
					},
				},
			},
		})
	}

	// L4: client-owned ads block (before profile buckets and subscription overlay).
	if hopt.BlockAds && hopt.AdsRuleSetPath != "" {
		appendAdsBlockRules(&rulesets, &routeRules, hopt.AdsRuleSetPath)
	}

	// l3router exit node (use_exit_node): WAN traffic through the mesh. Runs
	// after BypassLAN, the NTP carve-out and the client's own ad blocker — LAN,
	// NTP and ads keep their treatment — and before the profile buckets, so a
	// profile rule cannot pull WAN traffic back out of the mesh the user asked
	// for ("ALL traffic through l3router", FEATURE 017 exit contract).
	routeRules = append(routeRules, l3routerExitRules(options.Endpoints)...)

	// L4: client-owned route — local profile stack first, then optional subscription overlay.
	var localRS []option.RuleSet
	var localRules []option.Rule
	profiles := hopt.RoutingProfiles
	if len(profiles) == 0 && hopt.RoutingProfile != nil {
		profiles = []*RoutingProfile{hopt.RoutingProfile}
	}
	for _, rp := range profiles {
		if rp == nil || !rp.Enabled {
			continue
		}
		rs, rules := CompileRoutingProfile(rp, hopt.GeoIPRuleSetURL, hopt.GeoSiteRuleSetURL)
		localRS = append(localRS, rs...)
		localRules = append(localRules, rules...)
	}
	for _, rs := range localRS {
		rulesets = append(rulesets, rs)
	}
	routeRules = append(routeRules, localRules...)

	// After profile: reject remaining QUIC so LAN / "No VPN" (direct) keep QUIC.
	if hopt.RouteOptions.BlockQuic {
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{
					Protocol: []string{C.ProtocolQUIC},
				},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeReject,
					RejectOptions: option.RejectActionOptions{
						Method: C.RuleActionRejectMethodDefault,
					},
				},
			},
		})
	}

	// Subscription route is raw merge at connect time only (never auto-imported into local profile).
	// Local rules are always evaluated first so the client wins conflicts.
	// A full config owns its own route block, so the overlay is skipped there —
	// mergeFullConfigRoute below is the (unconditional) equivalent for it and
	// running both would append the profile's rules twice.
	if input != nil && input.Route != nil && !hopt.IgnoreSubscriptionRoute && !hopt.EnableFullConfig {
		MergeSubscriptionRoute(input.Route, &rulesets, &routeRules)
	}
	// EnableFullConfig: the profile body is the user's own sing-box document, so
	// its route rules/rule_sets are its policy — kept even when the subscription
	// overlay is switched off. Appended behind the client's, so the client's
	// sniff/hijack/block-quic and profile rules still match first. Their
	// outbound targets can only be validated once the outbounds exist, so the
	// first user rule is remembered and pruned at the end of this function.
	fullConfigRuleStart := -1
	if hopt.EnableFullConfig && input != nil && input.Route != nil {
		fullConfigRuleStart = len(routeRules)
		mergeFullConfigRoute(input.Route, &rulesets, &routeRules)
	}

	sanitized, err := sanitizeRuleSetsLocalOnly(rulesets)
	if err != nil {
		return err
	}
	rulesets = sanitized

	final := OutboundMainDetour
	globalProxy := true
	if hopt.RoutingGlobalProxy != nil {
		globalProxy = *hopt.RoutingGlobalProxy
	} else if len(profiles) == 1 && profiles[0] != nil {
		globalProxy = profiles[0].GlobalProxy
	} else if hopt.RoutingProfile != nil {
		globalProxy = hopt.RoutingProfile.GlobalProxy
	}
	anyEnabled := false
	for _, rp := range profiles {
		if rp != nil && rp.Enabled {
			anyEnabled = true
			break
		}
	}
	if anyEnabled && !globalProxy {
		final = OutboundDirectTag
	}

	strategy := defaultNetworkStrategyForIPv6Mode(hopt.IPv6Mode)
	// sing-box hard-requires auto_detect_interface whenever default_network_strategy
	// is set (route/network.go). On mobile the OS binds sockets to networks itself,
	// and enabling auto-detect on the main TUN risks binding outbound to our own
	// tunnel — so drop the strategy on mobile instead. TestMode keeps both (the
	// side box needs auto_detect_interface to run ProtectFunc under an active VPN).
	if C.IsAndroid || C.IsIos {
		strategy = nil
	}
	// sing-box requires auto_detect_interface whenever default_network_strategy is set.
	// Android/iOS normally skip this for main TUN (platform owns routing); TestMode side
	// box must enable it so ProtectFunc / auto_detect_interface_control runs under VPN.
	autoDetect := (!C.IsAndroid && !C.IsIos) && (hopt.EnableTun || hopt.EnableTunService || strategy != nil)
	if hopt.TestMode && (C.IsAndroid || C.IsIos) {
		autoDetect = true
	}

	findProcess := false
	for _, rp := range profiles {
		if ProfileNeedsFindProcess(rp) {
			findProcess = true
			break
		}
	}

	options.Route = &option.RouteOptions{
		Rules:                  routeRules,
		Final:                  final,
		AutoDetectInterface:    autoDetect,
		DefaultNetworkStrategy: strategy,
		RuleSet:                rulesets,
		FindProcess:            findProcess,
	}
	if useSubDNS {
		if options.DNS != nil {
			server := options.DNS.Final
			if server == "" && len(options.DNS.Servers) > 0 {
				server = options.DNS.Servers[0].Tag
			}
			if server != "" {
				options.Route.DefaultDomainResolver = &option.DomainResolveOptions{
					Server: server,
				}
			}
		}
	} else {
		options.Route.DefaultDomainResolver = &option.DomainResolveOptions{
			Server:   DNSBootstrapTag,
			Strategy: hopt.DirectDnsDomainStrategy,
		}
		if hopt.EnableFakeDNS {
			dnsRules = append(
				dnsRules,
				option.DefaultDNSRule{
					RawDefaultDNSRule: option.RawDefaultDNSRule{
						QueryType: badoption.Listable[option.DNSQueryType]{
							option.DNSQueryType(mDNS.StringToType["A"]),
							option.DNSQueryType(mDNS.StringToType["AAAA"]),
						},
					},
					DNSRuleAction: option.DNSRuleAction{
						Action: C.RuleActionTypeRoute,
						// No Legacy strategy: incompatible with query_type in sing-box 1.14.
						RouteOptions: dnsRouteAction(DNSFakeTag, 0, &DEFAULT_DNS_TTL, true),
					},
				})
		}
		dnsRules = append(dnsRules, option.DefaultDNSRule{
			RawDefaultDNSRule: option.RawDefaultDNSRule{},
			DNSRuleAction: option.DNSRuleAction{
				Action:       C.RuleActionTypeRoute,
				RouteOptions: dnsRouteWithOptionalStrategy(DNSRemoteTag, hopt.RemoteDnsDomainStrategy, hopt.EnableFakeDNS, &DEFAULT_DNS_TTL, false),
			},
		})
	}

	if !useSubDNS && options.DNS != nil {
		if hopt.EnableFakeDNS {
			// Move domain strategy off rule actions onto client-level dns.strategy.
			options.DNS.Strategy = hopt.RemoteDnsDomainStrategy
		}
		for _, dnsRule := range dnsRules {
			if dnsRule.IsValid() {
				options.DNS.Rules = append(
					options.DNS.Rules,
					option.DNSRule{
						Type:           C.RuleTypeDefault,
						DefaultOptions: dnsRule,
					},
				)
			}
		}
	}

	// EnableFullConfig: the profile's route block is the user's own config, so
	// its route-level fields are carried forward here — after the client's
	// final / strategy / resolver assembly, which stays authoritative wherever
	// honouring the profile would break a client guarantee. Runs last so the
	// live-tag check sees the outbounds and the DNS block exactly as they will
	// be handed to the engine.
	if hopt.EnableFullConfig && input != nil && input.Route != nil {
		live := liveRouteTargets(options)
		if fullConfigRuleStart >= 0 && fullConfigRuleStart <= len(options.Route.Rules) {
			options.Route.Rules = pruneDeadFullConfigRules(options.Route.Rules, fullConfigRuleStart, live)
		}
		// The generated final encodes the app's own policy (routing-global-proxy
		// or an enabled routing profile) and is what the node picker drives, so
		// it is authoritative exactly when that policy is configured.
		clientOwnsFinal := hopt.RoutingGlobalProxy != nil || anyEnabled
		// TestMode keeps auto_detect_interface on mobile: the side box needs it to
		// run ProtectFunc under an active VPN (same carve-out as the client's own
		// autoDetect above).
		blockAutoDetect := (C.IsAndroid || C.IsIos) && !hopt.TestMode
		options.Route = carryFullConfigRouteFields(input.Route, options.Route, live, options.DNS, input.HTTPClients, clientOwnsFinal, blockAutoDetect)
	}

	return nil
}
