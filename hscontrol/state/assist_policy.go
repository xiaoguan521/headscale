package state

import (
	"slices"
	"sync"

	"github.com/juanfont/headscale/hscontrol/policy"
	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// AssistGrantProvider returns active bidirectional node-to-node remote
// assistance grants. Implementations must be thread-safe and must not
// acquire State or NodeStore locks.
type AssistGrantProvider func() [][2]types.NodeID

// assistPolicyOverlay wraps a [policy.PolicyManager] to overlay ephemeral,
// node-to-node remote assistance grants on top of the base ACL policy without
// mutating stored policy documents.
type assistPolicyOverlay struct {
	policy.PolicyManager

	mu       sync.RWMutex
	provider AssistGrantProvider
	nodeIPs  map[types.NodeID][]string
}

func newAssistPolicyOverlay(
	inner policy.PolicyManager,
	initialNodes views.Slice[types.NodeView],
) *assistPolicyOverlay {
	o := &assistPolicyOverlay{
		PolicyManager: inner,
		nodeIPs:       make(map[types.NodeID][]string, initialNodes.Len()),
	}
	o.cacheNodeIPs(initialNodes)

	return o
}

func (o *assistPolicyOverlay) SetProvider(fn AssistGrantProvider) {
	o.mu.Lock()
	o.provider = fn
	o.mu.Unlock()
}

func (o *assistPolicyOverlay) activeGrants() [][2]types.NodeID {
	o.mu.RLock()
	fn := o.provider
	o.mu.RUnlock()

	if fn == nil {
		return nil
	}

	return fn()
}

func (o *assistPolicyOverlay) cacheNodeIPs(nodes views.Slice[types.NodeView]) {
	next := make(map[types.NodeID][]string, nodes.Len())
	for _, n := range nodes.All() {
		if !n.Valid() {
			continue
		}

		addrs := n.IPs()
		if len(addrs) == 0 {
			continue
		}

		ips := make([]string, 0, len(addrs))
		for _, ip := range addrs {
			if ip.IsValid() {
				ips = append(ips, ip.String())
			}
		}

		if len(ips) > 0 {
			next[n.ID()] = ips
		}
	}

	o.mu.Lock()
	o.nodeIPs = next
	o.mu.Unlock()
}

func (o *assistPolicyOverlay) ipsForNode(id types.NodeID) []string {
	o.mu.RLock()
	ips := o.nodeIPs[id]
	o.mu.RUnlock()

	return ips
}

func (o *assistPolicyOverlay) SetNodes(nodes views.Slice[types.NodeView]) (bool, error) {
	o.cacheNodeIPs(nodes)

	return o.PolicyManager.SetNodes(nodes)
}

func (o *assistPolicyOverlay) BuildPeerMap(
	nodes views.Slice[types.NodeView],
) map[types.NodeID][]types.NodeID {
	o.cacheNodeIPs(nodes)

	peers := o.PolicyManager.BuildPeerMap(nodes)
	grants := o.activeGrants()
	if len(grants) == 0 {
		return peers
	}

	if peers == nil {
		peers = make(map[types.NodeID][]types.NodeID, nodes.Len())
	}

	present := make(map[types.NodeID]struct{}, nodes.Len())
	for _, n := range nodes.All() {
		if n.Valid() {
			present[n.ID()] = struct{}{}
		}
	}

	appendPeer := func(owner, peer types.NodeID) {
		existing := peers[owner]
		if slices.Contains(existing, peer) {
			return
		}

		peers[owner] = append(existing, peer)
	}

	for _, pair := range grants {
		a, b := pair[0], pair[1]
		if a == 0 || b == 0 || a == b {
			continue
		}

		if _, ok := present[a]; !ok {
			continue
		}

		if _, ok := present[b]; !ok {
			continue
		}

		appendPeer(a, b)
		appendPeer(b, a)
	}

	return peers
}

func (o *assistPolicyOverlay) extraFilterRulesForNode(
	node types.NodeView,
	bidirectional bool,
) []tailcfg.FilterRule {
	if !node.Valid() {
		return nil
	}

	grants := o.activeGrants()
	if len(grants) == 0 {
		return nil
	}

	selfID := node.ID()
	peerIDs := make([]types.NodeID, 0)
	for _, pair := range grants {
		var other types.NodeID
		switch {
		case pair[0] == selfID && pair[1] != selfID:
			other = pair[1]
		case pair[1] == selfID && pair[0] != selfID:
			other = pair[0]
		default:
			continue
		}

		if other != 0 && !slices.Contains(peerIDs, other) {
			peerIDs = append(peerIDs, other)
		}
	}

	if len(peerIDs) == 0 {
		return nil
	}

	selfIPs := make([]string, 0, len(node.IPs()))
	for _, ip := range node.IPs() {
		if ip.IsValid() {
			selfIPs = append(selfIPs, ip.String())
		}
	}
	if len(selfIPs) == 0 {
		selfIPs = o.ipsForNode(selfID)
	}
	if len(selfIPs) == 0 {
		return nil
	}

	selfDstPorts := make([]tailcfg.NetPortRange, 0, len(selfIPs))
	for _, ip := range selfIPs {
		selfDstPorts = append(selfDstPorts, tailcfg.NetPortRange{
			IP:    ip,
			Ports: tailcfg.PortRangeAny,
		})
	}

	rules := make([]tailcfg.FilterRule, 0, len(peerIDs)*2)
	for _, peerID := range peerIDs {
		peerIPs := o.ipsForNode(peerID)
		if len(peerIPs) == 0 {
			continue
		}

		// Incoming rule on this node: allow all traffic from granted peer -> self.
		rules = append(rules, tailcfg.FilterRule{
			SrcIPs:   slices.Clone(peerIPs),
			DstPorts: slices.Clone(selfDstPorts),
		})

		if bidirectional {
			peerDstPorts := make([]tailcfg.NetPortRange, 0, len(peerIPs))
			for _, ip := range peerIPs {
				peerDstPorts = append(peerDstPorts, tailcfg.NetPortRange{
					IP:    ip,
					Ports: tailcfg.PortRangeAny,
				})
			}

			rules = append(rules, tailcfg.FilterRule{
				SrcIPs:   slices.Clone(selfIPs),
				DstPorts: peerDstPorts,
			})
		}
	}

	return rules
}

func (o *assistPolicyOverlay) FilterForNode(
	node types.NodeView,
) ([]tailcfg.FilterRule, error) {
	base, err := o.PolicyManager.FilterForNode(node)
	if err != nil {
		return nil, err
	}

	extra := o.extraFilterRulesForNode(node, false)
	if len(extra) == 0 {
		return base, nil
	}

	out := make([]tailcfg.FilterRule, 0, len(base)+len(extra))
	out = append(out, base...)
	out = append(out, extra...)

	return out, nil
}

func (o *assistPolicyOverlay) MatchersForNode(
	node types.NodeView,
) ([]matcher.Match, error) {
	base, err := o.PolicyManager.MatchersForNode(node)
	if err != nil {
		return nil, err
	}

	extraRules := o.extraFilterRulesForNode(node, true)
	if len(extraRules) == 0 {
		return base, nil
	}

	extraMatchers := matcher.MatchesFromFilterRules(extraRules)
	out := make([]matcher.Match, 0, len(base)+len(extraMatchers))
	out = append(out, base...)
	out = append(out, extraMatchers...)

	return out, nil
}

// SetAssistGrantProvider registers the dynamic remote-assistance grant provider
// consulted when building peer maps and per-node packet filters.
func (s *State) SetAssistGrantProvider(fn AssistGrantProvider) {
	if s == nil || s.assistOverlay == nil {
		return
	}

	s.assistOverlay.SetProvider(fn)
}

// RefreshAssistPolicy rebuilds the in-memory peer maps so newly created,
// revoked, or expired remote-assistance grants take effect immediately, and
// returns the policy change that callers must publish via [Headscale.Change].
func (s *State) RefreshAssistPolicy() change.Change {
	if s == nil || s.nodeStore == nil {
		return change.Change{}
	}

	s.nodeStore.RebuildPeerMaps()

	return change.PolicyChange()
}
