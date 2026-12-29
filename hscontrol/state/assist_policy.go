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
	// Direction-aware peers: pair[0] is helper (initiator), pair[1] is target (controlled).
	helperPeers := make([]types.NodeID, 0)
	targetPeers := make([]types.NodeID, 0)

	for _, pair := range grants {
		switch {
		case pair[1] == selfID && pair[0] != selfID && pair[0] != 0:
			if !slices.Contains(helperPeers, pair[0]) {
				helperPeers = append(helperPeers, pair[0])
			}
		case pair[0] == selfID && pair[1] != selfID && pair[1] != 0:
			if !slices.Contains(targetPeers, pair[1]) {
				targetPeers = append(targetPeers, pair[1])
			}
		}
	}

	if len(helperPeers) == 0 && len(targetPeers) == 0 {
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

	buildDstPorts := func(ips []string, ports tailcfg.PortRange) []tailcfg.NetPortRange {
		out := make([]tailcfg.NetPortRange, 0, len(ips))
		for _, ip := range ips {
			out = append(out, tailcfg.NetPortRange{IP: ip, Ports: ports})
		}

		return out
	}

	// Narrowed cross-account remote assist ports (L4/R07):
	// - TCP 443 and 7443 on target for TailRemote HTTPS signaling & web UI.
	// - UDP 1..65535 for WebRTC ICE/SRTP peer-to-peer media & SCTP data channel.
	// Unrelated TCP services (SSH 22, SMB 445, RDP 3389, etc.) are NOT granted.
	tcp443 := tailcfg.PortRange{First: 443, Last: 443}
	tcp7443 := tailcfg.PortRange{First: 7443, Last: 7443}
	udpAll := tailcfg.PortRange{First: 1, Last: 65535}
	tcpProto := []int{6}  // IPProto TCP
	udpProto := []int{17} // IPProto UDP

	rules := make([]tailcfg.FilterRule, 0, (len(helperPeers)+len(targetPeers))*3)

	// Incoming rules when self is the target (controlled host): allow helper -> self.
	for _, helperID := range helperPeers {
		peerIPs := o.ipsForNode(helperID)
		if len(peerIPs) == 0 {
			continue
		}

		rules = append(
			rules,
			tailcfg.FilterRule{
				SrcIPs:   slices.Clone(peerIPs),
				DstPorts: buildDstPorts(selfIPs, tcp443),
				IPProto:  slices.Clone(tcpProto),
			},
			tailcfg.FilterRule{
				SrcIPs:   slices.Clone(peerIPs),
				DstPorts: buildDstPorts(selfIPs, tcp7443),
				IPProto:  slices.Clone(tcpProto),
			},
			tailcfg.FilterRule{
				SrcIPs:   slices.Clone(peerIPs),
				DstPorts: buildDstPorts(selfIPs, udpAll),
				IPProto:  slices.Clone(udpProto),
			},
		)

		if bidirectional {
			rules = append(rules, tailcfg.FilterRule{
				SrcIPs:   slices.Clone(selfIPs),
				DstPorts: buildDstPorts(peerIPs, udpAll),
				IPProto:  slices.Clone(udpProto),
			})
		}
	}

	// Rules when self is the helper (initiator): allow UDP return/ICE from target -> self,
	// without exposing helper's TCP ports to the target.
	for _, targetID := range targetPeers {
		peerIPs := o.ipsForNode(targetID)
		if len(peerIPs) == 0 {
			continue
		}

		rules = append(rules, tailcfg.FilterRule{
			SrcIPs:   slices.Clone(peerIPs),
			DstPorts: buildDstPorts(selfIPs, udpAll),
			IPProto:  slices.Clone(udpProto),
		})

		if bidirectional {
			rules = append(
				rules,
				tailcfg.FilterRule{
					SrcIPs:   slices.Clone(selfIPs),
					DstPorts: buildDstPorts(peerIPs, tcp443),
					IPProto:  slices.Clone(tcpProto),
				},
				tailcfg.FilterRule{
					SrcIPs:   slices.Clone(selfIPs),
					DstPorts: buildDstPorts(peerIPs, tcp7443),
					IPProto:  slices.Clone(tcpProto),
				},
				tailcfg.FilterRule{
					SrcIPs:   slices.Clone(selfIPs),
					DstPorts: buildDstPorts(peerIPs, udpAll),
					IPProto:  slices.Clone(udpProto),
				},
			)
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
