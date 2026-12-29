package state

import (
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
)

func TestAssistPolicyOverlay_IsolatesAndBridgesSinglePair(t *testing.T) {
	t.Parallel()

	//nolint:modernize
	alice := types.User{Model: gorm.Model{ID: 1}, Name: "alice"}
	//nolint:modernize
	bob := types.User{Model: gorm.Model{ID: 2}, Name: "bob"}

	mkNode := func(id types.NodeID, user types.User, ipv4 string) *types.Node {
		addr := netip.MustParseAddr(ipv4)
		uid := user.ID

		return &types.Node{
			ID:        id,
			Hostname:  user.Name + "-node",
			GivenName: user.Name + "-node",
			UserID:    &uid,
			User:      &user,
			IPv4:      &addr,
			Approved:  true,
		}
	}

	a1 := mkNode(10, alice, "100.64.0.10")
	a2 := mkNode(11, alice, "100.64.0.11")
	b1 := mkNode(20, bob, "100.64.0.20")
	b2 := mkNode(21, bob, "100.64.0.21")

	nodes := types.Nodes{a1, a2, b1, b2}.ViewSlice()
	users := []types.User{alice, bob}

	// Strict multi-user isolation policy: users can only see their own devices.
	acl := []byte(`{
		"acls": [
			{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}
		]
	}`)

	basePM, err := policy.NewPolicyManager(acl, users, nodes)
	require.NoError(t, err)

	overlay := newAssistPolicyOverlay(basePM, nodes)

	var (
		mu     sync.RWMutex
		grants [][2]types.NodeID
	)

	overlay.SetProvider(func() [][2]types.NodeID {
		mu.RLock()
		defer mu.RUnlock()

		return slices.Clone(grants)
	})

	// 1. Baseline: strict user isolation (Alice sees only Alice, Bob sees only Bob).
	peers := overlay.BuildPeerMap(nodes)
	require.Contains(t, peers[a1.ID], a2.ID)
	require.NotContains(t, peers[a1.ID], b1.ID)
	require.NotContains(t, peers[b1.ID], a1.ID)

	// 2. Grant temporary assist between a1 (helper) and b1 (target).
	mu.Lock()
	grants = [][2]types.NodeID{{a1.ID, b1.ID}}
	mu.Unlock()

	peers = overlay.BuildPeerMap(nodes)
	require.Contains(t, peers[a1.ID], b1.ID, "helper must see granted target")
	require.Contains(t, peers[b1.ID], a1.ID, "target must see granted helper")
	require.NotContains(t, peers[a1.ID], b2.ID, "ungranted Bob node must stay hidden")
	require.NotContains(t, peers[a2.ID], b1.ID, "ungranted Alice node must stay hidden")
	require.NotContains(t, peers[b2.ID], a1.ID, "ungranted Bob node must not see Alice")

	// Filter rules must be narrowed to directional remote-assist ports ONLY between a1 (helper) and b1 (target):
	// - helper -> target: TCP 443, TCP 7443, and UDP 1..65535 (WebRTC).
	// - target -> helper: UDP 1..65535 only (no inbound TCP on helper).
	// - No PortRangeAny, SSH(22), SMB(445), or RDP(3389) granted.
	b1Rules, err := overlay.FilterForNode(b1.View())
	require.NoError(t, err)
	require.True(
		t,
		hasProtoPortRule(b1Rules, "100.64.0.10", "100.64.0.20", 6, 443),
		"helper->target TCP 443 must be allowed",
	)
	require.True(
		t,
		hasProtoPortRule(b1Rules, "100.64.0.10", "100.64.0.20", 6, 7443),
		"helper->target TCP 7443 must be allowed",
	)
	require.True(
		t,
		hasProtoPortRule(b1Rules, "100.64.0.10", "100.64.0.20", 17, 50000),
		"helper->target UDP WebRTC must be allowed",
	)
	require.False(
		t,
		hasProtoPortRule(b1Rules, "100.64.0.10", "100.64.0.20", 6, 22),
		"helper->target TCP 22 must NOT be allowed",
	)
	require.False(
		t,
		hasProtoPortRule(b1Rules, "100.64.0.10", "100.64.0.20", 6, 3389),
		"helper->target TCP 3389 must NOT be allowed",
	)
	require.False(
		t,
		hasAllowRule(b1Rules, "100.64.0.10", "100.64.0.20"),
		"must NOT grant PortRangeAny",
	)
	require.False(
		t,
		hasProtoPortRule(b1Rules, "100.64.0.11", "100.64.0.20", 6, 443),
		"ungranted Alice node must stay blocked",
	)

	a1Rules, err := overlay.FilterForNode(a1.View())
	require.NoError(t, err)
	require.True(
		t,
		hasProtoPortRule(a1Rules, "100.64.0.20", "100.64.0.10", 17, 50000),
		"target->helper UDP return/ICE must be allowed",
	)
	require.False(
		t,
		hasProtoPortRule(a1Rules, "100.64.0.20", "100.64.0.10", 6, 443),
		"target->helper inbound TCP must NOT be allowed",
	)
	require.False(
		t,
		hasAllowRule(a1Rules, "100.64.0.20", "100.64.0.10"),
		"must NOT grant PortRangeAny on helper",
	)

	a2Rules, err := overlay.FilterForNode(a2.View())
	require.NoError(t, err)
	require.False(t, hasProtoPortRule(a2Rules, "100.64.0.20", "100.64.0.11", 17, 50000))

	// Matchers must also reflect the granted pair.
	b1Matchers, err := overlay.MatchersForNode(b1.View())
	require.NoError(t, err)
	require.NotEmpty(t, b1Matchers)

	a1Addr := netip.MustParseAddr("100.64.0.10")
	b1Addr := netip.MustParseAddr("100.64.0.20")
	matched := false

	for i := range b1Matchers {
		if b1Matchers[i].SrcsContainsIPs(a1Addr) &&
			b1Matchers[i].DestsContainsIP(b1Addr) {
			matched = true
			break
		}
	}

	require.True(t, matched, "target matchers must include helper->target pair")

	// 3. Revoke grant: strict isolation must be restored immediately.
	mu.Lock()
	grants = nil
	mu.Unlock()

	peers = overlay.BuildPeerMap(nodes)
	require.NotContains(t, peers[a1.ID], b1.ID)
	require.NotContains(t, peers[b1.ID], a1.ID)

	b1RulesAfter, err := overlay.FilterForNode(b1.View())
	require.NoError(t, err)
	require.False(
		t,
		hasProtoPortRule(b1RulesAfter, "100.64.0.10", "100.64.0.20", 6, 443),
	)
	require.False(
		t,
		hasProtoPortRule(b1RulesAfter, "100.64.0.10", "100.64.0.20", 17, 50000),
	)
}

func hasAllowRule(rules []tailcfg.FilterRule, srcIP, dstIP string) bool {
	for _, r := range rules {
		if !slices.Contains(r.SrcIPs, srcIP) {
			continue
		}

		for _, dp := range r.DstPorts {
			if dp.IP == dstIP && dp.Ports == tailcfg.PortRangeAny {
				return true
			}
		}
	}

	return false
}

func hasProtoPortRule(
	rules []tailcfg.FilterRule,
	srcIP, dstIP string,
	proto int,
	port uint16,
) bool {
	for _, r := range rules {
		if !slices.Contains(r.SrcIPs, srcIP) {
			continue
		}

		if len(r.IPProto) > 0 && !slices.Contains(r.IPProto, proto) {
			continue
		}

		for _, dp := range r.DstPorts {
			if dp.IP == dstIP && port >= dp.Ports.First && port <= dp.Ports.Last {
				return true
			}
		}
	}

	return false
}
