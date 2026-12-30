package hscontrol

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"sync"

	"github.com/juanfont/headscale/hscontrol/derp/quota"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog/log"
	"tailscale.com/types/key"
)

func quotaNode(n types.NodeView) quota.Node {
	var userID uint64
	if !n.IsTagged() {
		userID = uint64(n.TypedUserID())
	}

	return quota.Node{
		ID:         n.ID().Uint64(),
		UserID:     userID,
		Tags:       n.Tags().AsSlice(),
		Authorized: n.Approved() && !n.IsExpired(),
	}
}

func (h *Headscale) newRelayQuota(ctx context.Context) (*quota.Manager, error) {
	cfg := h.cfg.DERP.Quota
	ids := func(in []string) []uint64 {
		out := make([]uint64, 0, len(in))
		for _, id := range in {
			n, _ := strconv.ParseUint(id, 10, 64) // Config validation already checked.
			out = append(out, n)
		}

		return out
	}
	directory := quota.Directory{
		ByKey: func(k key.NodePublic) (quota.Node, bool) {
			n, ok := h.state.GetNodeByNodeKey(k)
			if !ok || !n.Valid() {
				return quota.Node{}, false
			}

			return quotaNode(n), true
		},
		ByID: func(id uint64) (quota.Node, bool) {
			n, ok := h.state.GetNodeByID(types.NodeID(id))
			if !ok || !n.Valid() {
				return quota.Node{}, false
			}

			return quotaNode(n), true
		},
		Expire: func(id uint64) error {
			n, ok := h.state.GetNodeByID(types.NodeID(id))
			if !ok || n.IsExpired() {
				return nil
			}

			_, c, err := h.state.ExpireNodeIf(n.ID(), "")
			if err != nil {
				return err
			}

			h.Change(c)

			return nil
		},
	}

	m, err := quota.Open(ctx, h.cfg.AbsPath(cfg.DatabasePath), quota.Options{
		LimitBytes: cfg.LimitBytes, Action: cfg.Action, NodeIDs: ids(cfg.NodeIDs),
		Tags: cfg.Tags, ExemptNodeIDs: ids(cfg.ExemptNodeIDs),
	}, directory, func(err error) {
		log.Error().
			Err(err).
			Msg("relay quota ledger or expiry failed; metered relay fails closed")
	})
	if err != nil {
		return nil, fmt.Errorf("init relay quota: %w", err)
	}

	return m, nil
}

func (h *Headscale) closeRelayQuota() {
	if h.relayQuota != nil {
		err := h.relayQuota.Close()
		if err != nil {
			log.Error().Err(err).Msg("closing relay quota ledger")
		}
	}
}

// Start only after the map batcher exists; stop before it and State close. A
// durable expiry from a previous process can publish as soon as Run starts.
func (h *Headscale) startRelayQuota(ctx context.Context) func() {
	if h.relayQuota == nil {
		return func() {}
	}

	ctx, cancel := context.WithCancel(ctx)

	done := make(chan struct{})
	go func() {
		defer close(done)

		h.relayQuota.Run(ctx)
	}()

	return sync.OnceFunc(func() { cancel(); <-done })
}

// A known profile checks its own allowance; a new key on a known machine checks
// all that machine's profiles. The authenticated Noise machine identity, rather
// than a client-supplied hostname or tag, binds this check. Administrators must
// use one-use enrollment keys: a new machine identity is a new admission.
func (h *Headscale) checkRelayQuotaRegistration(
	ctx context.Context, machine key.MachinePublic,
	nodeKeys ...key.NodePublic,
) error {
	if h.relayQuota == nil || h.cfg.DERP.Quota.Action != quota.ExpireNode {
		return nil
	}

	nodes := h.state.GetNodesByMachineKeyAllUsers(machine)
	for _, k := range nodeKeys {
		if n, ok := h.state.GetNodeByNodeKey(k); ok && n.MachineKey() == machine {
			nodes = map[types.UserID]types.NodeView{n.TypedUserID(): n}
			break
		}
	}

	for _, n := range nodes {
		if !h.relayQuota.Metered(quotaNode(n)) {
			continue
		}

		s, err := h.relayQuota.StatusContext(ctx, n.ID().Uint64())
		if err != nil {
			return NewHTTPError(
				http.StatusServiceUnavailable,
				"relay quota ledger unavailable",
				err,
			)
		}

		if s.Blocked {
			return NewHTTPError(
				http.StatusForbidden,
				"relay allowance exhausted; ask an administrator to reset the quota before re-enrollment",
				nil,
			)
		}
	}

	return nil
}
