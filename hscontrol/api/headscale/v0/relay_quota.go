package apiv0

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/derp/quota"
	"github.com/juanfont/headscale/hscontrol/scope"
	"github.com/juanfont/headscale/hscontrol/types"
)

type resetRelayQuotaInput struct {
	ID   string `doc:"The ID of the node." path:"id"`
	Body struct {
		ExpectedGeneration int64 `doc:"The generation read from this node's relay-quota status. A stale reset is refused." json:"expectedGeneration" minimum:"1"`
	}
}

type relayQuotaOutput struct {
	Body quota.Status
}

func registerRelayQuota(api huma.API, b Backend) {
	answers := []answer{{code: CodeNotFound}, {code: CodeUpdateRefused}}
	register(api, huma.Operation{
		OperationID: "getNodeRelayQuota",
		Method:      http.MethodGet,
		Path:        Prefix + "/nodes/{id}/relay-quota",
		Summary:     "Read an embedded DERP relay allowance",
		Description: "The counter covers admitted relay payloads in both directions. Direct traffic never enters this ledger. Disabled quota returns update_refused.",
		Tags:        []string{"Nodes"},
	}, needs(scope.DevicesCoreRead), answers, func(ctx context.Context, in *nodeIDInput) (*relayQuotaOutput, error) {
		id, err := b.relayQuotaNode(in.ID)
		if err != nil {
			return nil, err
		}

		s, err := b.RelayQuota.StatusContext(ctx, id.Uint64())
		if err != nil {
			return nil, relayQuotaProblem(err)
		}

		return &relayQuotaOutput{Body: s}, nil
	})
	register(api, huma.Operation{
		OperationID:  "resetNodeRelayQuota",
		Method:       http.MethodPost,
		Path:         Prefix + "/nodes/{id}/relay-quota/reset",
		Summary:      "Grant a fresh embedded DERP relay allowance",
		MaxBodyBytes: 1024,
		Description:  "Admin-only, explicit reset; increments generation. Does not unexpire, approve or register a node. A stale expectedGeneration returns precondition_failed.",
		Tags:         []string{"Nodes"},
	}, needs(scope.DevicesCore), append(append([]answer{}, answers...), answer{code: CodePreconditionFailed}), func(ctx context.Context, in *resetRelayQuotaInput) (*relayQuotaOutput, error) {
		id, err := b.relayQuotaNode(in.ID)
		if err != nil {
			return nil, err
		}

		s, err := b.RelayQuota.ResetContext(ctx, id.Uint64(), in.Body.ExpectedGeneration)
		if err != nil {
			return nil, relayQuotaProblem(err)
		}

		return &relayQuotaOutput{Body: s}, nil
	})
}

func (b Backend) relayQuotaNode(path string) (types.NodeID, error) {
	id, err := pathID[types.NodeID](path)
	if err != nil {
		return 0, err
	}

	if _, ok := b.State.GetNodeByID(id); !ok {
		return 0, newProblem(CodeNotFound, "No node has this ID.")
	}

	if b.RelayQuota == nil {
		return 0, newProblem(CodeUpdateRefused, "The embedded DERP quota is disabled.")
	}

	return id, nil
}

func relayQuotaProblem(err error) *Problem {
	switch {
	case errors.Is(err, quota.ErrGeneration):
		return newProblem(
			CodePreconditionFailed,
			"Quota generation changed; read the current status before resetting.",
		)
	case errors.Is(err, quota.ErrUnknownNode):
		return newProblem(CodeNotFound, "No node has this ID.")
	default:
		return newProblem(
			CodeInternal,
			"The relay quota ledger could not be read or written.",
		)
	}
}
