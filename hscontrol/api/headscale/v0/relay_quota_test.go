package apiv0

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/derp/quota"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/types/key"
)

func TestRelayQuotaAPI(t *testing.T) {
	b, _, auth, nodes := nodesAPI(t)
	m := apiRelayQuota(t, b, nodes[0].ID().Uint64())
	b.RelayQuota = m
	api := newTestAPI(t, b)
	path := nodePath(nodes[0], "/relay-quota")
	require.Equal(t, http.StatusUnauthorized, api.Get(path).Code)
	require.True(t, m.Allow(nodes[0].NodeKey(), nodes[1].NodeKey(), 10))

	rec := api.Get(path, auth)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var s quota.Status
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &s))
	require.EqualValues(t, 10, s.UsedBytes)
	require.True(t, s.Blocked)
	require.Equal(
		t,
		http.StatusUnauthorized,
		api.Post(path+"/reset", strings.NewReader(`{"expectedGeneration":1}`)).Code,
	)
	rec = api.Post(
		path+"/reset",
		auth,
		"Content-Type: application/json",
		strings.NewReader(`{"expectedGeneration":1}`),
	)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &s))
	require.EqualValues(t, 2, s.Generation)
	require.Zero(t, s.UsedBytes)

	rec = api.Post(
		path+"/reset",
		auth,
		"Content-Type: application/json",
		strings.NewReader(`{"expectedGeneration":1}`),
	)
	decodeProblem(t, rec, CodePreconditionFailed)
	require.Equal(
		t,
		http.StatusUnprocessableEntity,
		api.Post(
			path+"/reset",
			auth,
			"Content-Type: application/json",
			strings.NewReader(`{}`),
		).Code,
	)
	require.Equal(
		t,
		http.StatusNotFound,
		api.Get(Prefix+"/nodes/99999/relay-quota", auth).Code,
	)

	b.RelayQuota = nil
	disabled := newTestAPI(t, b)
	decodeProblem(t, disabled.Get(path, auth), CodeUpdateRefused)
}

func apiRelayQuota(t *testing.T, b Backend, id uint64) *quota.Manager {
	t.Helper()

	dir := quota.Directory{
		ByKey: func(k key.NodePublic) (quota.Node, bool) {
			n, ok := b.State.GetNodeByNodeKey(k)
			if !ok {
				return quota.Node{}, false
			}

			return quota.Node{ID: n.ID().Uint64(), Authorized: true}, true
		},
		ByID: func(id uint64) (quota.Node, bool) {
			n, ok := b.State.GetNodeByID(types.NodeID(id))
			if !ok {
				return quota.Node{}, false
			}

			return quota.Node{ID: n.ID().Uint64(), Authorized: true}, true
		},
	}
	m, err := quota.Open(
		t.Context(),
		filepath.Join(t.TempDir(), "quota.db"),
		quota.Options{
			LimitBytes: 10, Action: quota.DenyRelay, NodeIDs: []uint64{id},
		},
		dir,
		nil,
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Close() })

	return m
}
