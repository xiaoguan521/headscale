package hscontrol

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/derp/quota"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestRelayQuotaWholeNodeAndRegistration(t *testing.T) {
	for _, action := range []string{quota.ExpireNode, quota.DenyRelay} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			app := createTestApp(t, func(cfg *types.Config) {
				cfg.ServerURL = "https://headscale.example.com"
				cfg.DERP.URLs = nil
				cfg.DERP.Server = types.DERPServerConfig{
					Enabled:        true,
					RegionID:       999,
					VerifyClients:  true,
					AddRegionToMap: true,
					STUNAddr:       "127.0.0.1:3478",
					PrivateKeyPath: filepath.Join(dir, "derp.key"),
				}
				cfg.DERP.Quota = types.RelayQuotaConfig{
					Enabled: true, DatabasePath: filepath.Join(dir, "quota.db"),
					LimitBytes: 10, Action: action, NodeIDs: []string{"1"},
				}
			})
			t.Cleanup(app.closeRelayQuota)
			t.Cleanup(func() { _ = app.DERPServer.Close() })

			u := app.state.CreateUserForTest("quota-user")
			n := app.state.CreateRegisteredNodeForTest(u, "metered")
			peer := app.state.CreateRegisteredNodeForTest(u, "exempt")
			app.state.PutNodeInStoreForTest(*n)
			app.state.PutNodeInStoreForTest(*peer)
			require.EqualValues(t, 1, n.ID)
			require.True(t, app.relayQuota.Allow(n.NodeKey, peer.NodeKey, 10))

			ctx, cancel := context.WithCancel(t.Context())

			done := make(chan struct{})
			go func() { defer close(done); app.relayQuota.Run(ctx) }()

			t.Cleanup(func() { cancel(); <-done })

			if action == quota.ExpireNode {
				require.Eventually(t, func() bool {
					v, ok := app.state.GetNodeByID(n.ID)
					return ok && v.IsExpired()
				}, 5*time.Second, time.Millisecond)

				for _, nk := range []key.NodePublic{n.NodeKey, key.NewNode().Public()} {
					_, err := app.handleRegister(
						t.Context(),
						tailcfg.RegisterRequest{
							NodeKey: nk,
							Auth:    &tailcfg.RegisterResponseAuth{AuthKey: "an-old-key"},
						},
						n.MachineKey,
					)
					httpErr, ok := errors.AsType[HTTPError](err)
					require.True(t, ok)
					require.Equal(t, http.StatusForbidden, httpErr.Code)
				}
			} else {
				<-done

				v, ok := app.state.GetNodeByID(n.ID)
				require.True(t, ok)
				require.False(
					t,
					v.IsExpired(),
					"deny-relay must leave the direct node authorized",
				)
			}

			v, ok := app.state.GetNodeByID(peer.ID)
			require.True(t, ok)
			require.False(t, v.IsExpired(), "an unmetered peer must not be expired")

			s, err := app.relayQuota.Reset(n.ID.Uint64(), 1)
			require.NoError(t, err)
			require.Zero(t, s.UsedBytes)
			require.NoError(
				t,
				app.checkRelayQuotaRegistration(t.Context(), n.MachineKey, n.NodeKey),
			)
		})
	}
}
