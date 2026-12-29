package hscontrol

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/juanfont/headscale/hscontrol/syremote"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog/log"
	"tailscale.com/types/views"
)

const syremoteSweepInterval = time.Minute

type stateSyRemoteBackend struct {
	h *Headscale
}

func (b stateSyRemoteBackend) CreateUser(user types.User) (*types.User, error) {
	created, c, err := b.h.state.CreateLocalUser(user)
	if err != nil {
		return nil, err
	}

	if !c.IsEmpty() {
		b.h.Change(c)
	}

	return created, nil
}

func (b stateSyRemoteBackend) GetUserByID(id types.UserID) (*types.User, error) {
	return b.h.state.GetUserByID(id)
}

func (b stateSyRemoteBackend) GetUserByName(name string) (*types.User, error) {
	return b.h.state.GetUserByName(name)
}

func (b stateSyRemoteBackend) ListNodesByUser(
	id types.UserID,
) views.Slice[types.NodeView] {
	return b.h.state.ListNodesByUser(id)
}

func (b stateSyRemoteBackend) GetNodeByID(id types.NodeID) (types.NodeView, bool) {
	return b.h.state.GetNodeByID(id)
}

func (b stateSyRemoteBackend) RenameNode(
	id types.NodeID,
	newName string,
) (types.NodeView, error) {
	node, c, err := b.h.state.RenameNode(id, newName)
	if err != nil {
		return types.NodeView{}, err
	}

	if !c.IsEmpty() {
		b.h.Change(c)
	}

	return node, nil
}

func (b stateSyRemoteBackend) DeleteNode(node types.NodeView) error {
	changes, err := b.h.state.DeleteNode(node)
	if len(changes) > 0 {
		b.h.Change(changes...)
	}

	return err
}

func (b stateSyRemoteBackend) CreatePreAuthKey(
	userID types.UserID,
	expiration time.Time,
	tags []string,
) (*types.PreAuthKeyNew, error) {
	uid := userID

	return b.h.state.CreatePreAuthKey(
		&uid,
		false, // strictly one-time
		false,
		&expiration,
		tags,
	)
}

func (b stateSyRemoteBackend) RefreshAssistPolicy() {
	c := b.h.state.RefreshAssistPolicy()
	if !c.IsEmpty() {
		b.h.Change(c)
	}
}

func (b stateSyRemoteBackend) BaseDomain() string {
	return b.h.cfg.DNSConfig.BaseDomain
}

func (b stateSyRemoteBackend) ServerURL() string {
	return b.h.cfg.ServerURL
}

func (h *Headscale) initSyRemote() error {
	cfg := h.cfg.SyRemote
	if !cfg.Enabled {
		return nil
	}

	var secretBytes []byte

	if rawSecret := strings.TrimSpace(string(cfg.JWTSecret)); rawSecret != "" {
		resolved, err := types.ResolveSecret("syremote.jwt_secret", rawSecret)
		if err != nil {
			return err
		}

		secretBytes = []byte(strings.TrimSpace(resolved))
	}

	if len(secretBytes) == 0 && h.noisePrivateKey != nil {
		txt, err := h.noisePrivateKey.MarshalText()
		if err != nil {
			return fmt.Errorf("deriving syremote secret from noise key: %w", err)
		}

		sum := sha256.Sum256(append([]byte("syremote-derived-secret-v1:"), txt...))
		secretBytes = sum[:]
	}

	var adminToken string

	if rawAdmin := strings.TrimSpace(string(cfg.AdminToken)); rawAdmin != "" {
		resolved, err := types.ResolveSecret("syremote.admin_token", rawAdmin)
		if err != nil {
			return err
		}

		adminToken = strings.TrimSpace(resolved)
	}

	svc, err := syremote.NewService(
		h.state.DB().DB,
		stateSyRemoteBackend{h: h},
		syremote.Options{
			RelayQuota:        h.relayQuota,
			Secret:            secretBytes,
			AdminToken:        adminToken,
			RequireInviteCode: cfg.RequireInviteCode,
			AssistGrantTTL:    cfg.AssistGrantTTL,
			DefaultPlan:       cfg.DefaultPlan,
			EnrollTags:        cfg.EnrollTags,
		},
	)
	if err != nil {
		return fmt.Errorf("init syremote service: %w", err)
	}

	h.syremoteSvc = svc
	h.syremoteHandler = syremote.NewHandler(svc)
	h.state.SetAssistGrantProvider(svc.ActiveGrantPairs)

	log.Info().
		Bool("require_invite_code", cfg.RequireInviteCode).
		Dur("assist_grant_ttl", cfg.AssistGrantTTL).
		Msg("SyRemote multi-user and remote assistance API enabled at /syremote/api")

	return nil
}

func (h *Headscale) startSyRemote(ctx context.Context) func() {
	if h.syremoteSvc == nil {
		return func() {}
	}

	sweepCtx, cancel := context.WithCancel(ctx)

	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(syremoteSweepInterval)
		defer ticker.Stop()

		for {
			select {
			case <-sweepCtx.Done():
				return
			case <-ticker.C:
				if expired := h.syremoteSvc.SweepExpiredGrants(); expired > 0 {
					log.Info().
						Int("expired_grants", expired).
						Msg("expired SyRemote cross-user assist grants and refreshed policy")
				}
			}
		}
	})

	return func() {
		cancel()
		wg.Wait()
	}
}
