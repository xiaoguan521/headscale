package hscontrol

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/juanfont/headscale/hscontrol/keyissuer"
	"github.com/juanfont/headscale/hscontrol/syremote"
	"github.com/juanfont/headscale/hscontrol/types"
)

var (
	// Keep in sync with deploy/telegram-worker/worker.mjs.
	telegramRelayTokenPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)
	errKeyIssuerInvalidRelayToken = errors.New(
		"key_issuer.telegram.relay_token must be 32-128 letters, digits, hyphens or underscores",
	)
	errKeyIssuerEmptyTelegramToken = errors.New("resolved Telegram credential is empty")
	errKeyIssuerEmptyWebhookToken  = errors.New(
		"resolved key_issuer.webhook.token is empty",
	)
)

type stateKeyIssuerBackend struct {
	h *Headscale
}

func (b stateKeyIssuerBackend) CreateOneTimeKey(
	_ context.Context,
	user string,
	tags []string,
	ephemeral bool,
	expiration time.Time,
) (keyissuer.CreatedKey, error) {
	var (
		userID   *types.UserID
		userName string
	)

	trimmedUser := strings.TrimSpace(user)
	if trimmedUser != "" {
		u, err := b.resolveUser(trimmedUser)
		if err != nil {
			return keyissuer.CreatedKey{}, err
		}

		uid := types.UserID(u.ID)
		userID = &uid
		userName = u.Username()
	}

	pak, err := b.h.state.CreatePreAuthKey(
		userID,
		false, // strictly one-time: never reusable
		ephemeral,
		&expiration,
		tags,
	)
	if err != nil {
		return keyissuer.CreatedKey{}, err
	}

	exp := expiration
	if pak.Expiration != nil {
		exp = *pak.Expiration
	}

	if userName == "" && pak.User != nil {
		userName = pak.User.Username()
	}

	return keyissuer.CreatedKey{
		ID:         pak.ID,
		Key:        pak.Key,
		Expiration: exp,
		Ephemeral:  pak.Ephemeral,
		User:       userName,
		Tags:       pak.Tags,
	}, nil
}

func (b stateKeyIssuerBackend) resolveUser(spec string) (*types.User, error) {
	id, err := strconv.ParseUint(spec, 10, 64)
	if err == nil && id > 0 {
		u, uErr := b.h.state.GetUserByID(types.UserID(id))
		if uErr == nil && u != nil {
			return u, nil
		}
	}

	u, err := b.h.state.GetUserByName(spec)
	if err != nil {
		return nil, fmt.Errorf("looking up key_issuer.user %q: %w", spec, err)
	}

	return u, nil
}

func (h *Headscale) initKeyIssuer() error {
	cfg := h.cfg.KeyIssuer
	if !cfg.Enabled {
		return nil
	}

	svc, err := keyissuer.NewService(stateKeyIssuerBackend{h: h}, keyissuer.Options{
		ServerURL:  h.cfg.ServerURL,
		User:       cfg.User,
		Tags:       cfg.Tags,
		Ephemeral:  cfg.Ephemeral,
		DefaultTTL: cfg.TTL,
		MaxTTL:     cfg.MaxTTL,
		DailyLimit: cfg.DailyLimit,
		Cooldown:   cfg.Cooldown,
	})
	if err != nil {
		return fmt.Errorf("init key issuer service: %w", err)
	}

	if cfg.Webhook.Enabled {
		webhookToken, err := types.ResolveSecret(
			"key_issuer.webhook.token",
			string(cfg.Webhook.Token),
		)
		if err != nil {
			return err
		}

		webhookToken = strings.TrimSpace(webhookToken)
		if webhookToken == "" {
			return errKeyIssuerEmptyWebhookToken
		}

		h.keyIssuerWebhook = keyissuer.NewWebhookHandler(svc, keyissuer.WebhookConfig{
			Token:             webhookToken,
			AllowedRequesters: cfg.Webhook.AllowedRequesters,
		})
	}

	if cfg.Telegram.Enabled {
		botToken, err := types.ResolveSecret(
			"key_issuer.telegram.bot_token",
			string(cfg.Telegram.BotToken),
		)
		if err != nil {
			return err
		}

		relayToken, err := types.ResolveSecret(
			"key_issuer.telegram.relay_token",
			string(cfg.Telegram.RelayToken),
		)
		if err != nil {
			return err
		}

		relayToken = strings.TrimSpace(relayToken)
		if relayToken != "" && !telegramRelayTokenPattern.MatchString(relayToken) {
			return errKeyIssuerInvalidRelayToken
		}

		if strings.TrimSpace(botToken) == "" && relayToken == "" {
			return errKeyIssuerEmptyTelegramToken
		}

		allowedUsers := parseInt64IDs(cfg.Telegram.AllowedUserIDs)
		allowedChats := parseInt64IDs(cfg.Telegram.AllowedChatIDs)

		h.keyIssuerTelegram = keyissuer.NewTelegramBot(svc, keyissuer.TelegramConfig{
			BotToken:       botToken,
			APIBaseURL:     string(cfg.Telegram.APIBaseURL),
			RelayToken:     relayToken,
			AllowedUserIDs: allowedUsers,
			AllowedChatIDs: allowedChats,
			PollTimeout:    cfg.Telegram.PollTimeout,
			CreateInviteCode: func(
				_ context.Context,
				createdBy string,
				maxUses int,
				ttlHours int,
				plan string,
			) (keyissuer.InviteCodeResult, error) {
				if h.syremoteSvc == nil {
					return keyissuer.InviteCodeResult{}, keyissuer.ErrInviteCodeDisabled
				}

				row, err := h.syremoteSvc.CreateInviteCode(
					createdBy,
					syremote.CreateInviteCodeRequest{
						MaxUses:  maxUses,
						TTLHours: ttlHours,
						Plan:     plan,
					},
				)
				if err != nil {
					return keyissuer.InviteCodeResult{}, err
				}

				return keyissuer.InviteCodeResult{
					Code:      row.Code,
					MaxUses:   row.MaxUses,
					Plan:      row.Plan,
					ExpiresAt: row.ExpiresAt,
				}, nil
			},
			ResetPassword: func(
				_ context.Context,
				username string,
			) (keyissuer.ResetPasswordResult, error) {
				if h.syremoteSvc == nil {
					return keyissuer.ResetPasswordResult{}, keyissuer.ErrResetPasswordDisabled
				}

				res, err := h.syremoteSvc.ResetPassword(username)
				if err != nil {
					var apiErr *syremote.APIError
					if errors.As(err, &apiErr) && apiErr.Code == "ACCOUNT_NOT_FOUND" {
						return keyissuer.ResetPasswordResult{}, keyissuer.ErrAccountNotFound
					}

					return keyissuer.ResetPasswordResult{}, err
				}

				return keyissuer.ResetPasswordResult{
					Username:          res.Username,
					TemporaryPassword: res.TemporaryPassword,
				}, nil
			},
		})
	}

	h.keyIssuer = svc

	return nil
}

func (h *Headscale) startKeyIssuer(ctx context.Context) func() {
	if h.keyIssuerTelegram == nil {
		return func() {}
	}

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	go func() {
		defer close(done)

		h.keyIssuerTelegram.Run(ctx)
	}()

	return sync.OnceFunc(func() {
		cancel()
		<-done
	})
}

func parseInt64IDs(in []string) []int64 {
	out := make([]int64, 0, len(in))
	for _, raw := range in {
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err == nil {
			out = append(out, n)
		}
	}

	return out
}
