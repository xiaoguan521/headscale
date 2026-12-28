package config_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

func TestKeyIssuerTelegramRelay(t *testing.T) {
	t.Parallel()

	const data = `server_url: https://headscale.example.com
key_issuer:
  enabled: true
  user: default
  telegram:
    enabled: true
    api_base_url: https://tg.example.com/
    allowed_user_ids: ["12345"]
`

	loaded, err := config.LoadData("config.yaml", ".yaml", []byte(data), []string{
		"HEADSCALE_KEY_ISSUER_TELEGRAM_RELAY_TOKEN=private-relay-credential-for-testing",
	})
	require.NoError(t, err)
	require.NoError(t, config.Validate(loaded.Config))
	tg := &loaded.Config.KeyIssuer.Telegram
	require.Equal(t, types.HTTPURL("https://tg.example.com/"), tg.APIBaseURL)
	require.Equal(t, types.Secret("private-relay-credential-for-testing"), tg.RelayToken)

	tg.BotToken = "123:abc"
	loaded.Config.KeyIssuer.Webhook.Token = "private-webhook-credential"
	dump, err := json.Marshal(loaded.Config)
	require.NoError(t, err)
	require.NotContains(t, string(dump), "private-relay-credential")
	require.NotContains(t, string(dump), "private-webhook-credential")
	require.NotContains(t, string(dump), "123:abc")

	require.ErrorContains(t, config.Validate(loaded.Config), "mutually exclusive")

	tg.BotToken = ""
	tg.APIBaseURL = ""

	require.ErrorContains(
		t,
		config.Validate(loaded.Config),
		"requires key_issuer.telegram.api_base_url",
	)

	for _, base := range []types.HTTPURL{
		"http://tg.example.com",
		"//tg.example.com",
		"https://",
		"https://private-relay-credential@tg.example.com",
		"https://tg.example.com/botprivate-relay-credential",
		"https://tg.example.com?token=private-relay-credential",
		"https://tg.example.com#private-relay-credential",
	} {
		tg.APIBaseURL = base
		err := config.Validate(loaded.Config)
		require.ErrorContains(t, err, "key_issuer.telegram.api_base_url")
		require.NotContains(t, err.Error(), "private-relay-credential")
	}
}

func validKeyIssuerBaseConfig() types.Config {
	cfg := config.Default()
	cfg.ServerURL = "https://headscale.example.com"

	return cfg
}

func TestKeyIssuerConfigValidation(t *testing.T) {
	t.Parallel()

	t.Run("disabled by default passes validation", func(t *testing.T) {
		t.Parallel()

		cfg := validKeyIssuerBaseConfig()
		require.False(t, cfg.KeyIssuer.Enabled)
		require.NoError(t, config.Validate(&cfg))
	})

	t.Run("valid telegram and webhook config passes", func(t *testing.T) {
		t.Parallel()

		cfg := validKeyIssuerBaseConfig()
		cfg.KeyIssuer.Enabled = true
		cfg.KeyIssuer.User = "default"
		cfg.KeyIssuer.Tags = []string{"tag:relay-metered"}
		cfg.KeyIssuer.TTL = 15 * time.Minute
		cfg.KeyIssuer.MaxTTL = time.Hour
		cfg.KeyIssuer.DailyLimit = 10
		cfg.KeyIssuer.Cooldown = 30 * time.Second
		cfg.KeyIssuer.Telegram = types.TelegramKeyIssuerConfig{
			Enabled:        true,
			BotToken:       "123456:telegram-secret",
			AllowedUserIDs: []string{"123456789"},
			AllowedChatIDs: []string{"-1001234567890"},
			PollTimeout:    30 * time.Second,
		}
		cfg.KeyIssuer.Webhook = types.WebhookKeyIssuerConfig{
			Enabled:           true,
			Token:             "webhook-secret-token",
			AllowedRequesters: []string{"wx:alice"},
		}

		require.NoError(t, config.Validate(&cfg))
	})

	t.Run("tag-only key issuer without user passes", func(t *testing.T) {
		t.Parallel()

		cfg := validKeyIssuerBaseConfig()
		cfg.KeyIssuer.Enabled = true
		cfg.KeyIssuer.Tags = []string{"tag:relay-metered"}
		cfg.KeyIssuer.Webhook = types.WebhookKeyIssuerConfig{
			Enabled: true,
			Token:   "webhook-secret-token",
		}

		require.NoError(t, config.Validate(&cfg))
	})

	cases := []struct {
		name   string
		mutate func(*types.Config)
		want   string
	}{
		{
			name: "missing user and tags",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.Webhook.Enabled = true
				c.KeyIssuer.Webhook.Token = "secret"
			},
			want: "at least one of key_issuer.user or key_issuer.tags",
		},
		{
			name: "invalid tag prefix",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.Tags = []string{"relay-metered"}
				c.KeyIssuer.Webhook.Enabled = true
				c.KeyIssuer.Webhook.Token = "secret"
			},
			want: "key_issuer.tags must contain tag: names",
		},
		{
			name: "ttl too short",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.User = "default"
				c.KeyIssuer.TTL = 10 * time.Second
				c.KeyIssuer.Webhook.Enabled = true
				c.KeyIssuer.Webhook.Token = "secret"
			},
			want: "key_issuer.ttl must be between 1m and 24h",
		},
		{
			name: "ttl exceeds 24h",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.User = "default"
				c.KeyIssuer.TTL = 48 * time.Hour
				c.KeyIssuer.Webhook.Enabled = true
				c.KeyIssuer.Webhook.Token = "secret"
			},
			want: "key_issuer.ttl must be between 1m and 24h",
		},
		{
			name: "max_ttl smaller than ttl",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.User = "default"
				c.KeyIssuer.TTL = 30 * time.Minute
				c.KeyIssuer.MaxTTL = 10 * time.Minute
				c.KeyIssuer.Webhook.Enabled = true
				c.KeyIssuer.Webhook.Token = "secret"
			},
			want: "key_issuer.max_ttl must be greater than or equal to key_issuer.ttl",
		},
		{
			name: "no channel enabled",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.User = "default"
			},
			want: "requires at least one channel",
		},
		{
			name: "telegram missing bot token",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.User = "default"
				c.KeyIssuer.Telegram.Enabled = true
				c.KeyIssuer.Telegram.AllowedUserIDs = []string{"12345"}
			},
			want: "key_issuer.telegram.bot_token is required",
		},
		{
			name: "telegram empty allowed_user_ids fails closed",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.User = "default"
				c.KeyIssuer.Telegram.Enabled = true
				c.KeyIssuer.Telegram.BotToken = "123:abc"
			},
			want: "key_issuer.telegram.allowed_user_ids must not be empty",
		},
		{
			name: "telegram non-numeric allowed_user_ids",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.User = "default"
				c.KeyIssuer.Telegram.Enabled = true
				c.KeyIssuer.Telegram.BotToken = "123:abc"
				c.KeyIssuer.Telegram.AllowedUserIDs = []string{"@alice"}
			},
			want: "positive numeric Telegram user IDs",
		},
		{
			name: "telegram poll_timeout out of range",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.User = "default"
				c.KeyIssuer.Telegram.Enabled = true
				c.KeyIssuer.Telegram.BotToken = "123:abc"
				c.KeyIssuer.Telegram.AllowedUserIDs = []string{"12345"}
				c.KeyIssuer.Telegram.PollTimeout = 2 * time.Second
			},
			want: "key_issuer.telegram.poll_timeout must be between 5s and 60s",
		},
		{
			name: "webhook missing token",
			mutate: func(c *types.Config) {
				c.KeyIssuer.Enabled = true
				c.KeyIssuer.User = "default"
				c.KeyIssuer.Webhook.Enabled = true
			},
			want: "key_issuer.webhook.token is required",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := validKeyIssuerBaseConfig()
			tc.mutate(&cfg)
			err := config.Validate(&cfg)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}
}
