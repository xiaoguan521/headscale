package hscontrol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/keyissuer"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

func TestKeyIssuerTelegramRelaySecret(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "relay")
	cfg := &types.Config{
		ServerURL: "https://headscale.example.com",
		KeyIssuer: types.KeyIssuerConfig{
			Enabled: true,
			User:    "issuer-user",
			TTL:     15 * time.Minute,
			MaxTTL:  time.Hour,
			Telegram: types.TelegramKeyIssuerConfig{
				Enabled:        true,
				APIBaseURL:     "https://tg.example.com",
				RelayToken:     types.Secret("file:" + path),
				AllowedUserIDs: []string{"12345"},
				PollTimeout:    30 * time.Second,
			},
		},
	}
	app := &Headscale{cfg: cfg}
	require.ErrorContains(t, app.initKeyIssuer(), "key_issuer.telegram.relay_token")
	require.NoError(t, os.WriteFile(path, []byte("123:wrong-token"), 0o600))

	err := app.initKeyIssuer()
	require.ErrorIs(t, err, errKeyIssuerInvalidRelayToken)
	require.NotContains(t, err.Error(), "wrong-token")
	require.Nil(t, app.keyIssuerTelegram)

	secret := strings.Repeat("ab", 32) + "\n"
	require.NoError(t, os.WriteFile(path, []byte(secret), 0o600))
	require.NoError(t, app.initKeyIssuer())
	require.NotNil(t, app.keyIssuerTelegram)
}

func TestKeyIssuerWebhookEndToEnd(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "issuer_token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("file-backed-secret\n"), 0o600))

	app := createTestApp(t, func(cfg *types.Config) {
		cfg.ServerURL = "https://tail.201807.xyz"
		cfg.KeyIssuer = types.KeyIssuerConfig{
			Enabled:    true,
			User:       "issuer-user",
			Tags:       []string{"tag:relay-metered"},
			Ephemeral:  false,
			TTL:        15 * time.Minute,
			MaxTTL:     time.Hour,
			DailyLimit: 5,
			Cooldown:   time.Second,
			Webhook: types.WebhookKeyIssuerConfig{
				Enabled:           true,
				Token:             types.Secret("file:" + tokenFile),
				AllowedRequesters: []string{"wx:alice"},
			},
		}
	})

	u := app.state.CreateUserForTest("issuer-user")
	handler := app.HTTPHandler()

	// Unauthorized call fails with 401.
	reqUnauth := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"/bot/issue-key",
		strings.NewReader(`{"requester":"wx:alice"}`),
	)
	recUnauth := httptest.NewRecorder()
	handler.ServeHTTP(recUnauth, reqUnauth)
	require.Equal(t, http.StatusUnauthorized, recUnauth.Code)

	// Authorized call with file-backed secret mints a real one-time Headscale PreAuthKey.
	req := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"/bot/issue-key",
		strings.NewReader(`{"requester":"wx:alice","hostname":"alice-pc","ttl":"10m"}`),
	)
	req.Header.Set("Authorization", "Bearer file-backed-secret")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var issued keyissuer.IssuedKey
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &issued))
	require.NotEmpty(t, issued.Key)
	require.NotZero(t, issued.KeyID)
	require.False(t, issued.Reusable)
	require.Equal(t, "issuer-user", issued.User)
	require.Equal(t, []string{"tag:relay-metered"}, issued.Tags)
	require.Equal(t, int64(600), issued.TTLSeconds)
	require.Contains(t, issued.InviteURL, "https://tail.201807.xyz?")
	require.Contains(t, issued.InviteURL, "hostname=alice-pc")
	require.Equal(t, 4, issued.RemainingToday)

	// Verify the minted key actually exists in Headscale state as a one-time key.
	keys, err := app.state.ListPreAuthKeys()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.Equal(t, issued.KeyID, keys[0].ID)
	require.False(t, keys[0].Reusable)
	require.False(t, keys[0].Used)
	require.Equal(t, []string{"tag:relay-metered"}, keys[0].Tags)
	require.NotNil(t, keys[0].UserID)
	require.Equal(t, u.ID, *keys[0].UserID)
	require.NotNil(t, keys[0].Expiration)
	require.WithinDuration(
		t,
		time.Now().Add(10*time.Minute),
		*keys[0].Expiration,
		15*time.Second,
	)
}
