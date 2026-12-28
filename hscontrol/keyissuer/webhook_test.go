package keyissuer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestWebhookHandler(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	svc, err := NewService(&fakeBackend{}, Options{
		ServerURL:  "https://tail.201807.xyz",
		User:       "default",
		Tags:       []string{"tag:relay-metered"},
		DefaultTTL: 15 * time.Minute,
		MaxTTL:     time.Hour,
		DailyLimit: 5,
		Cooldown:   30 * time.Second,
		Now:        func() time.Time { return now },
	})
	require.NoError(t, err)

	handler := NewWebhookHandler(svc, WebhookConfig{
		Token:             "super-secret-webhook-token",
		AllowedRequesters: []string{"wx:alice"},
	})

	t.Run("rejects GET with 405", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"/bot/issue-key",
			nil,
		)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusMethodNotAllowed, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	})

	t.Run("rejects missing or wrong token with 401", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"/bot/issue-key",
			strings.NewReader(`{"requester":"wx:alice"}`),
		)
		req.Header.Set("Authorization", "Bearer wrong")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("rejects requester outside allowlist with 403", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"/bot/issue-key",
			strings.NewReader(`{"requester":"wx:bob"}`),
		)
		req.Header.Set("X-Issuer-Token", "super-secret-webhook-token")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("issues one key with Bearer auth and limits retries", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"/bot/issue-key",
			strings.NewReader(
				`{"requester":"wx:alice","hostname":"alice-win","ttl":"20m","note":"openclaw"}`,
			),
		)
		req.Header.Set("Authorization", "Bearer super-secret-webhook-token")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

		const invite = "https://tail.201807.xyz?hostname=alice-win&key=hskey-auth-test-1"

		var got IssuedKey

		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Equal(t, "hskey-auth-test-1", got.Key)
		require.False(t, got.Reusable)
		require.Equal(t, int64(1200), got.TTLSeconds)
		require.Equal(t, invite, got.InviteURL)
		require.Equal(t, 4, got.RemainingToday)

		// Immediate second call hits cooldown -> 429 with Retry-After.
		req2 := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"/bot/issue-key",
			strings.NewReader(`{"requester":"wx:alice"}`),
		)
		req2.Header.Set("X-Issuer-Token", "super-secret-webhook-token")

		rec2 := httptest.NewRecorder()
		handler.ServeHTTP(rec2, req2)
		require.Equal(t, http.StatusTooManyRequests, rec2.Code)
		require.NotEmpty(t, rec2.Header().Get("Retry-After"))
	})
}
