package keyissuer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

//nolint:gosmopolitan // Tests intentional Chinese Telegram bot replies.
func TestTelegramBotEndToEnd(t *testing.T) {
	t.Parallel()

	var (
		mu          sync.Mutex
		sent        []tgSendMessageReq
		decodeErr   error
		encodeErr   error
		updatesSent bool
	)

	allReplied := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/botsecret-token/getUpdates":
			mu.Lock()
			if !updatesSent {
				updatesSent = true
				mu.Unlock()

				err := json.NewEncoder(w).Encode(tgGetUpdatesResp{
					OK: true,
					Result: []tgUpdate{
						{
							UpdateID: 10,
							Message: &tgMessage{
								MessageID: 1,
								From:      &tgUser{ID: 99999, Username: "stranger"},
								Chat:      tgChat{ID: 99999, Type: "private"},
								Text:      "/key",
							},
						},
						{
							UpdateID: 11,
							Message: &tgMessage{
								MessageID: 2,
								From:      &tgUser{ID: 12345, Username: "owner"},
								Chat:      tgChat{ID: 12345, Type: "private"},
								Text:      "/key@MyHeadscaleBot home-pc",
							},
						},
						{
							UpdateID: 12,
							Message: &tgMessage{
								MessageID: 3,
								From:      &tgUser{ID: 12345, Username: "owner"},
								Chat:      tgChat{ID: 12345, Type: "private"},
								Text:      "/quota",
							},
						},
					},
				})
				if err != nil {
					mu.Lock()
					encodeErr = err
					mu.Unlock()
				}

				return
			}
			mu.Unlock()

			// Block subsequent poll until context cancels.
			<-r.Context().Done()

		case "/botsecret-token/sendMessage":
			var req tgSendMessageReq

			err := json.NewDecoder(r.Body).Decode(&req)

			mu.Lock()

			if err != nil && decodeErr == nil {
				decodeErr = err
			}

			sent = append(sent, req)
			count := len(sent)

			mu.Unlock()

			if encErr := json.NewEncoder(w).Encode(tgAPIResp{OK: true}); encErr != nil {
				mu.Lock()
				encodeErr = encErr
				mu.Unlock()
			}

			if count == 3 {
				close(allReplied)
			}

		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	svc, err := NewService(&fakeBackend{}, Options{
		ServerURL:  "https://tail.201807.xyz",
		User:       "default",
		Tags:       []string{"tag:relay-metered"},
		DefaultTTL: 15 * time.Minute,
		MaxTTL:     time.Hour,
		DailyLimit: 5,
		Cooldown:   30 * time.Second,
	})
	require.NoError(t, err)

	bot := NewTelegramBot(svc, TelegramConfig{
		BotToken:       "secret-token",
		AllowedUserIDs: []int64{12345},
		PollTimeout:    5 * time.Second,
		APIBaseURL:     server.URL,
		HTTPClient:     server.Client(),
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() {
		defer close(done)

		bot.Run(ctx)
	}()

	select {
	case <-allReplied:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for telegram replies")
	}

	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()

	require.NoError(t, decodeErr)
	require.NoError(t, encodeErr)
	require.Len(t, sent, 3)

	// 1st message: stranger rejected with their user ID shown for admin setup.
	require.Equal(t, int64(99999), sent[0].ChatID)
	require.Contains(t, sent[0].Text, "未授权访问")
	require.Contains(t, sent[0].Text, "99999")
	require.NotContains(t, sent[0].Text, "hskey-auth-")

	// 2nd message: allowed owner receives SyRemote invite URL and one-time key.
	require.Equal(t, int64(12345), sent[1].ChatID)
	require.Contains(
		t,
		sent[1].Text,
		"https://tail.201807.xyz?hostname=home-pc&key=hskey-auth-test-1",
	)
	require.Contains(t, sent[1].Text, "hskey-auth-test-1")
	require.Contains(t, sent[1].Text, "tag:relay-metered")

	// 3rd message: /quota reflects 1 used out of 5.
	require.Equal(t, int64(12345), sent[2].ChatID)
	require.Contains(t, sent[2].Text, "已用 1 / 5（剩余 4）")
}

func TestTelegramSanitizeErrorRedactsToken(t *testing.T) {
	t.Parallel()

	bot := &TelegramBot{token: "123456:SUPER_SECRET_BOT_TOKEN"}
	sanitized := bot.sanitizeError(context.DeadlineExceeded)
	require.Equal(t, context.DeadlineExceeded.Error(), sanitized)

	errWithToken := fmt.Errorf(
		"Post https://api.telegram.org/bot%s/getUpdates: %w",
		bot.token,
		context.DeadlineExceeded,
	)
	redacted := bot.sanitizeError(errWithToken)

	require.NotContains(t, redacted, "SUPER_SECRET_BOT_TOKEN")
	require.Contains(t, redacted, "<redacted>")
}
