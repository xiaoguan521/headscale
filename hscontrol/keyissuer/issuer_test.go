package keyissuer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

var errFakeDBLocked = errors.New("db locked")

type fakeBackend struct {
	mu      sync.Mutex
	nextID  uint64
	calls   int
	failErr error
}

func (f *fakeBackend) CreateOneTimeKey(
	_ context.Context,
	user string,
	tags []string,
	ephemeral bool,
	expiration time.Time,
) (CreatedKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls++
	if f.failErr != nil {
		return CreatedKey{}, f.failErr
	}

	f.nextID++

	return CreatedKey{
		ID:         f.nextID,
		Key:        fmt.Sprintf("hskey-auth-test-%d", f.nextID),
		Expiration: expiration,
		Ephemeral:  ephemeral,
		User:       user,
		Tags:       tags,
	}, nil
}

func TestServiceIssueRateLimitsAndInviteURL(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	backend := &fakeBackend{}

	svc, err := NewService(backend, Options{
		ServerURL:  "https://tail.201807.xyz/",
		User:       "default",
		Tags:       []string{"tag:relay-metered"},
		DefaultTTL: 15 * time.Minute,
		MaxTTL:     time.Hour,
		DailyLimit: 2,
		Cooldown:   30 * time.Second,
		Now:        func() time.Time { return now },
	})
	require.NoError(t, err)

	// 1st key succeeds with normalized hostname and SyRemote invite URL.
	k1, err := svc.Issue(t.Context(), IssueRequest{
		Channel:   "telegram",
		Requester: "1001",
		Hostname:  "Office-PC",
	})
	require.NoError(t, err)
	require.Equal(t, "hskey-auth-test-1", k1.Key)
	require.False(t, k1.Reusable)
	require.Equal(t, "https://tail.201807.xyz", k1.LoginServer)
	require.Equal(t, "office-pc", k1.Hostname)
	require.Equal(t, []string{"tag:relay-metered"}, k1.Tags)
	require.Equal(t, 1, k1.RemainingToday)
	require.Equal(t, int64(900), k1.TTLSeconds)

	const invite = "https://tail.201807.xyz?hostname=office-pc&key=hskey-auth-test-1"

	require.Equal(t, invite, k1.InviteURL)

	// Immediate 2nd request hits cooldown.
	_, err = svc.Issue(t.Context(), IssueRequest{
		Channel:   "telegram",
		Requester: "1001",
	})

	var rlErr *RateLimitError

	require.ErrorAs(t, err, &rlErr)
	require.Equal(t, "cooldown", rlErr.Kind)

	// Advance past cooldown; 2nd key succeeds with custom TTL within MaxTTL.
	now = now.Add(31 * time.Second)
	k2, err := svc.Issue(t.Context(), IssueRequest{
		Channel:   "telegram",
		Requester: "1001",
		TTL:       30 * time.Minute,
	})
	require.NoError(t, err)
	require.Equal(t, 0, k2.RemainingToday)
	require.Equal(t, int64(1800), k2.TTLSeconds)
	require.Equal(t, "https://tail.201807.xyz?key=hskey-auth-test-2", k2.InviteURL)

	// Advance past cooldown; 3rd request hits daily limit.
	now = now.Add(time.Minute)
	_, err = svc.Issue(t.Context(), IssueRequest{
		Channel:   "telegram",
		Requester: "1001",
	})
	require.ErrorAs(t, err, &rlErr)
	require.Equal(t, "daily_limit", rlErr.Kind)

	// Different requester is unaffected.
	_, err = svc.Issue(t.Context(), IssueRequest{
		Channel:   "telegram",
		Requester: "2002",
	})
	require.NoError(t, err)

	// Advance 24h after first key; slot frees up.
	now = now.Add(24 * time.Hour)
	q := svc.Quota("telegram", "1001")
	require.Equal(t, 0, q.UsedToday)
	require.Equal(t, 2, q.RemainingToday)

	_, err = svc.Issue(t.Context(), IssueRequest{
		Channel:   "telegram",
		Requester: "1001",
	})
	require.NoError(t, err)
}

func TestServiceValidationAndBackendFailureRollback(t *testing.T) {
	t.Parallel()

	backend := &fakeBackend{failErr: errFakeDBLocked}
	svc, err := NewService(backend, Options{
		ServerURL:  "https://tail.201807.xyz",
		User:       "default",
		DefaultTTL: 15 * time.Minute,
		MaxTTL:     30 * time.Minute,
		DailyLimit: 1,
		Cooldown:   time.Minute,
	})
	require.NoError(t, err)

	// Invalid hostname fails before hitting backend.
	_, err = svc.Issue(t.Context(), IssueRequest{
		Channel:   "webhook",
		Requester: "alice",
		Hostname:  "bad_host name!",
	})
	require.ErrorIs(t, err, ErrInvalidHostname)
	require.Zero(t, backend.calls)

	// TTL over MaxTTL fails before hitting backend.
	_, err = svc.Issue(t.Context(), IssueRequest{
		Channel:   "webhook",
		Requester: "alice",
		TTL:       2 * time.Hour,
	})
	require.ErrorIs(t, err, ErrInvalidTTL)
	require.Zero(t, backend.calls)

	// Backend failure does not consume daily quota or cooldown.
	_, err = svc.Issue(t.Context(), IssueRequest{
		Channel:   "webhook",
		Requester: "alice",
	})
	require.Error(t, err)
	require.Equal(t, 1, svc.Quota("webhook", "alice").RemainingToday)

	backend.failErr = nil
	_, err = svc.Issue(t.Context(), IssueRequest{
		Channel:   "webhook",
		Requester: "alice",
	})
	require.NoError(t, err)
}

func TestTruncateAuditNoteUTF8Safe(t *testing.T) {
	t.Parallel()

	//nolint:gosmopolitan // UTF-8 rune truncation test.
	longNote := strings.Repeat("测", 150)
	got := truncateAuditNote(longNote)
	require.True(t, utf8.ValidString(got))
	require.Equal(t, 120, utf8.RuneCountInString(got))
}
