package keyissuer

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	// MinTTL is the minimum allowed lifetime for an issued one-time key.
	MinTTL = time.Minute
	// MaxAllowedTTL is the hard ceiling for any issued one-time key.
	MaxAllowedTTL = 24 * time.Hour

	dailyWindow = 24 * time.Hour
)

var (
	// ErrInvalidHostname indicates a caller-supplied hostname is not a valid DNS label.
	ErrInvalidHostname = errors.New(
		"invalid hostname: use 1-63 lowercase letters, digits, or hyphens",
	)
	// ErrInvalidTTL indicates a caller-supplied TTL could not be parsed or is outside bounds.
	ErrInvalidTTL = errors.New("invalid ttl: must be between 1m and configured max_ttl")
	// ErrBackendRequired indicates Service was constructed without a key-creation backend.
	ErrBackendRequired = errors.New("key issuer backend is required")
)

// RateLimitError is returned when a requester hits the cooldown or daily issuance cap.
type RateLimitError struct {
	Kind       string
	RetryAfter time.Duration
	Limit      int
}

func (e *RateLimitError) Error() string {
	retry := max(e.RetryAfter.Round(time.Second), time.Second)

	if e.Kind == "daily_limit" {
		return fmt.Sprintf(
			"daily key limit (%d/24h) reached; retry in %s",
			e.Limit,
			retry,
		)
	}

	return fmt.Sprintf("request cooldown active; retry in %s", retry)
}

// CreatedKey is the result returned by the Headscale state backend when a
// one-time pre-authentication key is persisted.
type CreatedKey struct {
	ID         uint64
	Key        string
	Expiration time.Time
	Ephemeral  bool
	User       string
	Tags       []string
}

// Backend mints a strictly one-time (non-reusable) pre-authentication key in Headscale.
type Backend interface {
	CreateOneTimeKey(
		ctx context.Context,
		user string,
		tags []string,
		ephemeral bool,
		expiration time.Time,
	) (CreatedKey, error)
}

// Options configures a key-issuing Service.
type Options struct {
	ServerURL  string
	User       string
	Tags       []string
	Ephemeral  bool
	DefaultTTL time.Duration
	MaxTTL     time.Duration
	DailyLimit int
	Cooldown   time.Duration
	Now        func() time.Time
}

// IssueRequest describes a single one-time key request from a bot channel.
type IssueRequest struct {
	Channel   string
	Requester string
	Hostname  string
	TTL       time.Duration
	Note      string
}

// IssuedKey is the response payload returned to callers after minting a key.
type IssuedKey struct {
	Key            string    `json:"key"`
	KeyID          uint64    `json:"key_id"`
	LoginServer    string    `json:"login_server"`
	InviteURL      string    `json:"invite_url"`
	Reusable       bool      `json:"reusable"`
	Ephemeral      bool      `json:"ephemeral"`
	ExpiresAt      time.Time `json:"expires_at"`
	TTLSeconds     int64     `json:"ttl_seconds"`
	User           string    `json:"user,omitempty"`
	Tags           []string  `json:"tags,omitempty"`
	Hostname       string    `json:"hostname,omitempty"`
	RemainingToday int       `json:"remaining_today"`
	DailyLimit     int       `json:"daily_limit"`
}

// QuotaStatus summarizes a requester's current issuance allowance.
type QuotaStatus struct {
	UsedToday      int
	RemainingToday int
	DailyLimit     int
	CooldownRemain time.Duration
	DefaultTTL     time.Duration
	Tags           []string
	User           string
}

type requesterState struct {
	issuedAt []time.Time
	inFlight int
	lastAt   time.Time
}

// Service enforces one-time key policies, rate limits, and audit logging.
type Service struct {
	backend Backend
	opts    Options
	now     func() time.Time

	mu        sync.Mutex
	requester map[string]*requesterState
}

// NewService constructs a Service backed by backend.
func NewService(backend Backend, opts Options) (*Service, error) {
	if backend == nil {
		return nil, ErrBackendRequired
	}

	opts.ServerURL = strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	opts.User = strings.TrimSpace(opts.User)
	opts.Tags = slices.Clone(opts.Tags)

	if opts.DefaultTTL < MinTTL {
		opts.DefaultTTL = 15 * time.Minute
	}

	if opts.DefaultTTL > MaxAllowedTTL {
		opts.DefaultTTL = MaxAllowedTTL
	}

	if opts.MaxTTL <= 0 {
		opts.MaxTTL = opts.DefaultTTL
	}

	if opts.MaxTTL < opts.DefaultTTL {
		opts.MaxTTL = opts.DefaultTTL
	}

	if opts.MaxTTL > MaxAllowedTTL {
		opts.MaxTTL = MaxAllowedTTL
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Service{
		backend:   backend,
		opts:      opts,
		now:       nowFn,
		requester: make(map[string]*requesterState),
	}, nil
}

// Issue validates the request, checks rate limits, mints a one-time key, and
// builds a SyRemote-compatible invite URL. Key secrets are never logged.
func (s *Service) Issue(ctx context.Context, req IssueRequest) (IssuedKey, error) {
	channel := strings.TrimSpace(req.Channel)
	if channel == "" {
		channel = "unknown"
	}

	requester := strings.TrimSpace(req.Requester)
	if requester == "" {
		requester = "anonymous"
	}

	hostname, err := NormalizeHostname(req.Hostname)
	if err != nil {
		return IssuedKey{}, err
	}

	ttl := req.TTL
	if ttl == 0 {
		ttl = s.opts.DefaultTTL
	}

	if ttl < MinTTL || ttl > s.opts.MaxTTL {
		return IssuedKey{}, fmt.Errorf(
			"%w (allowed: %s..%s)",
			ErrInvalidTTL,
			MinTTL,
			s.opts.MaxTTL,
		)
	}

	bucketKey := channel + ":" + requester
	now := s.now().UTC()

	err = s.reserveSlot(bucketKey, now)
	if err != nil {
		log.Warn().
			Str("component", "key_issuer").
			Str("channel", channel).
			Str("requester", requester).
			Err(err).
			Msg("key issuance rejected by rate limit")

		return IssuedKey{}, err
	}

	expiration := now.Add(ttl)

	created, err := s.backend.CreateOneTimeKey(
		ctx,
		s.opts.User,
		slices.Clone(s.opts.Tags),
		s.opts.Ephemeral,
		expiration,
	)
	if err != nil {
		s.releaseSlot(bucketKey)

		log.Error().
			Str("component", "key_issuer").
			Str("channel", channel).
			Str("requester", requester).
			Err(err).
			Msg("failed to mint one-time pre-auth key")

		return IssuedKey{}, fmt.Errorf("creating one-time pre-auth key: %w", err)
	}

	remaining := s.commitSlot(bucketKey, now)

	expiresAt := created.Expiration.UTC()
	if expiresAt.IsZero() {
		expiresAt = expiration
	}

	tags := created.Tags
	if len(tags) == 0 && len(s.opts.Tags) > 0 {
		tags = slices.Clone(s.opts.Tags)
	}

	user := created.User
	if user == "" {
		user = s.opts.User
	}

	inviteURL := BuildInviteURL(s.opts.ServerURL, created.Key, hostname)

	// Audit log intentionally omits created.Key and inviteURL.
	log.Info().
		Str("component", "key_issuer").
		Str("channel", channel).
		Str("requester", requester).
		Uint64("key_id", created.ID).
		Str("user", user).
		Strs("tags", tags).
		Str("hostname", hostname).
		Bool("ephemeral", created.Ephemeral).
		Time("expires_at", expiresAt).
		Int("remaining_today", remaining).
		Str("note", truncateAuditNote(req.Note)).
		Msg("issued one-time pre-auth key")

	return IssuedKey{
		Key:            created.Key,
		KeyID:          created.ID,
		LoginServer:    s.opts.ServerURL,
		InviteURL:      inviteURL,
		Reusable:       false,
		Ephemeral:      created.Ephemeral,
		ExpiresAt:      expiresAt,
		TTLSeconds:     int64(ttl / time.Second),
		User:           user,
		Tags:           tags,
		Hostname:       hostname,
		RemainingToday: remaining,
		DailyLimit:     s.opts.DailyLimit,
	}, nil
}

// Quota returns the requester's current remaining daily allowance and cooldown.
func (s *Service) Quota(channel, requester string) QuotaStatus {
	bucketKey := strings.TrimSpace(channel) + ":" + strings.TrimSpace(requester)
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	used := 0

	var cooldownRemain time.Duration

	if st, ok := s.requester[bucketKey]; ok {
		pruneWindow(st, now)
		used = len(st.issuedAt) + st.inFlight

		if s.opts.Cooldown > 0 && !st.lastAt.IsZero() {
			if rem := st.lastAt.Add(s.opts.Cooldown).Sub(now); rem > 0 {
				cooldownRemain = rem
			}
		}
	}

	remaining := -1
	if s.opts.DailyLimit > 0 {
		remaining = max(s.opts.DailyLimit-used, 0)
	}

	return QuotaStatus{
		UsedToday:      used,
		RemainingToday: remaining,
		DailyLimit:     s.opts.DailyLimit,
		CooldownRemain: cooldownRemain,
		DefaultTTL:     s.opts.DefaultTTL,
		Tags:           slices.Clone(s.opts.Tags),
		User:           s.opts.User,
	}
}

func (s *Service) reserveSlot(bucketKey string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.requester) > 256 {
		s.pruneIdleRequestersLocked(now)
	}

	st, ok := s.requester[bucketKey]
	if !ok {
		st = &requesterState{}
		s.requester[bucketKey] = st
	}

	pruneWindow(st, now)

	if s.opts.Cooldown > 0 && !st.lastAt.IsZero() {
		if rem := st.lastAt.Add(s.opts.Cooldown).Sub(now); rem > 0 {
			return &RateLimitError{
				Kind:       "cooldown",
				RetryAfter: rem,
			}
		}
	}

	if s.opts.DailyLimit > 0 && len(st.issuedAt)+st.inFlight >= s.opts.DailyLimit {
		retryAfter := dailyWindow
		if len(st.issuedAt) > 0 {
			if rem := st.issuedAt[0].Add(dailyWindow).Sub(now); rem > 0 {
				retryAfter = rem
			}
		}

		return &RateLimitError{
			Kind:       "daily_limit",
			RetryAfter: retryAfter,
			Limit:      s.opts.DailyLimit,
		}
	}

	st.inFlight++

	return nil
}

func (s *Service) pruneIdleRequestersLocked(now time.Time) {
	for k, st := range s.requester {
		pruneWindow(st, now)

		cooldownExpired := s.opts.Cooldown <= 0 ||
			st.lastAt.IsZero() ||
			!st.lastAt.Add(s.opts.Cooldown).After(now)

		if st.inFlight == 0 && len(st.issuedAt) == 0 && cooldownExpired {
			delete(s.requester, k)
		}
	}
}

func (s *Service) releaseSlot(bucketKey string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if st, ok := s.requester[bucketKey]; ok && st.inFlight > 0 {
		st.inFlight--
	}
}

func (s *Service) commitSlot(bucketKey string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.requester[bucketKey]
	if !ok {
		st = &requesterState{}
		s.requester[bucketKey] = st
	}

	if st.inFlight > 0 {
		st.inFlight--
	}

	pruneWindow(st, now)
	st.issuedAt = append(st.issuedAt, now)
	st.lastAt = now

	if s.opts.DailyLimit <= 0 {
		return -1
	}

	return max(s.opts.DailyLimit-len(st.issuedAt)-st.inFlight, 0)
}

func pruneWindow(st *requesterState, now time.Time) {
	cutoff := now.Add(-dailyWindow)
	idx := 0

	for idx < len(st.issuedAt) && !st.issuedAt[idx].After(cutoff) {
		idx++
	}

	if idx > 0 {
		st.issuedAt = slices.Clone(st.issuedAt[idx:])
	}
}

// NormalizeHostname validates and lowercases an optional Tailscale/SyRemote hostname label.
func NormalizeHostname(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return "", nil
	}

	if len(h) > 63 || h[0] == '-' || h[len(h)-1] == '-' {
		return "", ErrInvalidHostname
	}

	for i := range len(h) {
		c := h[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'

		if !isLower && !isDigit && c != '-' {
			return "", ErrInvalidHostname
		}
	}

	return h, nil
}

// BuildInviteURL constructs the SyRemote clipboard enrollment URL.
func BuildInviteURL(serverURL, key, hostname string) string {
	base := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if base == "" {
		return key
	}

	u, err := url.Parse(base)
	if err != nil {
		return base + "?key=" + url.QueryEscape(key)
	}

	q := u.Query()
	q.Set("key", key)

	if hostname != "" {
		q.Set("hostname", hostname)
	}

	u.RawQuery = q.Encode()

	return u.String()
}

func truncateAuditNote(note string) string {
	n := strings.TrimSpace(note)
	runes := []rune(n)

	if len(runes) > 120 {
		return string(runes[:120])
	}

	return n
}
