// Package quota enforces persistent, per-node quotas on embedded DERP payloads.
// A byte is charged at admission to the destination writer, not at delivery to
// the remote application. Queue drops and quota refusals are not charged.
package quota

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	_ "github.com/glebarez/go-sqlite" // The same driver as Headscale's primary database.
	"tailscale.com/types/key"
)

const (
	DenyRelay  = "deny-relay"
	ExpireNode = "expire-node"
)

var (
	errInvalidOptions = errors.New("invalid relay quota options or directory")
	ErrGeneration     = errors.New("relay quota generation changed")
	ErrUnknownNode    = errors.New("unknown relay node")
)

// Node is an authenticated Headscale identity. Tags must be the authorized tags,
// never the client's requested tags. ID must survive a NodePublic key rotation.
type Node struct {
	ID         uint64
	UserID     uint64
	Tags       []string
	Authorized bool
}

// Options selects the nodes charged. The limit applies to each node's combined
// send and receive payloads. A transfer between two metered nodes charges each
// once. An exempt ID takes precedence over both selectors.
type Options struct {
	LimitBytes    int64
	Action        string
	NodeIDs       []uint64
	Tags          []string
	ExemptNodeIDs []uint64
}

// Directory always resolves the current control-plane state, including expiry
// and approval. Expire must publish its change and treat an absent or already
// expired node as success. It runs under the manager lock to serialize resets.
type Directory struct {
	ByKey  func(key.NodePublic) (Node, bool)
	ByID   func(uint64) (Node, bool)
	Expire func(uint64) error
}

// Status is one quota epoch. Reauthentication never resets it. A reset requires
// the current Generation and increments it, so a stale admin cannot reset twice.
type Status struct {
	NodeID        string `json:"nodeId"`
	UsedBytes     int64  `json:"usedBytes"`
	LimitBytes    int64  `json:"limitBytes"`
	Generation    int64  `json:"generation"`
	Metered       bool   `json:"metered"`
	Blocked       bool   `json:"blocked"`
	ExpiryPending bool   `json:"expiryPending"`
	Action        string `json:"action"`
}

// Manager owns a separate SQLite ledger. Every admission is durably committed
// before forwarding. One manager must own a ledger; this is not a distributed
// quota across multiple Headscale/DERP processes.
type Manager struct {
	mu          sync.Mutex
	db          *sql.DB
	opts        Options
	directory   Directory
	planMetered func(userID uint64) (metered bool, decided bool)
	lastError   time.Time
	logError    func(error)
}

// SetAccountMeteringPolicy registers an optional control-plane callback that
// decides whether a non-tagged user node is metered based on account plan.
func (m *Manager) SetAccountMeteringPolicy(fn func(userID uint64) (metered bool, decided bool)) {
	m.mu.Lock()
	m.planMetered = fn
	m.mu.Unlock()
}

// Open creates a private ledger (its directory must be persisted in Docker).
// No primary Headscale database schema is modified. A broken ledger fails closed.
func Open(
	ctx context.Context,
	path string,
	opts Options,
	directory Directory,
	logError func(error),
) (_ *Manager, err error) {
	if path == "" || opts.LimitBytes <= 0 ||
		(opts.Action != DenyRelay && opts.Action != ExpireNode) ||
		len(opts.NodeIDs)+len(opts.Tags) == 0 ||
		directory.ByKey == nil ||
		directory.ByID == nil ||
		(opts.Action == ExpireNode && directory.Expire == nil) {
		return nil, errInvalidOptions
	}

	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}

	err = os.MkdirAll(filepath.Dir(path), 0o700)
	if err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}

	err = f.Close()
	if err != nil {
		return nil, err
	}

	u := url.URL{Scheme: "file", Path: path}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	u.RawQuery = q.Encode()

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}

	defer func() {
		if err != nil {
			_ = db.Close()
		}
	}()

	db.SetMaxOpenConns(1)

	_, err = db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS relay_quota (
		node_id TEXT PRIMARY KEY,
		used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
		generation INTEGER NOT NULL DEFAULT 1 CHECK (generation > 0),
		blocked INTEGER NOT NULL DEFAULT 0,
		expiry_pending INTEGER NOT NULL DEFAULT 0
	)`)
	if err != nil {
		return nil, fmt.Errorf("open relay quota ledger: %w", err)
	}
	// A policy change applies to already exhausted epochs too. Repeating an
	// acknowledged expiry on restart is safe; an exemption is checked by Run.
	_, err = db.ExecContext(
		ctx,
		"UPDATE relay_quota SET expiry_pending = ? WHERE blocked = 1",
		opts.Action == ExpireNode,
	)
	if err != nil {
		return nil, fmt.Errorf("load relay quota policy: %w", err)
	}

	opts.NodeIDs = slices.Clone(opts.NodeIDs)
	opts.Tags = slices.Clone(opts.Tags)
	opts.ExemptNodeIDs = slices.Clone(opts.ExemptNodeIDs)

	return &Manager{db: db, opts: opts, directory: directory, logError: logError}, nil
}

// Metered applies explicit selectors; changing selectors never erases usage.
func (m *Manager) Metered(n Node) bool {
	if slices.Contains(m.opts.ExemptNodeIDs, n.ID) {
		return false
	}

	if slices.Contains(m.opts.NodeIDs, n.ID) ||
		slices.ContainsFunc(n.Tags, func(tag string) bool {
			return slices.Contains(m.opts.Tags, tag)
		}) {
		return true
	}

	if m.planMetered != nil && n.UserID > 0 {
		if metered, decided := m.planMetered(n.UserID); decided {
			return metered
		}
	}

	return false
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (m *Manager) read(ctx context.Context, q queryer, n Node) (Status, error) {
	s := Status{
		NodeID:     strconv.FormatUint(n.ID, 10),
		Generation: 1,
		LimitBytes: m.opts.LimitBytes,
		Action:     m.opts.Action,
		Metered:    m.Metered(n),
	}

	err := q.QueryRowContext(ctx, "SELECT used_bytes, generation, blocked, expiry_pending FROM relay_quota WHERE node_id = ?", s.NodeID).
		Scan(&s.UsedBytes, &s.Generation, &s.Blocked, &s.ExpiryPending)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}

	return s, err
}

func write(ctx context.Context, tx *sql.Tx, s Status) error {
	_, err := tx.ExecContext(
		ctx,
		`INSERT INTO relay_quota (node_id, used_bytes, generation, blocked, expiry_pending)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT(node_id) DO UPDATE SET used_bytes = excluded.used_bytes,
		generation = excluded.generation, blocked = excluded.blocked, expiry_pending = excluded.expiry_pending`,
		s.NodeID,
		s.UsedBytes,
		s.Generation,
		s.Blocked,
		s.ExpiryPending,
	)

	return err
}

// Allow atomically admits both endpoints or charges neither. Unknown, expired
// and unapproved endpoints cannot keep using an old DERP connection. Counters
// include all DERP payloads, including discovery packets; there is no unmetered
// payload classification which a modified client could use as a quota bypass.
// It must be installed before the DERP server accepts its first connection.
func (m *Manager) Allow(src, dst key.NodePublic, size int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	a, ok := m.directory.ByKey(src)
	if !ok || !a.Authorized || a.ID == 0 || size < 0 {
		return false
	}

	b, ok := m.directory.ByKey(dst)
	if !ok || !b.Authorized || b.ID == 0 {
		return false
	}

	var nodes []Node
	for _, n := range []Node{a, b} {
		if m.Metered(n) && (len(nodes) == 0 || nodes[0].ID != n.ID) {
			nodes = append(nodes, n)
		}
	}

	if len(nodes) == 0 {
		return true
	}

	allowed, err := m.admit(nodes, int64(size))
	if err != nil {
		m.report(err)
		return false
	}

	return allowed
}

func (m *Manager) admit(nodes []Node, size int64) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // Commit owns the successful transaction.

	statuses := make([]Status, 0, len(nodes))
	changed := make([]bool, 0, len(nodes))
	allowed := true

	for _, n := range nodes {
		s, err := m.read(ctx, tx, n)
		if err != nil {
			return false, err
		}

		before := s
		// Subtraction avoids overflowing used+size. A packet which will not
		// fit ends the epoch without charging either endpoint for that packet.
		if s.Blocked || s.UsedBytes >= m.opts.LimitBytes ||
			size > m.opts.LimitBytes-s.UsedBytes {
			s.Blocked = true
			s.ExpiryPending = s.ExpiryPending || m.opts.Action == ExpireNode
			allowed = false
		}

		statuses = append(statuses, s)
		changed = append(changed, s != before)
	}

	for i, s := range statuses {
		if !allowed && !changed[i] {
			continue
		}

		if allowed {
			s.UsedBytes += size
			if s.UsedBytes == m.opts.LimitBytes {
				s.Blocked = true
				s.ExpiryPending = m.opts.Action == ExpireNode
			}
		}

		err := write(ctx, tx, s)
		if err != nil {
			return false, err
		}
	}

	return allowed, tx.Commit()
}

// Status reads a live node's quota without creating a new epoch.
func (m *Manager) Status(id uint64) (Status, error) {
	return m.StatusContext(context.Background(), id)
}

// StatusContext reads one committed row without the admission lock. Waiting
// for SQLite's connection remains cancellable by the API caller.
func (m *Manager) StatusContext(ctx context.Context, id uint64) (Status, error) {
	n, ok := m.directory.ByID(id)
	if !ok {
		return Status{}, ErrUnknownNode
	}

	return m.read(ctx, m.db, n)
}

// Reset explicitly grants a new allowance. It does not unexpire or approve a
// node. The lock also prevents a pending expiry from racing a successful reset.
func (m *Manager) Reset(id uint64, generation int64) (Status, error) {
	return m.ResetContext(context.Background(), id, generation)
}

// ResetContext is Reset with cancellable SQLite operations.
func (m *Manager) ResetContext(
	ctx context.Context,
	id uint64,
	generation int64,
) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	err := ctx.Err()
	if err != nil {
		return Status{}, err
	}

	n, ok := m.directory.ByID(id)
	if !ok {
		return Status{}, ErrUnknownNode
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return Status{}, err
	}
	defer tx.Rollback() //nolint:errcheck // Commit owns the successful transaction.

	s, err := m.read(ctx, tx, n)
	if err != nil {
		return Status{}, err
	}

	if s.Generation != generation {
		return Status{}, ErrGeneration
	}

	s.Generation++

	s.UsedBytes, s.Blocked, s.ExpiryPending = 0, false, false

	err = write(ctx, tx, s)
	if err != nil {
		return Status{}, err
	}

	return s, tx.Commit()
}

// Run retries the durable expiry outbox until ctx ends. No admin API key is
// passed to DERP; the control plane expires its own node and publishes the map.
func (m *Manager) Run(ctx context.Context) {
	if m.opts.Action != ExpireNode {
		return
	}

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		if ctx.Err() != nil {
			return
		}

		err := m.expirePending(ctx)
		if err != nil && ctx.Err() == nil {
			m.mu.Lock()
			m.report(err)
			m.mu.Unlock()
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Manager) pendingIDs(ctx context.Context) ([]uint64, error) {
	rows, err := m.db.QueryContext(
		ctx,
		"SELECT node_id FROM relay_quota WHERE expiry_pending = 1",
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []uint64

	for rows.Next() {
		var id uint64

		err = rows.Scan(&id)
		if err != nil {
			return nil, err
		}

		ids = append(ids, id)
	}

	return ids, rows.Err()
}

func (m *Manager) expirePending(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	ids, err := m.pendingIDs(ctx)
	if err != nil {
		return err
	}

	var result error

	for _, id := range ids {
		err = ctx.Err()
		if err != nil {
			return err
		}

		if n, ok := m.directory.ByID(id); ok {
			if !m.Metered(n) {
				continue
			}

			err = m.directory.Expire(id)
			if err != nil {
				result = errors.Join(
					result,
					fmt.Errorf("expire relay node %d: %w", id, err),
				)

				continue
			}
		}

		_, err := m.db.ExecContext(
			ctx,
			"UPDATE relay_quota SET expiry_pending = 0 WHERE node_id = ?",
			strconv.FormatUint(id, 10),
		)
		result = errors.Join(result, err)
	}

	return result
}

// report is called under mu, and throttled so disk failure cannot flood logs.
func (m *Manager) report(err error) {
	if m.logError != nil && time.Since(m.lastError) >= time.Minute {
		m.lastError = time.Now()
		m.logError(err)
	}
}

// Close must follow DERP shutdown and the expiry worker's cancellation/join.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.db.Close()
}
