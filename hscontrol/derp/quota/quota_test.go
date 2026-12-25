package quota

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"tailscale.com/types/key"
)

var errStateWrite = errors.New("temporary state write failure")

type fixture struct {
	keys      []key.NodePublic
	nodes     map[key.NodePublic]Node
	directory Directory
}

func newFixture() *fixture {
	f := &fixture{nodes: make(map[key.NodePublic]Node)}

	for id := uint64(1); id <= 3; id++ {
		k := key.NewNode().Public()
		f.keys = append(f.keys, k)
		f.nodes[k] = Node{ID: id, Authorized: true}
	}

	f.directory.ByKey = func(k key.NodePublic) (Node, bool) { n, ok := f.nodes[k]; return n, ok }
	f.directory.ByID = func(id uint64) (Node, bool) {
		for _, n := range f.nodes {
			if n.ID == id {
				return n, true
			}
		}

		return Node{}, false
	}

	return f
}

func openTest(t *testing.T, path string, opts Options, d Directory) *Manager {
	t.Helper()

	m, err := Open(t.Context(), path, opts, d, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Close() })

	return m
}

func status(t *testing.T, m *Manager, id uint64) Status {
	t.Helper()

	s, err := m.Status(id)
	require.NoError(t, err)

	return s
}

func TestBothEndpointsAreAtomic(t *testing.T) {
	f := newFixture()
	m := openTest(
		t,
		filepath.Join(t.TempDir(), "quota.db"),
		Options{
			LimitBytes: 10, Action: DenyRelay, NodeIDs: []uint64{1, 2},
		},
		f.directory,
	)
	require.True(t, m.Allow(f.keys[0], f.keys[2], 10))
	require.False(t, m.Allow(f.keys[0], f.keys[1], 1))
	require.EqualValues(t, 10, status(t, m, 1).UsedBytes)
	require.True(t, status(t, m, 1).Blocked)
	require.Zero(
		t,
		status(t, m, 2).UsedBytes,
		"a source denial must not charge the destination",
	)
	require.False(t, status(t, m, 2).Blocked)

	require.True(t, m.Allow(f.keys[1], f.keys[2], 8))
	require.False(
		t,
		m.Allow(f.keys[1], f.keys[2], 3),
		"never forward a packet beyond the limit",
	)
	require.EqualValues(
		t,
		8,
		status(t, m, 2).UsedBytes,
		"the refused packet is not charged",
	)
	require.True(
		t,
		status(t, m, 2).Blocked,
		"an unfit packet exhausts the remaining allowance",
	)
}

func TestPersistenceRotationAndExplicitReset(t *testing.T) {
	f := newFixture()
	path := filepath.Join(t.TempDir(), "quota.db")
	opts := Options{LimitBytes: 10, Action: DenyRelay, NodeIDs: []uint64{1, 2}}
	m := openTest(t, path, opts, f.directory)
	require.True(t, m.Allow(f.keys[0], f.keys[1], 6))
	require.EqualValues(
		t,
		6,
		status(t, m, 2).UsedBytes,
		"receive and send share the allowance",
	)
	require.NoError(t, m.Close())

	old := f.keys[0]
	f.keys[0] = key.NewNode().Public()
	f.nodes[f.keys[0]] = f.nodes[old]
	delete(f.nodes, old)
	m = openTest(t, path, opts, f.directory)
	require.EqualValues(t, 6, status(t, m, 1).UsedBytes)
	require.False(t, m.Allow(old, f.keys[1], 1), "retired keys are not identities")
	require.True(t, m.Allow(f.keys[0], f.keys[1], 4))
	require.False(t, m.Allow(f.keys[0], f.keys[1], 1))
	s, err := m.Reset(1, 1)
	require.NoError(t, err)
	require.EqualValues(t, 2, s.Generation)
	require.Zero(t, s.UsedBytes)

	_, err = m.Reset(1, 1)
	require.ErrorIs(t, err, ErrGeneration)
	require.False(
		t,
		m.Allow(f.keys[0], f.keys[1], 1),
		"resetting one node cannot reset its exhausted peer",
	)
	require.Zero(t, status(t, m, 1).UsedBytes)
	_, err = m.Reset(2, 1)
	require.NoError(t, err)
	require.True(t, m.Allow(f.keys[0], f.keys[1], 1))
}

func TestSelectorsAndAuthorization(t *testing.T) {
	f := newFixture()
	for k, n := range f.nodes {
		n.Tags = []string{"tag:metered"}
		f.nodes[k] = n
	}

	m := openTest(
		t,
		filepath.Join(t.TempDir(), "quota.db"),
		Options{
			LimitBytes:    10,
			Action:        DenyRelay,
			Tags:          []string{"tag:metered"},
			ExemptNodeIDs: []uint64{2},
		},
		f.directory,
	)
	require.True(t, m.Allow(f.keys[0], f.keys[1], 4))
	require.EqualValues(t, 4, status(t, m, 1).UsedBytes)
	require.Zero(t, status(t, m, 2).UsedBytes)
	require.False(t, status(t, m, 2).Metered)
	require.True(t, m.Allow(f.keys[0], f.keys[0], 3))
	require.EqualValues(
		t,
		7,
		status(t, m, 1).UsedBytes,
		"self-relay must not double charge",
	)

	n := f.nodes[f.keys[0]]
	n.Authorized = false
	f.nodes[f.keys[0]] = n
	require.False(t, m.Allow(f.keys[0], f.keys[1], 1))
	require.False(t, m.Allow(f.keys[1], f.keys[0], 1))
	require.False(t, m.Allow(key.NewNode().Public(), f.keys[1], 1))
	require.False(t, m.Allow(f.keys[1], f.keys[2], -1))
	require.EqualValues(t, 7, status(t, m, 1).UsedBytes)
}

func TestConcurrentAdmissionDoesNotOverspend(t *testing.T) {
	f := newFixture()
	m := openTest(
		t,
		filepath.Join(t.TempDir(), "quota.db"),
		Options{
			LimitBytes: 100, Action: DenyRelay, NodeIDs: []uint64{1, 2},
		},
		f.directory,
	)

	var (
		admitted atomic.Int64
		wg       sync.WaitGroup
	)
	for range 250 {
		wg.Go(func() {
			if m.Allow(f.keys[0], f.keys[1], 1) {
				admitted.Add(1)
			}
		})
	}

	wg.Wait()
	require.EqualValues(t, 100, admitted.Load())
	require.EqualValues(t, 100, status(t, m, 1).UsedBytes)
	require.EqualValues(t, 100, status(t, m, 2).UsedBytes)
}

func TestDurableExpiryOutboxRetriesAndResetCancels(t *testing.T) {
	f := newFixture()

	var attempts int

	f.directory.Expire = func(id uint64) error {
		attempts++
		if attempts == 1 {
			return errStateWrite
		}

		return nil
	}
	path := filepath.Join(t.TempDir(), "quota.db")
	opts := Options{LimitBytes: 10, Action: ExpireNode, NodeIDs: []uint64{1}}
	m := openTest(t, path, opts, f.directory)
	require.True(t, m.Allow(f.keys[0], f.keys[2], 10))
	require.True(t, status(t, m, 1).ExpiryPending)
	require.NoError(t, m.Close())
	m = openTest(t, path, opts, f.directory)
	require.Error(t, m.expirePending(t.Context()))
	require.True(t, status(t, m, 1).ExpiryPending)
	require.NoError(t, m.expirePending(t.Context()))
	require.Equal(t, 2, attempts)
	require.False(t, status(t, m, 1).ExpiryPending)
	require.True(t, status(t, m, 1).Blocked)

	require.False(t, m.Allow(f.keys[0], f.keys[2], 1))
	_, err := m.Reset(1, 1)
	require.NoError(t, err)
	require.NoError(t, m.expirePending(t.Context()))
	require.Equal(t, 2, attempts, "reset cancels the old epoch's expiry")
}

func TestExpiryRunAndFailClosed(t *testing.T) {
	f := newFixture()
	done := make(chan struct{}, 1)
	f.directory.Expire = func(uint64) error { done <- struct{}{}; return nil }
	m := openTest(
		t,
		filepath.Join(t.TempDir(), "quota.db"),
		Options{
			LimitBytes: 10, Action: ExpireNode, NodeIDs: []uint64{1},
		},
		f.directory,
	)
	require.True(t, m.Allow(f.keys[0], f.keys[1], 10))
	ctx, cancel := context.WithCancel(t.Context())

	stopped := make(chan struct{})
	go func() { defer close(stopped); m.Run(ctx) }()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pending expiry did not run")
	}

	cancel()
	<-stopped
	require.NoError(t, m.Close())
	require.False(
		t,
		m.Allow(f.keys[0], f.keys[1], 1),
		"an unavailable ledger must not grant free relay",
	)
}

func BenchmarkPersistentAdmission(b *testing.B) {
	f := newFixture()

	m, err := Open(
		b.Context(),
		filepath.Join(b.TempDir(), "quota.db"),
		Options{
			LimitBytes: 1 << 62, Action: DenyRelay, NodeIDs: []uint64{1, 2},
		},
		f.directory,
		nil,
	)
	if err != nil {
		b.Fatal(err)
	}
	defer m.Close()

	b.SetBytes(1200)
	b.ResetTimer()

	for range b.N {
		if !m.Allow(f.keys[0], f.keys[1], 1200) {
			b.Fatal("unexpected quota refusal")
		}
	}
}

func TestStatusContextAndDurability(t *testing.T) {
	f := newFixture()
	m := openTest(
		t,
		filepath.Join(t.TempDir(), "quota.db"),
		Options{
			LimitBytes: 10, Action: DenyRelay, NodeIDs: []uint64{1},
		},
		f.directory,
	)

	var (
		journal     string
		synchronous int
	)

	require.NoError(
		t,
		m.db.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&journal),
	)
	require.NoError(
		t,
		m.db.QueryRowContext(t.Context(), "PRAGMA synchronous").Scan(&synchronous),
	)
	require.Equal(
		t,
		"wal",
		journal,
	)
	require.Equal(
		t,
		2,
		synchronous,
		"each admission must commit with FULL synchronization",
	)
	conn, err := m.db.Conn(t.Context())
	require.NoError(t, err)

	defer conn.Close()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = m.StatusContext(ctx, 1)
	require.ErrorIs(
		t,
		err,
		context.Canceled,
		"a canceled status must not wait for a busy ledger",
	)
	_, err = m.ResetContext(ctx, 1, 1)
	require.ErrorIs(t, err, context.Canceled)
}
