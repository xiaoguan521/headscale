package syremote

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

type fakeBackend struct {
	mu           sync.Mutex
	nextUserID   uint
	nextNodeID   types.NodeID
	users        map[uint]*types.User
	nodes        map[types.NodeID]*types.Node
	refreshCount int
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		nextUserID: 1,
		nextNodeID: 100,
		users:      make(map[uint]*types.User),
		nodes:      make(map[types.NodeID]*types.Node),
	}
}

func (f *fakeBackend) CreateUser(u types.User) (*types.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	id := f.nextUserID
	f.nextUserID++
	cp := u
	cp.ID = id
	f.users[id] = &cp

	return &cp, nil
}

func (f *fakeBackend) GetUserByID(id types.UserID) (*types.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	u, ok := f.users[uint(id)]
	if !ok {
		return nil, gorm.ErrRecordNotFound
	}

	return u, nil
}

func (f *fakeBackend) GetUserByName(name string) (*types.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	for _, u := range f.users {
		if u.Name == name {
			return u, nil
		}
	}

	return nil, gorm.ErrRecordNotFound
}

func (f *fakeBackend) addNode(userID uint, hostname, ipv4 string) *types.Node {
	f.mu.Lock()
	defer f.mu.Unlock()

	id := f.nextNodeID
	f.nextNodeID++
	uid := userID
	addr := netip.MustParseAddr(ipv4)
	online := true
	n := &types.Node{
		ID:        id,
		Hostname:  hostname,
		GivenName: hostname,
		NodeKey:   key.NewNode().Public(),
		UserID:    &uid,
		User:      f.users[userID],
		IPv4:      &addr,
		IsOnline:  &online,
		Approved:  true,
	}
	f.nodes[id] = n

	return n
}

func (f *fakeBackend) ListNodesByUser(id types.UserID) views.Slice[types.NodeView] {
	f.mu.Lock()
	defer f.mu.Unlock()

	var list types.Nodes

	for _, n := range f.nodes {
		if n.UserID != nil && *n.UserID == uint(id) {
			list = append(list, n)
		}
	}

	return list.ViewSlice()
}

func (f *fakeBackend) GetNodeByID(id types.NodeID) (types.NodeView, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	n, ok := f.nodes[id]
	if !ok {
		return types.NodeView{}, false
	}

	return n.View(), true
}

func (f *fakeBackend) DeleteNode(node types.NodeView) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.nodes, node.ID())

	return nil
}

func (f *fakeBackend) CreatePreAuthKey(
	userID types.UserID,
	expiration time.Time,
	tags []string,
) (*types.PreAuthKeyNew, error) {
	return &types.PreAuthKeyNew{
		Key:        "hskey-auth-test-onetime-key",
		Expiration: &expiration,
		Tags:       tags,
	}, nil
}

func (f *fakeBackend) RefreshAssistPolicy() {
	f.mu.Lock()
	f.refreshCount++
	f.mu.Unlock()
}

func (f *fakeBackend) BaseDomain() string { return "tailnet.example.com" }
func (f *fakeBackend) ServerURL() string  { return "https://hs.example.com" }

func openTestService(
	t *testing.T,
	requireInvite bool,
	clock *time.Time,
) (*Service, *fakeBackend) {
	t.Helper()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)

	backend := newFakeBackend()
	svc, err := NewService(db, backend, Options{
		Secret:            []byte("unit-test-secret-32-bytes-minimum!!"),
		AdminToken:        "test-admin-token",
		RequireInviteCode: requireInvite,
		AssistGrantTTL:    2 * time.Hour,
		Now:               func() time.Time { return *clock },
	})
	require.NoError(t, err)

	return svc, backend
}

func TestService_MultiUserAndRemoteAssistFlow(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	svc, backend := openTestService(t, true, &now)

	// Registration blocked without invite code when RequireInviteCode is true.
	_, err := svc.Register(RegisterRequest{
		Username: "alice",
		Password: "password123",
	})
	require.Error(t, err)

	inv, err := svc.CreateInviteCode(
		"admin",
		CreateInviteCodeRequest{MaxUses: 2, TTLHours: 24},
	)
	require.NoError(t, err)

	aliceAuth, err := svc.Register(RegisterRequest{
		Username:   "alice",
		Password:   "password123",
		InviteCode: inv.Code,
	})
	require.NoError(t, err)
	require.Equal(t, "alice", aliceAuth.Account.Username)

	bobAuth, err := svc.Register(RegisterRequest{
		Username:   "bob",
		Password:   "password456",
		InviteCode: inv.Code,
	})
	require.NoError(t, err)
	require.NotEqual(
		t,
		aliceAuth.Account.HeadscaleUserID,
		bobAuth.Account.HeadscaleUserID,
	)

	// Third use of 2-use invite code must fail.
	_, err = svc.Register(RegisterRequest{
		Username:   "charlie",
		Password:   "password789",
		InviteCode: inv.Code,
	})
	require.Error(t, err)

	aliceAcc, err := svc.AuthenticateToken(aliceAuth.Token)
	require.NoError(t, err)
	bobAcc, err := svc.AuthenticateToken(bobAuth.Token)
	require.NoError(t, err)

	// Add one device per user.
	aliceNode := backend.addNode(aliceAcc.HeadscaleUserID, "alice-pc", "100.64.0.10")
	bobNode := backend.addNode(bobAcc.HeadscaleUserID, "bob-pc", "100.64.0.20")

	// Ownership isolation: Alice cannot rename or delete Bob's device.
	_, err = svc.RenameDevice(aliceAcc, uint64(bobNode.ID), "hacked", DeviceExpectation{})
	require.Error(t, err)
	require.Error(t, svc.removeForTest(aliceAcc, uint64(bobNode.ID)))

	// Bob gets his stable 9-digit partner ID and default 6-digit code.
	bobAssist, err := svc.GetAssistSelf(bobAcc, uint64(bobNode.ID), "")
	require.NoError(t, err)
	require.Len(t, bobAssist.PartnerID, 9)
	require.Len(t, bobAssist.Code, 6)
	require.False(t, bobAssist.AssistEnabled)

	// Alice cannot connect while Bob has assist disabled.
	_, err = svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeKey: aliceNode.NodeKey.String(),
		PartnerID:     bobAssist.PartnerID,
		Code:          bobAssist.Code,
	})
	require.Error(t, err)

	// Bob enables assist.
	enabled := true
	bobAssist, err = svc.UpdateAssistConfig(bobAcc, AssistConfigRequest{
		NodeKey:       bobNode.NodeKey.String(),
		AssistEnabled: &enabled,
	})
	require.NoError(t, err)
	require.True(t, bobAssist.AssistEnabled)

	// Wrong code returns INVALID_CODE and locks after 5 attempts.
	for i := range 5 {
		_, cErr := svc.ConnectAssist(aliceAcc, AssistConnectRequest{
			HelperNodeID: uint64(aliceNode.ID),
			PartnerID:    bobAssist.PartnerID,
			Code:         "000000",
		})
		require.Error(t, cErr)

		var ae *APIError
		require.ErrorAs(t, cErr, &ae)
		require.Equal(t, "INVALID_CODE", ae.Code, "attempt %d", i+1)
	}

	// 6th attempt even with right code is locked out.
	_, err = svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeID: uint64(aliceNode.ID),
		PartnerID:    bobAssist.PartnerID,
		Code:         bobAssist.Code,
	})

	var lockErr *APIError
	require.ErrorAs(t, err, &lockErr)
	require.Equal(t, "CODE_LOCKED", lockErr.Code)

	// Advance clock past 2-minute lockout; valid code succeeds!
	now = now.Add(3 * time.Minute)
	refreshBeforeConnect := backend.refreshCount
	connResp, err := svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeID: uint64(aliceNode.ID),
		PartnerID:    bobAssist.PartnerID[:3] + " " + bobAssist.PartnerID[3:6] + " " + bobAssist.PartnerID[6:],
		Code:         bobAssist.Code,
	})
	require.NoError(t, err)
	require.Equal(
		t,
		uint64(bobNode.ID),
		connResp.Target.NodeID,
	)
	require.Equal(
		t,
		"bob-pc.tailnet.example.com",
		connResp.Target.DNSName,
	)
	require.Equal(
		t,
		[][2]types.NodeID{{aliceNode.ID, bobNode.ID}},
		svc.ActiveGrantPairs(),
	)
	require.Equal(
		t,
		refreshBeforeConnect+1,
		backend.refreshCount,
	)

	// Bob disabling assist immediately revokes active incoming grants!
	disabled := false
	_, err = svc.UpdateAssistConfig(bobAcc, AssistConfigRequest{
		NodeID:        uint64(bobNode.ID),
		AssistEnabled: &disabled,
	})
	require.NoError(t, err)
	require.Empty(t, svc.ActiveGrantPairs())
	require.Equal(t, refreshBeforeConnect+2, backend.refreshCount)

	// Re-enable, set custom password, connect, then verify TTL expiry sweep.
	custom := "MyPass99"
	_, err = svc.UpdateAssistConfig(bobAcc, AssistConfigRequest{
		NodeID:        uint64(bobNode.ID),
		AssistEnabled: &enabled,
		CustomCode:    &custom,
	})
	require.NoError(t, err)

	_, err = svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeID: uint64(aliceNode.ID),
		PartnerID:    bobAssist.PartnerID,
		Code:         custom,
	})
	require.NoError(t, err)
	require.Len(t, svc.ActiveGrantPairs(), 1)

	now = now.Add(3 * time.Hour)
	expired := svc.SweepExpiredGrants()
	require.Equal(t, 1, expired)
	require.Empty(t, svc.ActiveGrantPairs())
}

func TestHTTPHandler_EndToEnd(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	svc, backend := openTestService(t, false, &now)

	// Pre-existing Headscale user bound via admin API.
	hsUser, err := backend.CreateUser(types.User{Name: "xiaochen"})
	require.NoError(t, err)
	backend.addNode(hsUser.ID, "office-pc", "100.64.0.99")

	ts := httptest.NewServer(NewHandler(svc))
	defer ts.Close()

	// Bind existing user with admin token.
	//nolint:gosec
	bindBody, err := json.Marshal(BindAccountRequest{
		Username:          "xiaochen",
		Password:          "secret123",
		HeadscaleUserName: "xiaochen",
		Plan:              "pro",
		IsAdmin:           true,
	})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		ts.URL+"/admin/bind-account",
		bytes.NewReader(bindBody),
	)
	require.NoError(t, err)
	req.Header.Set("X-SyRemote-Admin-Token", "test-admin-token")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// Login and fetch devices.
	//nolint:gosec
	loginBody, err := json.Marshal(
		LoginRequest{Username: "xiaochen", Password: "secret123"},
	)
	require.NoError(t, err)
	loginReq, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		ts.URL+"/auth/login",
		bytes.NewReader(loginBody),
	)
	require.NoError(t, err)
	loginReq.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(loginReq)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var authResp AuthResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&authResp))
	_ = resp.Body.Close()

	require.Equal(t, "pro", authResp.Account.Plan)
	require.Equal(t, 1, authResp.Account.DevicesCount)

	// Enroll endpoint mints one-time auth key.
	enrollReq, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		ts.URL+"/devices/enroll",
		nil,
	)
	require.NoError(t, err)
	enrollReq.Header.Set("Authorization", "Bearer "+authResp.Token)
	resp, err = http.DefaultClient.Do(enrollReq)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var enrollResp EnrollResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&enrollResp))
	_ = resp.Body.Close()

	require.Equal(t, "hskey-auth-test-onetime-key", enrollResp.AuthKey)
}

var (
	errSimulatedGrantReload = errors.New("simulated grant reload failure")
	errSimulatedDeleteFail  = errors.New("simulated backend delete failure")
)

type failOnceDeleteBackend struct {
	*fakeBackend

	failDeleteOnce bool
	deleteCalls    int
}

func (f *failOnceDeleteBackend) DeleteNode(node types.NodeView) error {
	f.deleteCalls++
	if f.failDeleteOnce {
		f.failDeleteOnce = false

		return errSimulatedDeleteFail
	}

	return f.fakeBackend.DeleteNode(node)
}

func TestService_DeleteDeviceFailureAndRetryConsistency(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)

	base := newFakeBackend()
	backend := &failOnceDeleteBackend{fakeBackend: base, failDeleteOnce: true}

	svc, err := NewService(db, backend, Options{
		Secret:         []byte("test-secret-key-32-bytes-long-ok"),
		AssistGrantTTL: 2 * time.Hour,
		Now:            func() time.Time { return now },
	})
	require.NoError(t, err)

	aliceResp, err := svc.Register(
		RegisterRequest{Username: "alice", Password: "password123"},
	)
	require.NoError(t, err)
	bobResp, err := svc.Register(
		RegisterRequest{Username: "bob", Password: "password123"},
	)
	require.NoError(t, err)

	aliceAcc, err := svc.AuthenticateToken(aliceResp.Token)
	require.NoError(t, err)
	bobAcc, err := svc.AuthenticateToken(bobResp.Token)
	require.NoError(t, err)

	aliceNode := base.addNode(aliceAcc.HeadscaleUserID, "alice-laptop", "100.64.0.1")
	bobNode := base.addNode(bobAcc.HeadscaleUserID, "bob-desktop", "100.64.0.2")

	on := true
	bobAssist, err := svc.UpdateAssistConfig(bobAcc, AssistConfigRequest{
		NodeID:        uint64(bobNode.ID),
		AssistEnabled: &on,
	})
	require.NoError(t, err)

	// Record an active assist grant between alice -> bob.
	conn1, err := svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeID: uint64(aliceNode.ID),
		PartnerID:    bobAssist.PartnerID,
		Code:         bobAssist.Code,
	})
	require.NoError(t, err)
	require.Len(t, svc.ActiveGrantPairs(), 1)

	// G07: Reconnecting with the same valid grant reuses it without silently extending ExpiresAt.
	now = now.Add(10 * time.Minute)
	conn2, err := svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeID: uint64(aliceNode.ID),
		PartnerID:    bobAssist.PartnerID,
		Code:         bobAssist.Code,
	})
	require.NoError(t, err)
	require.Equal(
		t,
		conn1.GrantID,
		conn2.GrantID,
	)
	require.Equal(
		t,
		conn1.ExpiresAt,
		conn2.ExpiresAt,
		"duplicate connect must not extend expiry",
	)

	// 1. Capture bob's product deviceId via ListDevices.
	devsBefore, err := svc.ListDevices(bobAcc)
	require.NoError(t, err)
	require.Len(t, devsBefore, 1)
	origDeviceID := devsBefore[0].DeviceID
	require.NotEmpty(t, origDeviceID)

	want := DeviceExpectation{
		NodeKey:    devsBefore[0].NodeKey,
		DeviceID:   origDeviceID,
		Generation: devsBefore[0].BindingGeneration,
	}
	// 2. First DeleteDevice fails at backend.DeleteNode.
	err = svc.DeleteDevice(bobAcc, uint64(bobNode.ID), want)
	require.Error(t, err)

	// G01: Reading ListDevices after failed delete MUST NOT re-bind the removed device!
	devsAfterFail, err := svc.ListDevices(bobAcc)
	require.NoError(t, err)
	require.Len(t, devsAfterFail, 1)
	require.Empty(
		t,
		devsAfterFail[0].DeviceID,
		"removed device must not be rebound on ListDevices",
	)
	require.Equal(t, uint64(0), devsAfterFail[0].BindingGeneration)

	var activeBindings int64
	require.NoError(t, svc.db.Model(&DeviceNodeBinding{}).
		Where("node_id = ? AND revoked_at IS NULL", uint64(bobNode.ID)).
		Count(&activeBindings).Error)
	require.Equal(
		t,
		int64(0),
		activeBindings,
		"removed device must have 0 active bindings",
	)

	// ActiveGrantPairs must already be cleared even though backend delete failed.
	require.Empty(
		t,
		svc.ActiveGrantPairs(),
		"revoked grant cache must be cleared on delete failure",
	)

	require.Equal(t, &want, devsAfterFail[0].PendingRemoval)
	_, err = svc.RenameDevice(bobAcc, uint64(bobNode.ID), "other", want)
	require.Error(t, err)
	// 3. Retry DeleteDevice succeeds and keeps ActiveGrantPairs empty.
	err = svc.DeleteDevice(bobAcc, uint64(bobNode.ID), want)
	require.NoError(t, err)
	require.Empty(t, svc.ActiveGrantPairs())

	var prod ProductDevice
	require.NoError(t, svc.db.First(&prod, "id = ?", origDeviceID).Error)
	require.NotNil(t, prod.RemovedAt)
}

func TestService_UpdateAssistConfigDisableRetriesPolicySync(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	svc, backend := openTestService(t, false, &now)

	aliceResp, err := svc.Register(
		RegisterRequest{Username: "alice", Password: "password123"},
	)
	require.NoError(t, err)
	bobResp, err := svc.Register(
		RegisterRequest{Username: "bob", Password: "password123"},
	)
	require.NoError(t, err)

	aliceAcc, err := svc.AuthenticateToken(aliceResp.Token)
	require.NoError(t, err)
	bobAcc, err := svc.AuthenticateToken(bobResp.Token)
	require.NoError(t, err)

	aliceNode := backend.addNode(aliceAcc.HeadscaleUserID, "alice-laptop", "100.64.0.1")
	bobNode := backend.addNode(bobAcc.HeadscaleUserID, "bob-desktop", "100.64.0.2")

	on := true
	bobAssist, err := svc.UpdateAssistConfig(bobAcc, AssistConfigRequest{
		NodeID:        uint64(bobNode.ID),
		AssistEnabled: &on,
	})
	require.NoError(t, err)

	_, err = svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeID: uint64(aliceNode.ID),
		PartnerID:    bobAssist.PartnerID,
		Code:         bobAssist.Code,
	})
	require.NoError(t, err)
	require.Len(t, svc.ActiveGrantPairs(), 1)

	// G03: Simulate DB already marked disabled while stale grant cache remains,
	// then call UpdateAssistConfig(AssistEnabled=false) again. It must still sync policy.
	require.NoError(t, svc.db.Model(&AssistDevice{}).
		Where("node_id = ?", uint64(bobNode.ID)).
		Update("assist_enabled", false).Error)
	require.NoError(t, svc.db.Model(&AssistGrant{}).
		Where("target_node_id = ?", uint64(bobNode.ID)).
		Update("revoked_at", now).Error)

	off := false
	_, err = svc.UpdateAssistConfig(bobAcc, AssistConfigRequest{
		NodeID:        uint64(bobNode.ID),
		AssistEnabled: &off,
	})
	require.NoError(t, err)
	require.Empty(
		t,
		svc.ActiveGrantPairs(),
		"retry disable must sync grant cache even if already disabled",
	)
}

func TestService_A03_DeleteUnboundNodeFailureNeverRebinds(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)

	base := newFakeBackend()
	backend := &failOnceDeleteBackend{fakeBackend: base, failDeleteOnce: true}

	svc, err := NewService(db, backend, Options{
		Secret:         []byte("test-secret-key-32-bytes-long-ok"),
		AssistGrantTTL: 2 * time.Hour,
		Now:            func() time.Time { return now },
	})
	require.NoError(t, err)

	bobResp, err := svc.Register(
		RegisterRequest{Username: "bob", Password: "password123"},
	)
	require.NoError(t, err)
	bobAcc, err := svc.AuthenticateToken(bobResp.Token)
	require.NoError(t, err)

	bobNode := base.addNode(bobAcc.HeadscaleUserID, "bob-unbound", "100.64.0.2")

	// Intentionally skip ListDevices before DeleteDevice (node has no ProductDevice row yet).
	err = svc.removeForTest(bobAcc, uint64(bobNode.ID))
	require.Error(t, err)

	// Reading ListDevices after failed delete MUST NOT create a new Gen-1 binding.
	devs, err := svc.ListDevices(bobAcc)
	require.NoError(t, err)
	require.Len(t, devs, 1)
	require.Empty(
		t,
		devs[0].DeviceID,
		"unbound node failed during delete must not be rebound",
	)
	require.Equal(t, uint64(0), devs[0].BindingGeneration)
}

func TestService_A04_ReloadFailureOnDeleteCanRecoverByRetry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)

	backend := newFakeBackend()
	svc, err := NewService(db, backend, Options{
		Secret:         []byte("test-secret-key-32-bytes-long-ok"),
		AssistGrantTTL: 2 * time.Hour,
		Now:            func() time.Time { return now },
	})
	require.NoError(t, err)

	aliceResp, err := svc.Register(
		RegisterRequest{Username: "alice", Password: "password123"},
	)
	require.NoError(t, err)
	bobResp, err := svc.Register(
		RegisterRequest{Username: "bob", Password: "password123"},
	)
	require.NoError(t, err)

	aliceAcc, err := svc.AuthenticateToken(aliceResp.Token)
	require.NoError(t, err)
	bobAcc, err := svc.AuthenticateToken(bobResp.Token)
	require.NoError(t, err)

	aliceNode := backend.addNode(aliceAcc.HeadscaleUserID, "alice-laptop", "100.64.0.1")
	bobNode := backend.addNode(bobAcc.HeadscaleUserID, "bob-desktop", "100.64.0.2")

	on := true
	bobAssist, err := svc.UpdateAssistConfig(bobAcc, AssistConfigRequest{
		NodeID:        uint64(bobNode.ID),
		AssistEnabled: &on,
	})
	require.NoError(t, err)

	_, err = svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeID: uint64(aliceNode.ID),
		PartnerID:    bobAssist.PartnerID,
		Code:         bobAssist.Code,
	})
	require.NoError(t, err)
	require.Len(t, svc.ActiveGrantPairs(), 1)

	// Inject a single query error on syremote_assist_grants right when reloadActiveGrants runs.
	failOnce := true

	err = db.Callback().
		Query().
		Before("gorm:query").
		Register("test:fail_grant_reload_once", func(tx *gorm.DB) {
			if failOnce && tx.Statement.Table == "syremote_assist_grants" {
				failOnce = false
				_ = tx.AddError(errSimulatedGrantReload)
			}
		})
	require.NoError(t, err)

	err = svc.removeForTest(bobAcc, uint64(bobNode.ID))
	require.Error(t, err)

	// Retry DeleteDevice must succeed and clear stale ActiveGrantPairs.
	err = svc.removeForTest(bobAcc, uint64(bobNode.ID))
	require.NoError(t, err)
	require.Empty(
		t,
		svc.ActiveGrantPairs(),
		"retry delete must clear stale ActiveGrantPairs",
	)
}

func TestService_A05_OwnershipConflictNeverReturnsBinding(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	svc, backend := openTestService(t, false, &now)

	aliceResp, err := svc.Register(
		RegisterRequest{Username: "alice", Password: "password123"},
	)
	require.NoError(t, err)
	bobResp, err := svc.Register(
		RegisterRequest{Username: "bob", Password: "password123"},
	)
	require.NoError(t, err)

	aliceAcc, err := svc.AuthenticateToken(aliceResp.Token)
	require.NoError(t, err)
	bobAcc, err := svc.AuthenticateToken(bobResp.Token)
	require.NoError(t, err)

	bobNode := backend.addNode(bobAcc.HeadscaleUserID, "bob-desktop", "100.64.0.2")

	// Create legitimate Gen-1 binding for bob.
	devsBefore, err := svc.ListDevices(bobAcc)
	require.NoError(t, err)
	require.Len(t, devsBefore, 1)
	require.NotEmpty(t, devsBefore[0].DeviceID)

	// Corrupt ownership: reassign the ProductDevice row to Alice while Headscale node stays Bob's.
	require.NoError(t, svc.db.Model(&ProductDevice{}).
		Where("id = ?", devsBefore[0].DeviceID).
		Update("account_id", aliceAcc.ID).Error)

	// Bob listing devices must NOT receive Alice's conflicting ProductDevice binding.
	devsAfter, err := svc.ListDevices(bobAcc)
	require.NoError(t, err)
	require.Len(t, devsAfter, 1)
	require.Empty(
		t,
		devsAfter[0].DeviceID,
		"conflicting ownership must not return binding",
	)
	require.Equal(t, uint64(0), devsAfter[0].BindingGeneration)
	require.Equal(t, uint64(bobNode.ID), devsAfter[0].ID)
}

func TestService_C02_AutoMigrateDetectsDuplicateActiveBindings(t *testing.T) {
	t.Parallel()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)

	testBindingMigration(t, db)
}

func testBindingMigration(t *testing.T, db *gorm.DB) {
	t.Helper()

	var err error
	// Simulate legacy schema WITHOUT the partial unique index.
	require.NoError(
		t,
		db.AutoMigrate(
			&Account{},
			&InviteCode{},
			&AssistDevice{},
			&AssistGrant{},
			&ProductDevice{},
			&DeviceNodeBinding{},
		),
	)

	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)

	// Insert two active (unrevoked) bindings for the same node_id.
	require.NoError(
		t,
		db.Create(
			&DeviceNodeBinding{
				DeviceID:   "dev_a",
				NodeID:     777,
				Generation: 1,
				BoundAt:    now,
			},
		).Error,
	)
	require.NoError(
		t,
		db.Create(
			&DeviceNodeBinding{
				DeviceID:   "dev_b",
				NodeID:     777,
				Generation: 1,
				BoundAt:    now,
			},
		).Error,
	)

	// NewService / AutoMigrate must fail clearly with duplicate binding conflict report (NOT silent drop).
	_, err = NewService(db, newFakeBackend(), Options{
		Secret: []byte("test-secret-key-32-bytes-long-ok"),
		Now:    func() time.Time { return now },
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "duplicate active node bindings")
	require.Contains(t, err.Error(), "777")

	// Revoke one historical duplicate; AutoMigrate must now succeed and enforce the unique index.
	require.NoError(t, db.Model(&DeviceNodeBinding{}).
		Where("device_id = ? AND node_id = ?", "dev_a", 777).
		Update("revoked_at", now).Error)
	_, err = NewService(db, newFakeBackend(), Options{
		Secret: []byte("test-secret-key-32-bytes-long-ok"),
		Now:    func() time.Time { return now },
	})
	require.NoError(t, err)

	svc, err := NewService(
		db,
		newFakeBackend(),
		Options{Secret: []byte("test-secret-key-32-bytes-long-ok")},
	)
	require.NoError(t, err)
	require.NoError(t, svc.AutoMigrate())

	var history []DeviceNodeBinding
	require.NoError(t, db.Where("node_id = ?", 777).Order("id").Find(&history).Error)
	require.Len(t, history, 2)
	require.NotNil(t, history[0].RevokedAt)
	require.Nil(t, history[1].RevokedAt)
	require.Error(
		t,
		db.Create(
			&DeviceNodeBinding{
				DeviceID:   "dev_c",
				NodeID:     777,
				Generation: 2,
				BoundAt:    now,
			},
		).Error,
	)
}

func TestService_C03_DeletingNodeRejectsReEnableAssist(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)

	base := newFakeBackend()
	backend := &failOnceDeleteBackend{fakeBackend: base, failDeleteOnce: true}
	svc, err := NewService(db, backend, Options{
		Secret:         []byte("test-secret-key-32-bytes-long-ok"),
		AssistGrantTTL: 2 * time.Hour,
		Now:            func() time.Time { return now },
	})
	require.NoError(t, err)

	bobResp, err := svc.Register(
		RegisterRequest{Username: "bob", Password: "password123"},
	)
	require.NoError(t, err)
	bobAcc, err := svc.AuthenticateToken(bobResp.Token)
	require.NoError(t, err)

	bobNode := base.addNode(bobAcc.HeadscaleUserID, "bob-pc", "100.64.0.2")

	// First delete fails at backend, leaving node in removing tombstone state.
	err = svc.removeForTest(bobAcc, uint64(bobNode.ID))
	require.Error(t, err)

	// Re-enabling assist on a removing node must be rejected.
	on := true
	_, err = svc.UpdateAssistConfig(bobAcc, AssistConfigRequest{
		NodeID:        uint64(bobNode.ID),
		AssistEnabled: &on,
	})
	require.Error(t, err)

	var ae *APIError
	require.ErrorAs(t, err, &ae)
	require.Equal(t, "DEVICE_REMOVING", ae.Code)
}

func TestService_C04_NodeKeyMismatchDoesNotReturnBinding(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	svc, backend := openTestService(t, false, &now)

	bobResp, err := svc.Register(
		RegisterRequest{Username: "bob", Password: "password123"},
	)
	require.NoError(t, err)
	bobAcc, err := svc.AuthenticateToken(bobResp.Token)
	require.NoError(t, err)

	bobNode := backend.addNode(bobAcc.HeadscaleUserID, "bob-pc", "100.64.0.2")

	devsBefore, err := svc.ListDevices(bobAcc)
	require.NoError(t, err)
	require.Len(t, devsBefore, 1)
	require.NotEmpty(t, devsBefore[0].DeviceID)

	// Mutate stored binding node_key to a historical/mismatched value while keeping node_id & owner.
	require.NoError(t, svc.db.Model(&DeviceNodeBinding{}).
		Where("node_id = ?", uint64(bobNode.ID)).
		Update("node_key", "nodekey:stale-old-key").Error)

	devsAfter, err := svc.ListDevices(bobAcc)
	require.NoError(t, err)
	require.Len(t, devsAfter, 1)
	require.Empty(
		t,
		devsAfter[0].DeviceID,
		"mismatched node_key must not return original deviceId",
	)
	require.Equal(t, uint64(0), devsAfter[0].BindingGeneration)
}

func TestService_D02_RemovingHelperCannotConnectAndGetAssistSelfDoesNotRecreate(
	t *testing.T,
) {
	t.Parallel()

	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)

	base := newFakeBackend()
	backend := &failOnceDeleteBackend{fakeBackend: base, failDeleteOnce: true}
	svc, err := NewService(db, backend, Options{
		Secret:         []byte("test-secret-key-32-bytes-long-ok"),
		AssistGrantTTL: 2 * time.Hour,
		Now:            func() time.Time { return now },
	})
	require.NoError(t, err)

	aliceResp, err := svc.Register(
		RegisterRequest{Username: "alice", Password: "password123"},
	)
	require.NoError(t, err)
	bobResp, err := svc.Register(
		RegisterRequest{Username: "bob", Password: "password123"},
	)
	require.NoError(t, err)

	aliceAcc, err := svc.AuthenticateToken(aliceResp.Token)
	require.NoError(t, err)
	bobAcc, err := svc.AuthenticateToken(bobResp.Token)
	require.NoError(t, err)

	aliceNode := base.addNode(aliceAcc.HeadscaleUserID, "alice-laptop", "100.64.0.1")
	bobNode := base.addNode(bobAcc.HeadscaleUserID, "bob-desktop", "100.64.0.2")

	on := true
	bobAssist, err := svc.UpdateAssistConfig(bobAcc, AssistConfigRequest{
		NodeID:        uint64(bobNode.ID),
		AssistEnabled: &on,
	})
	require.NoError(t, err)

	// Pause after reading the target, then commit removal before grant issuance.
	fired := false

	require.NoError(
		t,
		db.Callback().
			Query().
			After("gorm:query").
			Register("test:remove", func(tx *gorm.DB) {
				if !fired && tx.Statement.Table == "syremote_assist_devices" {
					fired = true

					require.Error(t, svc.removeForTest(aliceAcc, uint64(aliceNode.ID)))
				}
			}),
	)

	_, err = svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeID: uint64(
			aliceNode.ID,
		),
		PartnerID: bobAssist.PartnerID,
		Code:      bobAssist.Code,
	})

	require.True(t, fired)
	require.Error(t, err)
	require.Empty(t, svc.ActiveGrantPairs())

	// D02: Removing helper must NOT be able to initiate a new assist grant.
	_, err = svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeID: uint64(aliceNode.ID),
		PartnerID:    bobAssist.PartnerID,
		Code:         bobAssist.Code,
	})
	require.Error(t, err)

	var ae *APIError
	require.ErrorAs(t, err, &ae)
	require.Equal(t, "DEVICE_REMOVING", ae.Code)
	require.Empty(t, svc.ActiveGrantPairs())

	// D02: GetAssistSelf on removing helper must NOT recreate syremote_assist_devices row.
	_, err = svc.GetAssistSelf(aliceAcc, uint64(aliceNode.ID), "")
	require.Error(t, err)

	off, custom := false, "abcdef123"
	for _, req := range []AssistConfigRequest{
		{RefreshCode: true}, {AssistEnabled: &off}, {CustomCode: &custom},
	} {
		req.NodeID = uint64(aliceNode.ID)
		_, err = svc.UpdateAssistConfig(aliceAcc, req)
		require.Error(t, err)
	}

	var cnt int64
	require.NoError(
		t,
		db.Model(&AssistDevice{}).
			Where("node_id = ?", uint64(aliceNode.ID)).
			Count(&cnt).
			Error,
	)
	require.Equal(
		t,
		int64(0),
		cnt,
		"GetAssistSelf must not recreate assist row on removing device",
	)
}

func TestService_D03_EmptyStoredNodeKeyDoesNotReturnBinding(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	svc, backend := openTestService(t, false, &now)

	bobResp, err := svc.Register(
		RegisterRequest{Username: "bob", Password: "password123"},
	)
	require.NoError(t, err)
	bobAcc, err := svc.AuthenticateToken(bobResp.Token)
	require.NoError(t, err)

	bobNode := backend.addNode(bobAcc.HeadscaleUserID, "bob-pc", "100.64.0.2")

	devsBefore, err := svc.ListDevices(bobAcc)
	require.NoError(t, err)
	require.Len(t, devsBefore, 1)
	require.NotEmpty(t, devsBefore[0].DeviceID)

	// Clear stored binding node_key.
	require.NoError(t, svc.db.Model(&DeviceNodeBinding{}).
		Where("node_id = ?", uint64(bobNode.ID)).
		Update("node_key", "").Error)

	devsAfter, err := svc.ListDevices(bobAcc)
	require.NoError(t, err)
	require.Len(t, devsAfter, 1)
	require.Empty(
		t,
		devsAfter[0].DeviceID,
		"empty stored node_key must not validate binding",
	)
	require.Equal(t, uint64(0), devsAfter[0].BindingGeneration)
}

func (s *Service) removeForTest(acc *Account, id uint64) error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	return s.removeNodeLocked(acc, id, nil)
}

func TestDeviceManagementUsesDisplayedBinding(t *testing.T) {
	t.Parallel()

	now := time.Now()
	svc, backend := openTestService(t, false, &now)
	auth, err := svc.Register(RegisterRequest{Username: "alice", Password: "password123"})
	require.NoError(t, err)
	acc, err := svc.AuthenticateToken(auth.Token)
	require.NoError(t, err)

	node := backend.addNode(acc.HeadscaleUserID, "desk", "100.64.0.1")
	list, err := svc.ListDevices(acc)
	require.NoError(t, err)

	d := list[0]
	server := NewHandler(svc)
	send := func(method string, want DeviceExpectation) int {
		body := map[string]any{"binding": want}
		if method == http.MethodPatch {
			body["displayName"] = "newname"
		}

		raw, e := json.Marshal(body)
		require.NoError(t, e)
		r := httptest.NewRequestWithContext(
			t.Context(),
			method,
			"/devices/"+strconv.FormatUint(uint64(node.ID), 10),
			bytes.NewReader(raw),
		)
		r.Header.Set("Authorization", "Bearer "+auth.Token)
		r.Header.Set("Content-Type", "application/json")

		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)

		return w.Code
	}
	current := DeviceExpectation{
		NodeKey:    d.NodeKey,
		DeviceID:   d.DeviceID,
		Generation: d.BindingGeneration,
	}
	stale := current
	stale.Generation++

	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		require.Equal(t, http.StatusConflict, send(method, DeviceExpectation{}))
		require.Equal(t, http.StatusConflict, send(method, stale))
	}

	require.Equal(t, http.StatusOK, send(http.MethodPatch, current))
	require.Equal(t, "desk", node.GivenName)

	list, err = svc.ListDevices(acc)
	require.NoError(t, err)
	require.Equal(t, "newname", list[0].DisplayName)
	require.Equal(t, http.StatusOK, send(http.MethodDelete, current))
}

func TestAssistRevisionRejectsStaleEnable(t *testing.T) {
	t.Parallel()

	now := time.Now()
	svc, b := openTestService(t, false, &now)
	auth, err := svc.Register(RegisterRequest{Username: "alice", Password: "password123"})
	require.NoError(t, err)
	acc, err := svc.AuthenticateToken(auth.Token)
	require.NoError(t, err)

	id := uint64(b.addNode(acc.HeadscaleUserID, "desk", "100.64.0.1").ID)
	before, err := svc.GetAssistSelf(acc, id, "")
	require.NoError(t, err)

	on, off := true, false
	after, err := svc.UpdateAssistConfig(
		acc,
		AssistConfigRequest{NodeID: id, AssistEnabled: &off},
	)
	require.NoError(t, err)
	require.Greater(t, after.Revision, before.Revision)
	_, err = svc.UpdateAssistConfig(
		acc,
		AssistConfigRequest{
			NodeID:           id,
			AssistEnabled:    &on,
			ExpectedRevision: &before.Revision,
		},
	)
	require.Error(t, err)
	fresh, err := svc.GetAssistSelf(acc, id, "")
	require.NoError(t, err)
	require.False(t, fresh.AssistEnabled)
}

func TestRevokeAndExpiryAreScopedToTheGrantedPair(t *testing.T) {
	t.Parallel()

	now := time.Now()
	svc, b := openTestService(t, false, &now)
	register := func(name string) *Account {
		auth, err := svc.Register(
			RegisterRequest{Username: name, Password: "password123"},
		)
		require.NoError(t, err)
		account, err := svc.AuthenticateToken(auth.Token)
		require.NoError(t, err)

		return account
	}
	helper, target := register("alice"), register("bob")
	h := b.addNode(helper.HeadscaleUserID, "laptop", "100.64.0.1")
	connect := func(node *types.Node) *AssistConnectResponse {
		on := true
		self, err := svc.UpdateAssistConfig(
			target,
			AssistConfigRequest{NodeID: uint64(node.ID), AssistEnabled: &on},
		)
		require.NoError(t, err)
		result, err := svc.ConnectAssist(helper, AssistConnectRequest{
			HelperNodeID: uint64(h.ID), PartnerID: self.PartnerID, Code: self.Code,
		})
		require.NoError(t, err)

		return result
	}
	first := connect(b.addNode(target.HeadscaleUserID, "desk", "100.64.0.2"))
	other := b.addNode(target.HeadscaleUserID, "spare", "100.64.0.3")
	second := connect(other)

	require.Len(t, svc.ActiveGrantPairs(), 2)
	require.NoError(t, svc.RevokeAssistGrant(target, first.GrantID))
	require.NoError(t, svc.RevokeAssistGrant(helper, first.GrantID))
	require.Equal(t, [][2]types.NodeID{{h.ID, other.ID}}, svc.ActiveGrantPairs())
	grants, err := svc.ListAssistGrants(helper, uint64(h.ID), "")
	require.NoError(t, err)
	require.Len(t, grants, 1)
	require.Equal(t, second.GrantID, grants[0].ID)
	now = second.ExpiresAt.Add(time.Second)

	require.Equal(t, 1, svc.SweepExpiredGrants())
	require.Empty(t, svc.ActiveGrantPairs())
}

func TestResetPasswordAndForcedChange(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	svc, _ := openTestService(t, false, &now)
	handler := NewHandler(svc)

	reg, err := svc.Register(RegisterRequest{
		Username: "alice",
		Password: "old-password-123",
	})
	require.NoError(t, err)
	require.False(t, reg.Account.MustChangePassword)

	// Reset password revokes existing token and sets mustChangePassword.
	resetRes, err := svc.ResetPassword("ALICE")
	require.NoError(t, err)
	require.True(t, resetRes.MustChangePassword)
	require.Equal(t, "alice", resetRes.Username)
	require.GreaterOrEqual(t, len(resetRes.TemporaryPassword), 10)

	_, err = svc.AuthenticateToken(reg.Token)
	require.Error(t, err)

	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, "TOKEN_REVOKED", apiErr.Code)

	// Login with temporary password succeeds and flags mustChangePassword.
	tmpLogin, err := svc.Login(LoginRequest{
		Username: "alice",
		Password: resetRes.TemporaryPassword,
	})
	require.NoError(t, err)
	require.True(t, tmpLogin.Account.MustChangePassword)

	// Business endpoints must be blocked until password is changed.
	devReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/devices", nil)
	devReq.Header.Set("Authorization", "Bearer "+tmpLogin.Token)

	devRec := httptest.NewRecorder()
	handler.ServeHTTP(devRec, devReq)
	require.Equal(t, http.StatusForbidden, devRec.Code)
	require.Contains(t, devRec.Body.String(), "PASSWORD_CHANGE_REQUIRED")

	// /auth/me remains accessible so clients can discover mustChangePassword.
	meReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+tmpLogin.Token)

	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)
	require.Equal(t, http.StatusOK, meRec.Code)
	require.Contains(t, meRec.Body.String(), `"mustChangePassword":true`)

	// Changing password clears the flag, rotates token, and restores access.
	chBody, err := json.Marshal(ChangePasswordRequest{
		CurrentPassword: resetRes.TemporaryPassword,
		NewPassword:     "new-strong-password",
	})
	require.NoError(t, err)
	chReq := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"/auth/change-password",
		bytes.NewReader(chBody),
	)
	chReq.Header.Set("Authorization", "Bearer "+tmpLogin.Token)
	chReq.Header.Set("Content-Type", "application/json")

	chRec := httptest.NewRecorder()
	handler.ServeHTTP(chRec, chReq)
	require.Equal(t, http.StatusOK, chRec.Code)

	var changed AuthResponse
	require.NoError(t, json.Unmarshal(chRec.Body.Bytes(), &changed))
	require.False(t, changed.Account.MustChangePassword)
	require.NotEmpty(t, changed.Token)

	// Temporary login token is revoked after password change.
	_, err = svc.AuthenticateToken(tmpLogin.Token)
	require.Error(t, err)

	// New token can access business endpoints.
	okReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/devices", nil)
	okReq.Header.Set("Authorization", "Bearer "+changed.Token)

	okRec := httptest.NewRecorder()
	handler.ServeHTTP(okRec, okReq)
	require.Equal(t, http.StatusOK, okRec.Code)
}

func TestDeviceLabelPreservesNodeAndBinding(t *testing.T) {
	t.Parallel()

	now := time.Now()
	svc, backend := openTestService(t, false, &now)
	auth, err := svc.Register(
		RegisterRequest{Username: "owner", Password: "test-password"},
	)
	require.NoError(t, err)
	acc, err := svc.AuthenticateToken(auth.Token)
	require.NoError(t, err)

	node := backend.addNode(acc.HeadscaleUserID, "office-pc-2", "100.64.0.13")
	devices, err := svc.ListDevices(acc)
	require.NoError(t, err)
	require.Len(t, devices, 1)
	old := devices[0]
	want := DeviceExpectation{
		DeviceID:   old.DeviceID,
		Generation: old.BindingGeneration,
		NodeKey:    old.NodeKey,
	}

	for _, invalid := range []string{" ", "pc\nother", strings.Repeat("a", 64)} {
		_, err = svc.RenameDevice(acc, uint64(node.ID), invalid, want)
		require.Error(t, err)
	}

	const label = "\u529e\u516c PC"

	updated, err := svc.RenameDevice(acc, uint64(node.ID), label, want)
	require.NoError(t, err)
	require.Equal(t, old.DNSName, updated.DNSName)
	require.Equal(t, old.GivenName, node.GivenName)

	stale := want
	stale.Generation++
	_, err = svc.RenameDevice(acc, uint64(node.ID), "other", stale)
	require.Error(t, err)
	devices, err = svc.ListDevices(acc)
	require.NoError(t, err)

	old.DisplayName = label
	require.Equal(t, old, devices[0])
}

func TestInviteCodePlanAssignment(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	svc, _ := openTestService(t, true, &now)

	proInv, err := svc.CreateInviteCode("admin", CreateInviteCodeRequest{
		MaxUses:  1,
		TTLHours: 24,
		Plan:     "PRO",
	})
	require.NoError(t, err)
	require.Equal(t, "pro", proInv.Plan)

	freeInv, err := svc.CreateInviteCode("admin", CreateInviteCodeRequest{
		MaxUses: 1,
		Plan:    "unknown",
	})
	require.NoError(t, err)
	require.Equal(t, "free", freeInv.Plan)

	proAuth, err := svc.Register(RegisterRequest{
		Username:   "prouser",
		Password:   "password123",
		InviteCode: proInv.Code,
	})
	require.NoError(t, err)
	require.Equal(t, "pro", proAuth.Account.Plan)

	freeAuth, err := svc.Register(RegisterRequest{
		Username:   "freeuser",
		Password:   "password123",
		InviteCode: freeInv.Code,
	})
	require.NoError(t, err)
	require.Equal(t, "free", freeAuth.Account.Plan)

	metered, decided := svc.AccountIsMetered(uint64(proAuth.Account.HeadscaleUserID))
	require.True(t, decided)
	require.False(t, metered)

	metered, decided = svc.AccountIsMetered(uint64(freeAuth.Account.HeadscaleUserID))
	require.True(t, decided)
	require.True(t, metered)

	_, decided = svc.AccountIsMetered(999999)
	require.False(t, decided)
}
