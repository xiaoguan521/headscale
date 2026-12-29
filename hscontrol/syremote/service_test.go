package syremote

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func (f *fakeBackend) RenameNode(id types.NodeID, newName string) (types.NodeView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	n, ok := f.nodes[id]
	if !ok {
		return types.NodeView{}, gorm.ErrRecordNotFound
	}

	n.GivenName = newName

	return n.View(), nil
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

func openTestService(t *testing.T, requireInvite bool, clock *time.Time) (*Service, *fakeBackend) {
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

	inv, err := svc.CreateInviteCode("admin", CreateInviteCodeRequest{MaxUses: 2, TTLHours: 24})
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
	require.NotEqual(t, aliceAuth.Account.HeadscaleUserID, bobAuth.Account.HeadscaleUserID)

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
	_, err = svc.RenameDevice(aliceAcc, uint64(bobNode.ID), "hacked")
	require.Error(t, err)
	require.Error(t, svc.DeleteDevice(aliceAcc, uint64(bobNode.ID)))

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
	connResp, err := svc.ConnectAssist(aliceAcc, AssistConnectRequest{
		HelperNodeID: uint64(aliceNode.ID),
		PartnerID:    bobAssist.PartnerID[:3] + " " + bobAssist.PartnerID[3:6] + " " + bobAssist.PartnerID[6:],
		Code:         bobAssist.Code,
	})
	require.NoError(t, err)
	require.Equal(t, uint64(bobNode.ID), connResp.Target.NodeID)
	require.Equal(t, "bob-pc.tailnet.example.com", connResp.Target.DNSName)
	require.Equal(t, [][2]types.NodeID{{aliceNode.ID, bobNode.ID}}, svc.ActiveGrantPairs())
	require.Equal(t, 1, backend.refreshCount)

	// Bob disabling assist immediately revokes active incoming grants!
	disabled := false
	_, err = svc.UpdateAssistConfig(bobAcc, AssistConfigRequest{
		NodeID:        uint64(bobNode.ID),
		AssistEnabled: &disabled,
	})
	require.NoError(t, err)
	require.Empty(t, svc.ActiveGrantPairs())
	require.Equal(t, 2, backend.refreshCount)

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
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/admin/bind-account", bytes.NewReader(bindBody))
	require.NoError(t, err)
	req.Header.Set("X-SyRemote-Admin-Token", "test-admin-token")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// Login and fetch devices.
	//nolint:gosec
	loginBody, err := json.Marshal(LoginRequest{Username: "xiaochen", Password: "secret123"})
	require.NoError(t, err)
	loginReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/auth/login", bytes.NewReader(loginBody))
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
	enrollReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/devices/enroll", nil)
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
