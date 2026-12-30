package syremote

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juanfont/headscale/hscontrol/derp/quota"
	"github.com/juanfont/headscale/hscontrol/types"
	"gorm.io/gorm"
	"tailscale.com/types/views"
)

const (
	defaultAssistGrantTTL  = 2 * time.Hour
	defaultEnrollKeyTTL    = 5 * time.Minute
	maxAssistFailures      = 5
	assistLockoutDuration  = 2 * time.Minute
	partnerIDLength        = 9
	randomCodeLength       = 6
	maxPartnerIDCollisions = 32
)

var (
	usernamePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,31}$`)
	partnerIDPattern = regexp.MustCompile(`^[0-9]{9}$`)
)

// APIError is a structured client-facing error returned by Service methods.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return e.Message }

func apiErr(status int, code, msg string) error {
	return &APIError{Status: status, Code: code, Message: msg}
}

// Backend bridges the SyRemote service to Headscale's state and change bus.
type Backend interface {
	CreateUser(user types.User) (*types.User, error)
	GetUserByID(id types.UserID) (*types.User, error)
	GetUserByName(name string) (*types.User, error)
	ListNodesByUser(id types.UserID) views.Slice[types.NodeView]
	GetNodeByID(id types.NodeID) (types.NodeView, bool)
	DeleteNode(node types.NodeView) error
	CreatePreAuthKey(
		userID types.UserID,
		expiration time.Time,
		tags []string,
	) (*types.PreAuthKeyNew, error)
	RefreshAssistPolicy()
	BaseDomain() string
	ServerURL() string
}

// Options configures [Service].
type Options struct {
	RelayQuota        *quota.Manager
	Secret            []byte
	AdminToken        string
	RequireInviteCode bool
	AssistGrantTTL    time.Duration
	DefaultPlan       string
	EnrollTags        []string
	Now               func() time.Time
}

// Service implements SyRemote multi-user accounts, device management, and
// temporary cross-user remote assistance grants.
type Service struct {
	db      *gorm.DB
	backend Backend
	codec   *tokenCodec
	opts    Options
	now     func() time.Time

	// One writer for this Headscale instance. A lifecycle change includes its
	// policy snapshot publication. Policy readers only take grantsMu.
	lifecycle    sync.Mutex
	grantsMu     sync.RWMutex
	activeGrants [][2]types.NodeID
	activeIDs    map[uint64]time.Time
	planMu       sync.RWMutex
	planByHSUser map[uint64]string
}

var (
	errDatabaseNil        = errors.New("syremote: database is nil")
	errBackendNil         = errors.New("syremote: backend is nil")
	errTokenSecretEmpty   = errors.New("syremote: token secret is empty")
	errBindingUnavailable = errors.New(
		"syremote: node is not eligible for product binding",
	)
	errPartnerIDExhausted     = errors.New("exhausted partner ID allocation attempts")
	errDuplicateActiveBinding = errors.New(
		"syremote: duplicate active node bindings detected",
	)
)

// NewService constructs and migrates a SyRemote [Service].
func NewService(db *gorm.DB, backend Backend, opts Options) (*Service, error) {
	if db == nil {
		return nil, errDatabaseNil
	}

	if backend == nil {
		return nil, errBackendNil
	}

	if len(opts.Secret) == 0 {
		return nil, errTokenSecretEmpty
	}

	if opts.AssistGrantTTL <= 0 {
		opts.AssistGrantTTL = defaultAssistGrantTTL
	}

	if opts.DefaultPlan == "" {
		opts.DefaultPlan = "free"
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	s := &Service{
		db:        db,
		backend:   backend,
		codec:     newTokenCodec(opts.Secret),
		opts:      opts,
		now:       nowFn,
		activeIDs: make(map[uint64]time.Time),
	}

	err := s.AutoMigrate()
	if err != nil {
		return nil, err
	}

	err = s.reloadActiveGrants()
	if err != nil {
		return nil, err
	}

	// Warm account plan cache for DERP relay metering hot path.
	if err := s.reloadPlanCache(); err != nil {
		return nil, fmt.Errorf("loading syremote account plan cache: %w", err)
	}

	return s, nil
}

func (s *Service) reloadPlanCache() error {
	var rows []Account
	if err := s.db.Select("headscale_user_id", "plan").Find(&rows).Error; err != nil {
		return err
	}

	next := make(map[uint64]string, len(rows))
	for _, r := range rows {
		p := strings.ToLower(strings.TrimSpace(r.Plan))
		if p == "" {
			p = "free"
		}
		next[uint64(r.HeadscaleUserID)] = p
	}

	s.planMu.Lock()
	s.planByHSUser = next
	s.planMu.Unlock()

	return nil
}

func (s *Service) setCachedPlan(headscaleUserID uint, plan string) {
	p := strings.ToLower(strings.TrimSpace(plan))
	if p == "" {
		p = "free"
	}

	s.planMu.Lock()
	if s.planByHSUser == nil {
		s.planByHSUser = make(map[uint64]string)
	}
	s.planByHSUser[uint64(headscaleUserID)] = p
	s.planMu.Unlock()
}

// AccountIsMetered reports whether nodes owned by headscaleUserID are subject
// to the DERP relay quota. Pro accounts are exempt; free accounts are metered.
func (s *Service) AccountIsMetered(headscaleUserID uint64) (metered bool, decided bool) {
	s.planMu.RLock()
	plan, ok := s.planByHSUser[headscaleUserID]
	s.planMu.RUnlock()

	if !ok {
		return false, false
	}

	return plan != "pro", true
}

// AutoMigrate creates or updates SyRemote's namespaced tables and enforces
// at most one active node binding per Headscale node (A05/C02/R09).
func (s *Service) AutoMigrate() error {
	err := s.db.AutoMigrate(
		&Account{},
		&InviteCode{},
		&AssistDevice{},
		&AssistGrant{},
		&ProductDevice{},
		&DeviceNodeBinding{},
	)
	if err != nil {
		return err
	}

	// C02: Detect pre-existing duplicate active bindings before creating the unique index.
	// Never silently delete rows or pick an arbitrary winner.
	type dupRow struct {
		NodeID uint64
		Cnt    int64
	}

	var dups []dupRow

	err = s.db.Model(&DeviceNodeBinding{}).
		Select("node_id, COUNT(*) AS cnt").
		Where("revoked_at IS NULL").
		Group("node_id").
		Having("COUNT(*) > 1").
		Scan(&dups).Error
	if err != nil {
		return fmt.Errorf("checking duplicate active node bindings: %w", err)
	}

	if len(dups) > 0 {
		const maxShown = 10

		shown := min(len(dups), maxShown)

		ids := make([]string, 0, shown)
		for _, d := range dups[:shown] {
			ids = append(ids, fmt.Sprintf("%d(x%d)", d.NodeID, d.Cnt))
		}

		extra := ""
		if len(dups) > maxShown {
			extra = fmt.Sprintf(" ... (+%d more)", len(dups)-maxShown)
		}

		return fmt.Errorf(
			"%w: %s%s — revoke stale bindings before retrying migration",
			errDuplicateActiveBinding,
			strings.Join(ids, ", "),
			extra,
		)
	}

	return s.db.Exec(
		"CREATE UNIQUE INDEX IF NOT EXISTS idx_syremote_active_node_binding " +
			"ON syremote_device_bindings (node_id) WHERE revoked_at IS NULL",
	).Error
}

// ActiveGrantPairs returns a snapshot of currently active bidirectional
// node-to-node assist pairs for Headscale's policy overlay.
func (s *Service) ActiveGrantPairs() [][2]types.NodeID {
	s.grantsMu.RLock()
	defer s.grantsMu.RUnlock()

	if len(s.activeGrants) == 0 {
		return nil
	}

	out := make([][2]types.NodeID, len(s.activeGrants))
	copy(out, s.activeGrants)

	return out
}

// SweepExpiredGrants refreshes the in-memory active grant cache if any cached
// grant has reached its expiration time, triggering a policy refresh when the
// active set shrinks.
func (s *Service) SweepExpiredGrants() int {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	now := s.now()

	s.grantsMu.RLock()

	expiredCount := 0

	for _, exp := range s.activeIDs {
		if !exp.After(now) {
			expiredCount++
		}
	}

	s.grantsMu.RUnlock()

	if expiredCount == 0 {
		return 0
	}

	err := s.reloadActiveGrants()
	if err == nil {
		s.backend.RefreshAssistPolicy()
	}

	return expiredCount
}

func (s *Service) reloadActiveGrants() error {
	now := s.now()

	var rows []AssistGrant

	err := s.db.Where("revoked_at IS NULL AND expires_at > ?", now).Find(&rows).Error
	if err != nil {
		return fmt.Errorf("loading active assist grants: %w", err)
	}

	pairs := make([][2]types.NodeID, 0, len(rows))
	ids := make(map[uint64]time.Time, len(rows))

	for _, r := range rows {
		pairs = append(pairs, [2]types.NodeID{
			types.NodeID(r.HelperNodeID),
			types.NodeID(r.TargetNodeID),
		})
		ids[r.ID] = r.ExpiresAt
	}

	s.grantsMu.Lock()
	s.activeGrants = pairs
	s.activeIDs = ids
	s.grantsMu.Unlock()

	return nil
}

// --- DTOs ---

type HealthResponse struct {
	Enabled           bool   `json:"enabled"`
	RequireInviteCode bool   `json:"requireInviteCode"`
	Version           string `json:"version"`
}

type AccountInfo struct {
	ID                 uint   `json:"id"`
	Username           string `json:"username"`
	DisplayName        string `json:"displayName"`
	HeadscaleUserID    uint   `json:"headscaleUserId"`
	Plan               string `json:"plan"`
	IsAdmin            bool   `json:"isAdmin"`
	MustChangePassword bool   `json:"mustChangePassword"`
	DevicesCount       int    `json:"devicesCount"`
}

type AuthResponse struct {
	Token     string      `json:"token"`
	ExpiresAt time.Time   `json:"expiresAt"`
	Account   AccountInfo `json:"account"`
}

type RegisterRequest struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"displayName"`
	InviteCode  string `json:"inviteCode"`
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type ChangePasswordRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

type ResetPasswordRequest struct {
	Username string `json:"username"`
}

type ResetPasswordResponse struct {
	Username           string      `json:"username"`
	TemporaryPassword  string      `json:"temporaryPassword"`
	MustChangePassword bool        `json:"mustChangePassword"`
	Account            AccountInfo `json:"account"`
}

type BindAccountRequest struct {
	Username          string `json:"username"`
	Password          string `json:"password"`
	DisplayName       string `json:"displayName"`
	HeadscaleUserName string `json:"headscaleUserName"`
	Plan              string `json:"plan"`
	IsAdmin           bool   `json:"isAdmin"`
}

type CreateInviteCodeRequest struct {
	MaxUses  int    `json:"maxUses"`
	TTLHours int    `json:"ttlHours"`
	Plan     string `json:"plan"`
}

type EnrollResponse struct {
	LoginServer string    `json:"loginServer"`
	AuthKey     string    `json:"authKey"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Username    string    `json:"username"`
}

type DeviceInfo struct {
	PendingRemoval    *DeviceExpectation `json:"pendingRemoval,omitempty"`
	QuotaSource       string             `json:"quotaSource,omitempty"`
	RelayQuota        *quota.Status      `json:"relayQuota,omitempty"`
	ID                uint64             `json:"id"`
	DeviceID          string             `json:"deviceId,omitempty"`
	BindingGeneration uint64             `json:"bindingGeneration,omitempty"`
	DisplayName       string             `json:"displayName"`
	OS                string             `json:"os,omitempty"`
	Hostname          string             `json:"hostname"`
	GivenName         string             `json:"givenName"`
	DNSName           string             `json:"dnsName"`
	NodeKey           string             `json:"nodeKey"`
	Online            bool               `json:"online"`
	ExitNodeOption    bool               `json:"exitNodeOption,omitempty"`
	LastSeen          *time.Time         `json:"lastSeen,omitempty"`
	PartnerID         string             `json:"partnerId,omitempty"`
	AssistEnabled     bool               `json:"assistEnabled"`
}

type AssistGrantInfo struct {
	ID            uint64    `json:"id"`
	Direction     string    `json:"direction"` // "incoming" or "outgoing"
	HelperNodeID  uint64    `json:"helperNodeId"`
	TargetNodeID  uint64    `json:"targetNodeId"`
	PeerName      string    `json:"peerName"`
	PeerUsername  string    `json:"peerUsername"`
	PeerPartnerID string    `json:"peerPartnerId,omitempty"`
	PeerDNSName   string    `json:"peerDnsName,omitempty"`
	ExpiresAt     time.Time `json:"expiresAt"`
	CreatedAt     time.Time `json:"createdAt"`
}

type AssistSelfResponse struct {
	Revision      uint64            `json:"revision"`
	NodeID        uint64            `json:"nodeId"`
	PartnerID     string            `json:"partnerId"`
	AssistEnabled bool              `json:"assistEnabled"`
	Code          string            `json:"code"`
	IsCustomCode  bool              `json:"isCustomCode"`
	ActiveGrants  []AssistGrantInfo `json:"activeGrants"`
}

type AssistConfigRequest struct {
	ExpectedRevision *uint64 `json:"expectedRevision,omitempty"`
	NodeID           uint64  `json:"nodeId"`
	NodeKey          string  `json:"nodeKey"`
	AssistEnabled    *bool   `json:"assistEnabled"`
	RefreshCode      bool    `json:"refreshCode"`
	CustomCode       *string `json:"customCode"`
}

type AssistConnectRequest struct {
	HelperNodeID  uint64 `json:"helperNodeId"`
	HelperNodeKey string `json:"helperNodeKey"`
	PartnerID     string `json:"partnerId"`
	Code          string `json:"code"`
}

type AssistTargetInfo struct {
	NodeID    uint64   `json:"nodeId"`
	Name      string   `json:"name"`
	GivenName string   `json:"givenName"`
	DNSName   string   `json:"dnsName"`
	PartnerID string   `json:"partnerId"`
	Online    bool     `json:"online"`
	URLs      []string `json:"urls"`
}

type AssistConnectResponse struct {
	GrantID   uint64           `json:"grantId"`
	ExpiresAt time.Time        `json:"expiresAt"`
	Target    AssistTargetInfo `json:"target"`
}

// --- Auth & Account Operations ---

func (s *Service) Health() HealthResponse {
	return HealthResponse{
		Enabled:           true,
		RequireInviteCode: s.opts.RequireInviteCode,
		Version:           "1",
	}
}

func (s *Service) AuthenticateToken(token string) (*Account, error) {
	claims, err := s.codec.verify(token, s.now())
	if err != nil {
		return nil, apiErr(http.StatusUnauthorized, "UNAUTHORIZED", msgExpiredLogin)
	}

	var acc Account

	err = s.db.First(&acc, claims.Sub).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, apiErr(http.StatusUnauthorized, "UNAUTHORIZED", msgDeletedAccount)
		}

		return nil, err
	}

	if claims.Ver != acc.TokenVersion {
		return nil, apiErr(http.StatusUnauthorized, "TOKEN_REVOKED", msgTokenRevoked)
	}

	return &acc, nil
}

func (s *Service) Register(req RegisterRequest) (*AuthResponse, error) {
	username := strings.ToLower(strings.TrimSpace(req.Username))
	if !usernamePattern.MatchString(username) {
		return nil, apiErr(
			http.StatusBadRequest,
			"INVALID_USERNAME",
			msgUsernameRules,
		)
	}

	if len(req.Password) < 6 || len(req.Password) > 128 {
		return nil, apiErr(http.StatusBadRequest, "INVALID_PASSWORD", msgPasswordLength)
	}

	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = username
	}

	// Check existing account first.
	var existing Account

	err := s.db.Where("username = ?", username).First(&existing).Error
	if err == nil {
		return nil, apiErr(http.StatusConflict, "USERNAME_TAKEN", msgAlreadyRegistered)
	}

	// Also reject if Headscale already has a user with the same name to avoid
	// silently hijacking a pre-existing Headscale user group.
	existingHS, err := s.backend.GetUserByName(
		username,
	)
	if err == nil &&
		existingHS != nil {
		return nil, apiErr(http.StatusConflict, "USERNAME_TAKEN", msgNameTaken)
	}

	// Validate invite code if required (or if provided).
	inviteCode := strings.ToUpper(strings.TrimSpace(req.InviteCode))

	var inviteRow *InviteCode

	if s.opts.RequireInviteCode || inviteCode != "" {
		if inviteCode == "" {
			return nil, apiErr(http.StatusForbidden, "INVITE_REQUIRED", msgInviteRequired)
		}

		var row InviteCode

		err := s.db.Where("code = ?", inviteCode).First(&row).Error
		if err != nil {
			return nil, apiErr(http.StatusForbidden, "INVALID_INVITE", msgInviteInvalid)
		}

		now := s.now()
		if row.RevokedAt != nil || (row.ExpiresAt != nil && !row.ExpiresAt.After(now)) {
			return nil, apiErr(http.StatusForbidden, "INVITE_EXPIRED", msgInviteExpired)
		}

		if row.MaxUses > 0 && row.UsedCount >= row.MaxUses {
			return nil, apiErr(
				http.StatusForbidden,
				"INVITE_EXHAUSTED",
				msgInviteExhausted,
			)
		}

		inviteRow = &row
	}

	passHash, err := hashSecret(req.Password)
	if err != nil {
		return nil, fmt.Errorf("hashing password: %w", err)
	}

	// Create dedicated Headscale User for 1:1 ACL isolation.
	hsUser, err := s.backend.CreateUser(types.User{
		Name:        username,
		DisplayName: displayName,
	})
	if err != nil {
		return nil, fmt.Errorf("creating tailnet user: %w", err)
	}

	accountPlan := s.opts.DefaultPlan
	if inviteRow != nil {
		if p := strings.ToLower(strings.TrimSpace(inviteRow.Plan)); p == "pro" || p == "free" {
			accountPlan = p
		}
	}

	acc := Account{
		Username:        username,
		DisplayName:     displayName,
		PasswordHash:    passHash,
		HeadscaleUserID: hsUser.ID,
		Plan:            accountPlan,
		IsAdmin:         false,
	}

	err = s.db.Transaction(func(tx *gorm.DB) error {
		if inviteRow != nil {
			res := tx.Model(&InviteCode{}).
				Where("id = ? AND revoked_at IS NULL AND (max_uses = 0 OR used_count < max_uses)", inviteRow.ID).
				UpdateColumn("used_count", gorm.Expr("used_count + 1"))
			if res.Error != nil {
				return res.Error
			}

			if res.RowsAffected == 0 {
				return apiErr(
					http.StatusForbidden,
					"INVITE_EXHAUSTED",
					msgInviteExhausted,
				)
			}
		}

		return tx.Create(&acc).Error
	})
	if err != nil {
		return nil, err
	}

	s.setCachedPlan(acc.HeadscaleUserID, acc.Plan)

	return s.issueAuthResponse(&acc)
}

func (s *Service) Login(req LoginRequest) (*AuthResponse, error) {
	username := strings.ToLower(strings.TrimSpace(req.Username))
	if username == "" || req.Password == "" {
		return nil, apiErr(
			http.StatusBadRequest,
			"INVALID_CREDENTIALS",
			msgCredentialsRequired,
		)
	}

	var acc Account

	err := s.db.Where("username = ?", username).First(&acc).Error
	if err != nil {
		return nil, apiErr(
			http.StatusUnauthorized,
			"INVALID_CREDENTIALS",
			msgWrongCredentials,
		)
	}

	if !verifySecret(acc.PasswordHash, req.Password) {
		return nil, apiErr(
			http.StatusUnauthorized,
			"INVALID_CREDENTIALS",
			msgWrongCredentials,
		)
	}

	return s.issueAuthResponse(&acc)
}

// ResetPassword generates a random temporary password for an account, marks it
// as requiring a password change on next login, and revokes all prior tokens.
func (s *Service) ResetPassword(username string) (*ResetPasswordResponse, error) {
	normalized := strings.ToLower(strings.TrimSpace(username))
	if normalized == "" {
		return nil, apiErr(http.StatusBadRequest, "INVALID_USERNAME", msgUsernameRequired)
	}

	var acc Account

	err := s.db.Where("username = ?", normalized).First(&acc).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, apiErr(
				http.StatusNotFound,
				"ACCOUNT_NOT_FOUND",
				msgAccountMissing,
			)
		}

		return nil, err
	}

	tempPass, err := randomTempPassword(12)
	if err != nil {
		return nil, err
	}

	passHash, err := hashSecret(tempPass)
	if err != nil {
		return nil, err
	}

	acc.PasswordHash = passHash
	acc.MustChangePassword = true
	acc.TokenVersion++

	err = s.db.Model(&Account{}).Where("id = ?", acc.ID).Updates(map[string]any{
		"password_hash":        acc.PasswordHash,
		"must_change_password": true,
		"token_version":        acc.TokenVersion,
	}).Error
	if err != nil {
		return nil, err
	}

	return &ResetPasswordResponse{
		Username:           acc.Username,
		TemporaryPassword:  tempPass,
		MustChangePassword: true,
		Account:            s.accountInfo(&acc),
	}, nil
}

// ChangePassword verifies the current password, updates the password hash,
// clears the forced password-change flag, revokes older tokens, and returns a
// fresh session token.
func (s *Service) ChangePassword(
	acc *Account,
	req ChangePasswordRequest,
) (*AuthResponse, error) {
	if req.CurrentPassword == "" {
		return nil, apiErr(
			http.StatusBadRequest,
			"INVALID_PASSWORD",
			msgCurrentPasswordRequired,
		)
	}

	if len(req.NewPassword) < 6 || len(req.NewPassword) > 128 {
		return nil, apiErr(
			http.StatusBadRequest,
			"INVALID_PASSWORD",
			msgNewPasswordLength,
		)
	}

	if !verifySecret(acc.PasswordHash, req.CurrentPassword) {
		return nil, apiErr(
			http.StatusUnauthorized,
			"INVALID_CREDENTIALS",
			msgCurrentPasswordWrong,
		)
	}

	if req.NewPassword == req.CurrentPassword {
		return nil, apiErr(http.StatusBadRequest, "SAME_PASSWORD", msgPasswordUnchanged)
	}

	passHash, err := hashSecret(req.NewPassword)
	if err != nil {
		return nil, err
	}

	acc.PasswordHash = passHash
	acc.MustChangePassword = false
	acc.TokenVersion++

	err = s.db.Model(&Account{}).Where("id = ?", acc.ID).Updates(map[string]any{
		"password_hash":        acc.PasswordHash,
		"must_change_password": false,
		"token_version":        acc.TokenVersion,
	}).Error
	if err != nil {
		return nil, err
	}

	return s.issueAuthResponse(acc)
}

// BindExistingHeadscaleUser lets an administrator attach a SyRemote login
// account to an already-existing Headscale User (preserving existing devices).
func (s *Service) BindExistingHeadscaleUser(
	req BindAccountRequest,
) (*AccountInfo, error) {
	username := strings.ToLower(strings.TrimSpace(req.Username))
	if !usernamePattern.MatchString(username) {
		return nil, apiErr(http.StatusBadRequest, "INVALID_USERNAME", msgInvalidUsername)
	}

	if len(req.Password) < 6 || len(req.Password) > 128 {
		return nil, apiErr(http.StatusBadRequest, "INVALID_PASSWORD", msgPasswordLength)
	}

	hsName := strings.TrimSpace(req.HeadscaleUserName)
	if hsName == "" {
		hsName = username
	}

	hsUser, err := s.backend.GetUserByName(hsName)
	if err != nil || hsUser == nil {
		return nil, apiErr(http.StatusNotFound, "USER_NOT_FOUND", msgUserMissing)
	}

	passHash, err := hashSecret(req.Password)
	if err != nil {
		return nil, err
	}

	plan := strings.ToLower(strings.TrimSpace(req.Plan))
	if plan != "pro" && plan != "free" {
		plan = s.opts.DefaultPlan
	}

	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = hsUser.DisplayName
	}

	if displayName == "" {
		displayName = username
	}

	var acc Account

	err = s.db.Where("headscale_user_id = ?", hsUser.ID).First(&acc).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		acc = Account{
			Username:        username,
			DisplayName:     displayName,
			PasswordHash:    passHash,
			HeadscaleUserID: hsUser.ID,
			Plan:            plan,
			IsAdmin:         req.IsAdmin,
		}

		err := s.db.Create(&acc).Error
		if err != nil {
			return nil, apiErr(
				http.StatusConflict,
				"ACCOUNT_EXISTS",
				msgBindFailed+err.Error(),
			)
		}
	} else if err != nil {
		return nil, err
	} else {
		acc.Username = username
		acc.DisplayName = displayName
		acc.PasswordHash = passHash
		acc.Plan = plan
		acc.IsAdmin = req.IsAdmin

		err := s.db.Save(&acc).Error
		if err != nil {
			return nil, err
		}
	}

	s.setCachedPlan(acc.HeadscaleUserID, acc.Plan)

	info := s.accountInfo(&acc)

	return &info, nil
}

func (s *Service) CreateInviteCode(
	createdBy string,
	req CreateInviteCodeRequest,
) (*InviteCode, error) {
	maxUses := req.MaxUses
	if maxUses <= 0 {
		maxUses = 1
	}

	code, err := randomInviteCode()
	if err != nil {
		return nil, err
	}

	var exp *time.Time

	if req.TTLHours > 0 {
		t := s.now().Add(time.Duration(req.TTLHours) * time.Hour)
		exp = &t
	}

	plan := strings.ToLower(strings.TrimSpace(req.Plan))
	if plan != "pro" && plan != "free" {
		plan = "free"
	}

	row := InviteCode{
		Code:      code,
		CreatedBy: createdBy,
		MaxUses:   maxUses,
		Plan:      plan,
		ExpiresAt: exp,
	}

	err = s.db.Create(&row).Error
	if err != nil {
		return nil, err
	}

	return &row, nil
}

func (s *Service) Me(acc *Account) AccountInfo {
	return s.accountInfo(acc)
}

func (s *Service) accountInfo(acc *Account) AccountInfo {
	nodes := s.backend.ListNodesByUser(types.UserID(acc.HeadscaleUserID))

	return AccountInfo{
		ID:                 acc.ID,
		Username:           acc.Username,
		DisplayName:        acc.DisplayName,
		HeadscaleUserID:    acc.HeadscaleUserID,
		Plan:               acc.Plan,
		IsAdmin:            acc.IsAdmin,
		MustChangePassword: acc.MustChangePassword,
		DevicesCount:       nodes.Len(),
	}
}

func (s *Service) issueAuthResponse(acc *Account) (*AuthResponse, error) {
	token, exp, err := s.codec.issue(acc, s.now())
	if err != nil {
		return nil, err
	}

	return &AuthResponse{
		Token:     token,
		ExpiresAt: exp,
		Account:   s.accountInfo(acc),
	}, nil
}

// --- Device Management ---

func (s *Service) EnrollDevice(acc *Account) (*EnrollResponse, error) {
	exp := s.now().Add(defaultEnrollKeyTTL)

	pak, err := s.backend.CreatePreAuthKey(
		types.UserID(acc.HeadscaleUserID),
		exp,
		s.opts.EnrollTags,
	)
	if err != nil {
		return nil, fmt.Errorf("creating enrollment pre-auth key: %w", err)
	}

	actualExp := exp
	if pak.Expiration != nil {
		actualExp = *pak.Expiration
	}

	return &EnrollResponse{
		LoginServer: s.backend.ServerURL(),
		AuthKey:     pak.Key,
		ExpiresAt:   actualExp,
		Username:    acc.Username,
	}, nil
}

func (s *Service) ListDevices(acc *Account) ([]DeviceInfo, error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	nodes := s.backend.ListNodesByUser(types.UserID(acc.HeadscaleUserID))
	nodeIDs := make([]uint64, 0, nodes.Len())

	for _, n := range nodes.All() {
		nodeIDs = append(nodeIDs, uint64(n.ID()))
	}

	assistMap := make(map[uint64]AssistDevice, len(nodeIDs))
	if len(nodeIDs) > 0 {
		var rows []AssistDevice

		err := s.db.Where("node_id IN ?", nodeIDs).Find(&rows).Error
		if err == nil {
			for _, r := range rows {
				assistMap[r.NodeID] = r
			}
		}
	}

	bindingMap, skipBindNodeIDs, removing, names := s.directoryBindings(acc, nodeIDs)

	out := make([]DeviceInfo, 0, nodes.Len())
	for _, n := range nodes.All() {
		nid := uint64(n.ID())

		info := s.nodeToDeviceInfo(n, assistMap[nid])
		if !n.IsTagged() {
			if removing[nid] {
				// A tombstone is not an active identity. Return a delete-only
				// precondition so a restart cannot strand a failed removal.
				var prior DeviceNodeBinding

				err := s.db.Where("node_id = ?", nid).
					Order("generation DESC, id DESC").
					First(&prior).
					Error
				if err == nil {
					want := DeviceExpectation{
						NodeKey:    prior.NodeKey,
						DeviceID:   prior.DeviceID,
						Generation: prior.Generation,
					}
					if s.checkBinding(acc, n, want, true) == nil {
						info.PendingRemoval = &want
					}
				}
			} else if b, ok := bindingMap[nid]; ok && !skipBindNodeIDs[nid] {
				// D03/C04: Both stored and current NodeKey must be non-empty and match.
				if !isBindingKeyValid(b.NodeKey, n.NodeKey().String()) {
					skipBindNodeIDs[nid] = true
				} else {
					info.DeviceID = b.DeviceID
					info.BindingGeneration = b.Generation
					info.DisplayName = names[b.DeviceID]
				}
			} else if !skipBindNodeIDs[nid] {
				binding, err := s.ensureProductBinding(
					acc,
					n,
					info.PartnerID,
				)
				if err == nil &&
					binding != nil {
					info.DeviceID = binding.DeviceID
					info.BindingGeneration = binding.Generation
					info.DisplayName = info.GivenName
				}
			}
		}

		out = append(out, info)
	}

	return out, nil
}

// directoryBindings separates removed and unverified rows from new nodes.
func (s *Service) directoryBindings(
	acc *Account,
	nodeIDs []uint64,
) (map[uint64]DeviceNodeBinding, map[uint64]bool, map[uint64]bool, map[string]string) {
	names := make(map[string]string)
	bindingMap := make(map[uint64]DeviceNodeBinding, len(nodeIDs))
	skipBindNodeIDs := make(map[uint64]bool)
	removing := make(map[uint64]bool)

	if len(nodeIDs) > 0 {
		candidateProdIDs := make([]string, 0, len(nodeIDs))
		for _, nid := range nodeIDs {
			candidateProdIDs = append(
				candidateProdIDs,
				fmt.Sprintf("dev_%d_%d", acc.ID, nid),
			)
		}

		// A03: Pre-check removed tombstones so nodes deleted before first listing are never rebound.
		var removedProds []ProductDevice

		err := s.db.Where("id IN ? AND removed_at IS NOT NULL", candidateProdIDs).
			Find(&removedProds).Error
		if err != nil {
			for _, nid := range nodeIDs {
				skipBindNodeIDs[nid] = true
			}
		} else {
			removedSet := make(map[string]bool, len(removedProds))
			for _, p := range removedProds {
				removedSet[p.ID] = true
			}

			for _, nid := range nodeIDs {
				if removedSet[fmt.Sprintf("dev_%d_%d", acc.ID, nid)] {
					removing[nid] = true
					skipBindNodeIDs[nid] = true
				}
			}
		}

		var bindings []DeviceNodeBinding

		err = s.db.Where("node_id IN ? AND revoked_at IS NULL", nodeIDs).
			Order("generation DESC, id DESC").
			Find(&bindings).Error
		if err != nil {
			// A05: On query error, do not return unverified bindings or fall back to creating rows.
			for _, nid := range nodeIDs {
				skipBindNodeIDs[nid] = true
			}
		} else {
			deviceIDs := make([]string, 0, len(bindings))
			for _, b := range bindings {
				if _, exists := bindingMap[b.NodeID]; !exists {
					bindingMap[b.NodeID] = b
					deviceIDs = append(deviceIDs, b.DeviceID)
				}
			}

			if len(deviceIDs) > 0 {
				var prods []ProductDevice

				err := s.db.Where("id IN ?", deviceIDs).Find(&prods).Error
				if err != nil {
					clear(bindingMap)

					for _, nid := range nodeIDs {
						skipBindNodeIDs[nid] = true
					}
				} else {
					for _, p := range prods {
						if p.AccountID == acc.ID && p.RemovedAt == nil {
							names[p.ID] = p.DisplayName
						}
					}

					for nid, b := range bindingMap {
						if _, valid := names[b.DeviceID]; !valid {
							// A05: Conflict, removed, or missing product row — never fall back to ensureProductBinding.
							delete(bindingMap, nid)
							skipBindNodeIDs[nid] = true
						}
					}
				}
			}
		}
	}

	return bindingMap, skipBindNodeIDs, removing, names
}

// ensureProductBinding returns the active binding for a user-owned, non-tagged
// Headscale node, creating a new ProductDevice + Generation-1 binding only when
// none exists. It never merges devices by name, IP, or DNS (L3/R09).
func (s *Service) ensureProductBinding(
	acc *Account,
	node types.NodeView,
	partnerID string,
) (*DeviceNodeBinding, error) {
	if acc == nil || !node.Valid() || node.IsTagged() {
		return nil, errBindingUnavailable
	}

	nodeID := uint64(node.ID())

	var result *DeviceNodeBinding

	err := s.db.Transaction(func(tx *gorm.DB) error {
		var existing DeviceNodeBinding

		qErr := tx.Where("node_id = ? AND revoked_at IS NULL", nodeID).
			Order("generation DESC, id DESC").
			First(&existing).Error
		if qErr == nil {
			// A05: Verify the existing binding's ProductDevice still belongs to acc and is not removed.
			var existingProd ProductDevice

			pErr := tx.First(&existingProd, "id = ?", existing.DeviceID).Error
			if pErr != nil {
				if errors.Is(pErr, gorm.ErrRecordNotFound) {
					return errBindingUnavailable
				}

				return pErr
			}

			if existingProd.AccountID != acc.ID || existingProd.RemovedAt != nil {
				return errBindingUnavailable
			}

			// D03/C04: Both stored and current NodeKey must be non-empty and match.
			if !isBindingKeyValid(existing.NodeKey, node.NodeKey().String()) {
				return errBindingUnavailable
			}

			result = &existing

			return nil
		}

		if !errors.Is(qErr, gorm.ErrRecordNotFound) {
			return qErr
		}

		now := s.now()

		displayName := strings.TrimSpace(node.GivenName())
		if displayName == "" {
			displayName = strings.TrimSpace(node.Hostname())
		}

		deviceID := fmt.Sprintf("dev_%d_%d", acc.ID, nodeID)

		var prod ProductDevice

		pErr := tx.First(&prod, "id = ?", deviceID).Error
		if pErr == nil {
			// G01/G09: Never re-bind a removed product device or hijack another account's device.
			if prod.RemovedAt != nil || prod.AccountID != acc.ID {
				return errBindingUnavailable
			}
		} else if errors.Is(pErr, gorm.ErrRecordNotFound) {
			prod = ProductDevice{
				ID:          deviceID,
				AccountID:   acc.ID,
				DisplayName: displayName,
				PartnerID:   strings.TrimSpace(partnerID),
				CreatedAt:   now,
				UpdatedAt:   now,
			}

			err := tx.Create(&prod).Error
			if err != nil {
				return err
			}
		} else {
			return pErr
		}

		binding := DeviceNodeBinding{
			DeviceID:   prod.ID,
			NodeID:     nodeID,
			NodeKey:    node.NodeKey().String(),
			Generation: 1,
			BoundAt:    now,
		}

		err := tx.Create(&binding).Error
		if err != nil {
			return err
		}

		result = &binding

		return nil
	})
	if err != nil {
		return nil, err
	}

	return result, nil
}

// DeviceExpectation is captured when the user opens the detail view.
type DeviceExpectation struct {
	NodeKey    string `json:"nodeKey"`
	DeviceID   string `json:"deviceId"`
	Generation uint64 `json:"bindingGeneration"`
}

func bindingConflict() error {
	return apiErr(http.StatusConflict, "DEVICE_CHANGED", msgBindingChanged)
}

// Caller holds lifecycle. A retry may address only the last removed binding,
// never a new active binding for the same numeric node.
func (s *Service) checkBinding(
	acc *Account,
	node types.NodeView,
	want DeviceExpectation,
	deleting bool,
) error {
	if want.DeviceID == "" || want.Generation == 0 ||
		!isBindingKeyValid(want.NodeKey, node.NodeKey().String()) {
		return bindingConflict()
	}

	removing, err := s.isNodeRemoving(acc.ID, uint64(node.ID()))
	if err != nil {
		return err
	}

	if removing && !deleting {
		return bindingConflict()
	}

	var b DeviceNodeBinding

	err = s.db.Where("node_id = ?", node.ID()).
		Order("generation DESC, id DESC").
		First(&b).
		Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return bindingConflict()
	}

	if err != nil {
		return err
	}

	if b.DeviceID != want.DeviceID || b.Generation != want.Generation ||
		!isBindingKeyValid(b.NodeKey, want.NodeKey) ||
		(b.RevokedAt != nil) != removing {
		return bindingConflict()
	}

	var prod ProductDevice

	err = s.db.Where("id = ? AND account_id = ?", b.DeviceID, acc.ID).First(&prod).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return bindingConflict()
	}

	if err != nil {
		return err
	}

	if (prod.RemovedAt != nil) != removing {
		return bindingConflict()
	}

	return nil
}

func (s *Service) RenameDevice(
	acc *Account,
	nodeID uint64,
	newName string,
	want DeviceExpectation,
) (*DeviceInfo, error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	node, err := s.resolveOwnedNode(acc, nodeID, "")
	if err != nil {
		return nil, err
	}

	err = s.checkBinding(acc, node, want, false)
	if err != nil {
		return nil, err
	}

	trimmed := strings.TrimSpace(newName)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > 63 ||
		strings.IndexFunc(trimmed, unicode.IsControl) >= 0 {
		return nil, apiErr(http.StatusBadRequest, "INVALID_NAME", msgDeviceNameRequired)
	}

	// Product labels must not change the MagicDNS name used for TLS and Serve.
	result := s.db.Model(&ProductDevice{}).
		Where("id = ? AND account_id = ? AND removed_at IS NULL", want.DeviceID, acc.ID).
		Update("display_name", trimmed)
	if result.Error != nil {
		return nil, fmt.Errorf("saving device display name: %w", result.Error)
	}

	if result.RowsAffected != 1 {
		return nil, bindingConflict()
	}

	var assist AssistDevice

	_ = s.db.Where("node_id = ?", nodeID).First(&assist).Error
	info := s.nodeToDeviceInfo(node, assist)
	info.DisplayName = trimmed
	info.DeviceID = want.DeviceID
	info.BindingGeneration = want.Generation

	return &info, nil
}

func (s *Service) DeleteDevice(
	acc *Account,
	nodeID uint64,
	want DeviceExpectation,
) error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	return s.removeNodeLocked(acc, nodeID, &want)
}

// Internal cleanup also supports nodes that have never been listed.
func (s *Service) removeNodeLocked(
	acc *Account,
	nodeID uint64,
	want *DeviceExpectation,
) error {
	node, err := s.resolveOwnedNode(acc, nodeID, "")
	if err != nil {
		// A04: Even if the node is already gone on retry, ensure any previously
		// persisted revocations are synced into the in-memory grant cache and policy.
		apiErrVal, ok := errors.AsType[*APIError](
			err,
		)
		if ok &&
			apiErrVal.Code == "NODE_NOT_FOUND" {
			syncErr := s.reloadActiveGrants()
			if syncErr == nil {
				s.backend.RefreshAssistPolicy()
			}
		}

		return err
	}

	if want != nil {
		err = s.checkBinding(acc, node, *want, true)
		if err != nil {
			return err
		}
	}

	now := s.now()

	err = s.db.Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&AssistGrant{}).
			Where("(helper_node_id = ? OR target_node_id = ?) AND revoked_at IS NULL", nodeID, nodeID).
			Update("revoked_at", now)
		if res.Error != nil {
			return fmt.Errorf("revoking device assist grants: %w", res.Error)
		}

		err := tx.Where("node_id = ?", nodeID).Delete(&AssistDevice{}).Error
		if err != nil {
			return fmt.Errorf("deleting device assist record: %w", err)
		}

		// Locate product device rows via active bindings first (A03).
		var activeBindings []DeviceNodeBinding

		err = tx.Where("node_id = ? AND revoked_at IS NULL", nodeID).
			Find(&activeBindings).Error
		if err != nil {
			return fmt.Errorf("loading active bindings for delete: %w", err)
		}

		prodIDs := make([]string, 0, len(activeBindings)+1)
		for _, b := range activeBindings {
			prodIDs = append(prodIDs, b.DeviceID)
		}

		err = tx.Model(&DeviceNodeBinding{}).
			Where("node_id = ? AND revoked_at IS NULL", nodeID).
			Update("revoked_at", now).Error
		if err != nil {
			return fmt.Errorf("revoking device node binding: %w", err)
		}

		if len(prodIDs) > 0 {
			err := tx.Model(&ProductDevice{}).
				Where("id IN ? AND account_id = ? AND removed_at IS NULL", prodIDs, acc.ID).
				Update("removed_at", now).Error
			if err != nil {
				return fmt.Errorf("marking bound product device removed: %w", err)
			}
		}

		// A03: Always persist a removed tombstone for unbound nodes so subsequent
		// ListDevices calls cannot create a brand-new Gen-1 binding while delete is retrying.
		fallbackID := fmt.Sprintf("dev_%d_%d", acc.ID, nodeID)

		var prod ProductDevice

		pErr := tx.First(&prod, "id = ?", fallbackID).Error
		if errors.Is(pErr, gorm.ErrRecordNotFound) {
			prod = ProductDevice{
				ID:          fallbackID,
				AccountID:   acc.ID,
				DisplayName: strings.TrimSpace(node.Hostname()),
				RemovedAt:   &now,
				CreatedAt:   now,
				UpdatedAt:   now,
			}

			err := tx.Create(&prod).Error
			if err != nil {
				return fmt.Errorf("creating removed tombstone: %w", err)
			}
		} else if pErr != nil {
			return fmt.Errorf("checking product device tombstone: %w", pErr)
		} else if prod.AccountID == acc.ID && prod.RemovedAt == nil {
			err := tx.Model(&ProductDevice{}).
				Where("id = ?", fallbackID).
				Update("removed_at", now).Error
			if err != nil {
				return fmt.Errorf("marking product device removed: %w", err)
			}
		}

		return nil
	})
	if err != nil {
		return err
	}

	// A04: Reload active grants BEFORE refreshing policy or deleting the backend node.
	// Never publish a stale grant snapshot or delete the node before cache reload succeeds.
	err = s.reloadActiveGrants()
	if err != nil {
		return fmt.Errorf("reloading active grants after delete: %w", err)
	}

	s.backend.RefreshAssistPolicy()

	err = s.backend.DeleteNode(node)
	if err != nil {
		return fmt.Errorf("deleting device: %w", err)
	}

	return nil
}

// --- Cross-User Remote Assistance ---

func isBindingKeyValid(storedKey, curKey string) bool {
	s := strings.TrimSpace(storedKey)
	c := strings.TrimSpace(curKey)

	return s != "" && c != "" && strings.EqualFold(s, c)
}

func (s *Service) GetAssistSelf(
	acc *Account,
	nodeID uint64,
	nodeKey string,
) (*AssistSelfResponse, error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	node, err := s.resolveOwnedNode(acc, nodeID, nodeKey)
	if err != nil {
		return nil, err
	}

	dev, plainCode, err := s.assistForActiveNode(acc.ID, uint64(node.ID()))
	if err != nil {
		return nil, err
	}

	grants, err := s.listGrantsForAccountNode(acc, uint64(node.ID()))
	if err != nil {
		return nil, err
	}

	return &AssistSelfResponse{
		Revision:      dev.Revision,
		NodeID:        dev.NodeID,
		PartnerID:     dev.PartnerID,
		AssistEnabled: dev.AssistEnabled,
		Code:          plainCode,
		IsCustomCode:  dev.IsCustomCode,
		ActiveGrants:  grants,
	}, nil
}

func (s *Service) requireActive(accountID uint, nodeID uint64) error {
	removing, err := s.isNodeRemoving(accountID, nodeID)
	if err != nil {
		return err
	}

	if removing {
		return apiErr(http.StatusConflict, "DEVICE_REMOVING", msgDeviceRemoving)
	}

	return nil
}

func (s *Service) isNodeRemoving(accountID uint, nodeID uint64) (bool, error) {
	if nodeID == 0 {
		return false, nil
	}

	if accountID > 0 {
		var count int64

		err := s.db.Model(&ProductDevice{}).
			Where("id = ? AND removed_at IS NOT NULL", fmt.Sprintf("dev_%d_%d", accountID, nodeID)).
			Count(&count).Error
		if err != nil {
			return false, err
		}

		if count > 0 {
			return true, nil
		}
	}

	return false, nil
}

func (s *Service) UpdateAssistConfig(
	acc *Account,
	req AssistConfigRequest,
) (*AssistSelfResponse, error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	node, err := s.resolveOwnedNode(acc, req.NodeID, req.NodeKey)
	if err != nil {
		return nil, err
	}

	dev, plainCode, err := s.assistForActiveNode(acc.ID, uint64(node.ID()))
	if err != nil {
		return nil, err
	}

	if req.ExpectedRevision != nil && *req.ExpectedRevision != dev.Revision {
		return nil, apiErr(http.StatusConflict, "ASSIST_CHANGED", msgSettingsChanged)
	}

	dev.Revision++

	needsPolicySync := false

	if req.AssistEnabled != nil {
		dev.AssistEnabled = *req.AssistEnabled
		if !dev.AssistEnabled {
			// G03: Always revoke active incoming grants and sync policy on disable,
			// including retries when AssistEnabled is already false.
			needsPolicySync = true
		}
	}

	if req.CustomCode != nil {
		custom := strings.TrimSpace(*req.CustomCode)
		if custom == "" {
			// Empty customCode reverts to random 6-digit code.
			newCode, err := randomDigits(randomCodeLength, false)
			if err != nil {
				return nil, err
			}

			err = s.setDeviceCode(dev, newCode, false)
			if err != nil {
				return nil, err
			}

			plainCode = newCode
		} else {
			if len(custom) < 6 || len(custom) > 16 ||
				strings.ContainsAny(custom, " \t\r\n") {
				return nil, apiErr(
					http.StatusBadRequest,
					"INVALID_CUSTOM_CODE",
					msgCodeRules,
				)
			}

			err := s.setDeviceCode(dev, custom, true)
			if err != nil {
				return nil, err
			}

			plainCode = custom
		}
	} else if req.RefreshCode {
		newCode, err := randomDigits(randomCodeLength, false)
		if err != nil {
			return nil, err
		}

		err = s.setDeviceCode(dev, newCode, false)
		if err != nil {
			return nil, err
		}

		plainCode = newCode
	}

	now := s.now()
	dev.UpdatedAt = now

	err = s.db.Transaction(func(tx *gorm.DB) error {
		if needsPolicySync {
			res := tx.Model(&AssistGrant{}).
				Where("target_node_id = ? AND revoked_at IS NULL AND expires_at > ?", dev.NodeID, now).
				Update("revoked_at", now)
			if res.Error != nil {
				return fmt.Errorf("revoking incoming assist grants: %w", res.Error)
			}
		}

		return tx.Save(dev).Error
	})
	if err != nil {
		return nil, err
	}

	if needsPolicySync {
		err := s.reloadActiveGrants()
		if err != nil {
			return nil, fmt.Errorf("reloading active grants after disable: %w", err)
		}

		s.backend.RefreshAssistPolicy()
	}

	grants, err := s.listGrantsForAccountNode(acc, dev.NodeID)
	if err != nil {
		return nil, err
	}

	return &AssistSelfResponse{
		Revision:      dev.Revision,
		NodeID:        dev.NodeID,
		PartnerID:     dev.PartnerID,
		AssistEnabled: dev.AssistEnabled,
		Code:          plainCode,
		IsCustomCode:  dev.IsCustomCode,
		ActiveGrants:  grants,
	}, nil
}

func assistCredentials(req AssistConnectRequest) (string, string, error) {
	partnerID := normalizePartnerID(req.PartnerID)
	if !partnerIDPattern.MatchString(partnerID) {
		return "", "", apiErr(
			http.StatusBadRequest,
			"INVALID_PARTNER_ID",
			msgPartnerIDRules,
		)
	}

	code := strings.TrimSpace(req.Code)
	if code == "" {
		return "", "", apiErr(http.StatusBadRequest, "EMPTY_CODE", msgCodeRequired)
	}

	return partnerID, code, nil
}

func (s *Service) ConnectAssist(
	acc *Account,
	req AssistConnectRequest,
) (*AssistConnectResponse, error) {
	helperNode, err := s.resolveOwnedNode(acc, req.HelperNodeID, req.HelperNodeKey)
	if err != nil {
		return nil, err
	}

	partnerID, code, err := assistCredentials(req)
	if err != nil {
		return nil, err
	}

	var targetDev AssistDevice

	err = s.db.Where("partner_id = ?", partnerID).
		First(&targetDev).
		Error
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}

		return nil, apiErr(http.StatusNotFound, "PARTNER_NOT_FOUND", msgPartnerMissing)
	}

	if targetDev.LockedUntil != nil && targetDev.LockedUntil.After(s.now()) {
		return nil, apiErr(http.StatusTooManyRequests, "CODE_LOCKED", msgLocked)
	}

	// Verify the expensive secret outside the write lock. Re-read all mutable
	// state after acquiring it, including the code hash and current ownership.
	verified := verifySecret(targetDev.CodeHash, code)
	original := targetDev

	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	helperNode, err = s.resolveOwnedNode(
		acc,
		uint64(helperNode.ID()),
		helperNode.NodeKey().String(),
	)
	if err != nil {
		return nil, err
	}

	err = s.requireActive(acc.ID, uint64(helperNode.ID()))
	if err != nil {
		return nil, err
	}

	targetDev = AssistDevice{}

	err = s.db.Where("node_id = ? AND partner_id = ?", original.NodeID, partnerID).
		First(&targetDev).
		Error
	if errors.Is(err, gorm.ErrRecordNotFound) ||
		(err == nil && targetDev.CodeHash != original.CodeHash) {
		return nil, apiErr(http.StatusConflict, "ASSIST_CHANGED", msgTargetChanged)
	}

	if err != nil {
		return nil, err
	}

	if targetDev.NodeID == uint64(helperNode.ID()) {
		return nil, apiErr(http.StatusBadRequest, "SELF_CONNECT", msgSelfConnect)
	}

	if !targetDev.AssistEnabled {
		return nil, apiErr(http.StatusForbidden, "ASSIST_DISABLED", msgAssistDisabled)
	}

	targetNode, ok := s.backend.GetNodeByID(types.NodeID(targetDev.NodeID))
	if !ok || !targetNode.Valid() {
		return nil, apiErr(http.StatusNotFound, "TARGET_OFFLINE", msgTargetMissing)
	}

	targetUID := uint(0)
	if uid, ok := targetNode.UserID().GetOk(); ok {
		targetUID = uid
	}

	if targetUID == 0 || targetNode.IsTagged() {
		return nil, bindingConflict()
	}

	var targetAcc Account

	err = s.db.Where("headscale_user_id = ?", targetUID).First(&targetAcc).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, bindingConflict()
	}

	if err != nil {
		return nil, err
	}

	err = s.requireActive(targetAcc.ID, uint64(targetNode.ID()))
	if err != nil {
		return nil, err
	}

	now := s.now()

	err = s.recordAssistAttempt(&targetDev, verified, now)
	if err != nil {
		return nil, err
	}

	expiresAt := now.Add(s.opts.AssistGrantTTL)

	// A retry must not extend the original expiry or reuse a different owner’s grant.
	var grant AssistGrant

	err = s.db.Where(
		"helper_user_id = ? AND target_user_id = ? AND helper_node_id = ? AND "+
			"target_node_id = ? AND revoked_at IS NULL AND expires_at > ?",
		acc.HeadscaleUserID,
		targetUID,
		uint64(helperNode.ID()),
		uint64(targetNode.ID()),
		now,
	).First(&grant).Error

	if errors.Is(err, gorm.ErrRecordNotFound) {
		grant = AssistGrant{
			HelperNodeID: uint64(helperNode.ID()),
			TargetNodeID: uint64(targetNode.ID()),
			HelperUserID: acc.HeadscaleUserID,
			TargetUserID: targetUID,
			ExpiresAt:    expiresAt,
		}

		err := s.db.Create(&grant).Error
		if err != nil {
			return nil, fmt.Errorf("creating assist grant: %w", err)
		}
	} else if err != nil {
		return nil, err
	}
	// G07: Reuse existing valid grant without silently extending ExpiresAt.

	err = s.reloadActiveGrants()
	if err != nil {
		return nil, err
	}

	s.backend.RefreshAssistPolicy()

	dnsName := s.nodeDNSName(targetNode)

	urls := make([]string, 0, 2)
	if dnsName != "" {
		urls = append(urls, "https://"+dnsName, "https://"+dnsName+":7443")
	}

	online := false
	if v, ok := targetNode.IsOnline().GetOk(); ok {
		online = v
	}

	return &AssistConnectResponse{
		GrantID:   grant.ID,
		ExpiresAt: grant.ExpiresAt,
		Target: AssistTargetInfo{
			NodeID:    uint64(targetNode.ID()),
			Name:      targetNode.Hostname(),
			GivenName: targetNode.GivenName(),
			DNSName:   dnsName,
			PartnerID: targetDev.PartnerID,
			Online:    online,
			URLs:      urls,
		},
	}, nil
}

// The lifecycle lock protects the counter and the grant decision together.
func (s *Service) recordAssistAttempt(
	targetDev *AssistDevice,
	verified bool,
	now time.Time,
) error {
	if targetDev.LockedUntil != nil && targetDev.LockedUntil.After(now) {
		return apiErr(
			http.StatusTooManyRequests,
			"CODE_LOCKED",
			msgLockedWait,
		)
	}

	if !verified {
		targetDev.FailedAttempts++
		if targetDev.FailedAttempts >= maxAssistFailures {
			lockUntil := now.Add(assistLockoutDuration)
			targetDev.LockedUntil = &lockUntil
			targetDev.FailedAttempts = 0
		}

		targetDev.UpdatedAt = now

		err := s.db.Save(targetDev).Error
		if err != nil {
			return err
		}

		return apiErr(http.StatusUnauthorized, "INVALID_CODE", msgWrongCode)
	}

	// Reset failure counter on valid code.
	if targetDev.FailedAttempts > 0 || targetDev.LockedUntil != nil {
		targetDev.FailedAttempts = 0
		targetDev.LockedUntil = nil
		targetDev.UpdatedAt = now

		err := s.db.Save(targetDev).Error
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) ListAssistGrants(
	acc *Account,
	nodeID uint64,
	nodeKey string,
) ([]AssistGrantInfo, error) {
	if nodeID > 0 || strings.TrimSpace(nodeKey) != "" {
		node, err := s.resolveOwnedNode(acc, nodeID, nodeKey)
		if err != nil {
			return nil, err
		}

		return s.listGrantsForAccountNode(acc, uint64(node.ID()))
	}

	return s.listGrantsForAccountNode(acc, 0)
}

func (s *Service) RevokeAssistGrant(acc *Account, grantID uint64) error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	var grant AssistGrant

	err := s.db.First(&grant, grantID).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return apiErr(http.StatusNotFound, "GRANT_NOT_FOUND", msgGrantGone)
		}

		return err
	}

	if grant.HelperUserID != acc.HeadscaleUserID &&
		grant.TargetUserID != acc.HeadscaleUserID {
		return apiErr(http.StatusForbidden, "FORBIDDEN", msgGrantForbidden)
	}

	if grant.RevokedAt != nil {
		// Idempotent retry: ensure in-memory grant cache and network policy are synced
		// even if a previous revoke persisted to DB before failing to refresh policy.
		err := s.reloadActiveGrants()
		if err != nil {
			return err
		}

		s.backend.RefreshAssistPolicy()

		return nil
	}

	now := s.now()

	grant.RevokedAt = &now

	err = s.db.Save(&grant).Error
	if err != nil {
		return err
	}

	err = s.reloadActiveGrants()
	if err != nil {
		return err
	}

	s.backend.RefreshAssistPolicy()

	return nil
}

// --- Internal Helpers ---

func (s *Service) resolveOwnedNode(
	acc *Account,
	nodeID uint64,
	nodeKey string,
) (types.NodeView, error) {
	nodes := s.backend.ListNodesByUser(types.UserID(acc.HeadscaleUserID))
	trimmedKey := strings.TrimSpace(nodeKey)

	for _, n := range nodes.All() {
		if n.IsTagged() || (nodeID > 0 && uint64(n.ID()) != nodeID) {
			continue
		}

		if nodeID > 0 && trimmedKey == "" {
			return n, nil
		}

		if trimmedKey != "" && strings.EqualFold(n.NodeKey().String(), trimmedKey) {
			return n, nil
		}
	}

	// If neither nodeID nor nodeKey was provided and the user has only 1 node,
	// avoid guessing across multiple nodes — return a clear error.
	return types.NodeView{}, apiErr(
		http.StatusNotFound,
		"NODE_NOT_FOUND",
		msgNodeMissing,
	)
}

// Caller holds lifecycle. Even reading self can allocate a code or replace a legacy row.
func (s *Service) assistForActiveNode(
	accountID uint,
	nodeID uint64,
) (*AssistDevice, string, error) {
	err := s.requireActive(accountID, nodeID)
	if err != nil {
		return nil, "", err
	}

	var dev AssistDevice

	err = s.db.Where("node_id = ?", nodeID).First(&dev).Error
	if err == nil {
		plain, decErr := s.codec.decryptCode(dev.CodeEncrypted)
		if decErr == nil && plain != "" {
			return &dev, plain, nil
		}

		// Secret rotated or legacy row: mint a fresh random code transparently.
		newCode, genErr := randomDigits(randomCodeLength, false)
		if genErr != nil {
			return nil, "", genErr
		}

		err := s.setDeviceCode(&dev, newCode, false)
		if err != nil {
			return nil, "", err
		}

		dev.UpdatedAt = s.now()

		err = s.db.Save(&dev).Error
		if err != nil {
			return nil, "", err
		}

		return &dev, newCode, nil
	}

	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, "", err
	}

	partnerID, err := s.allocateUniquePartnerID()
	if err != nil {
		return nil, "", err
	}

	code, err := randomDigits(randomCodeLength, false)
	if err != nil {
		return nil, "", err
	}

	dev = AssistDevice{
		NodeID:        nodeID,
		PartnerID:     partnerID,
		AssistEnabled: false,
		UpdatedAt:     s.now(),
	}

	err = s.setDeviceCode(&dev, code, false)
	if err != nil {
		return nil, "", err
	}

	err = s.db.Create(&dev).Error
	if err != nil {
		// Handle concurrent creation gracefully by re-reading.
		var existing AssistDevice

		rErr := s.db.Where("node_id = ?", nodeID).First(&existing).Error
		if rErr == nil {
			plain, _ := s.codec.decryptCode(existing.CodeEncrypted)

			return &existing, plain, nil
		}

		return nil, "", err
	}

	return &dev, code, nil
}

func (s *Service) setDeviceCode(dev *AssistDevice, plain string, isCustom bool) error {
	hash, err := hashSecret(plain)
	if err != nil {
		return err
	}

	enc, err := s.codec.encryptCode(plain)
	if err != nil {
		return err
	}

	dev.CodeHash = hash
	dev.CodeEncrypted = enc
	dev.IsCustomCode = isCustom
	dev.FailedAttempts = 0
	dev.LockedUntil = nil

	return nil
}

func (s *Service) allocateUniquePartnerID() (string, error) {
	for range maxPartnerIDCollisions {
		candidate, err := randomDigits(partnerIDLength, true)
		if err != nil {
			return "", err
		}

		var count int64

		err = s.db.Model(&AssistDevice{}).
			Where("partner_id = ?", candidate).
			Count(&count).
			Error
		if err != nil {
			return "", err
		}

		if count == 0 {
			return candidate, nil
		}
	}

	return "", errPartnerIDExhausted
}

func (s *Service) listGrantsForAccountNode(
	acc *Account,
	filterNodeID uint64,
) ([]AssistGrantInfo, error) {
	now := s.now()

	q := s.db.Where("revoked_at IS NULL AND expires_at > ?", now)
	if filterNodeID > 0 {
		q = q.Where(
			"(helper_node_id = ? OR target_node_id = ?)",
			filterNodeID,
			filterNodeID,
		)
	} else {
		q = q.Where(
			"(helper_user_id = ? OR target_user_id = ?)",
			acc.HeadscaleUserID,
			acc.HeadscaleUserID,
		)
	}

	var rows []AssistGrant

	err := q.Order("created_at DESC").Find(&rows).Error
	if err != nil {
		return nil, err
	}

	out := make([]AssistGrantInfo, 0, len(rows))
	for _, g := range rows {
		direction := "outgoing"
		peerNodeID := g.TargetNodeID

		if filterNodeID > 0 {
			if g.TargetNodeID == filterNodeID {
				direction = "incoming"
				peerNodeID = g.HelperNodeID
			}
		} else if g.TargetUserID == acc.HeadscaleUserID && g.HelperUserID != acc.HeadscaleUserID {
			direction = "incoming"
			peerNodeID = g.HelperNodeID
		}

		peerName := msgDevicePrefix + strconv.FormatUint(peerNodeID, 10)
		peerUsername := ""
		peerDNS := ""

		if peerNode, ok := s.backend.GetNodeByID(
			types.NodeID(peerNodeID),
		); ok &&
			peerNode.Valid() {
			peerName = peerNode.GivenName()
			if peerName == "" {
				peerName = peerNode.Hostname()
			}

			peerDNS = s.nodeDNSName(peerNode)
			if peerNode.User().Valid() {
				peerUsername = peerNode.User().Name()
			}
		}

		var peerAssist AssistDevice

		peerPartnerID := ""

		err := s.db.Where("node_id = ?", peerNodeID).First(&peerAssist).Error
		if err == nil {
			peerPartnerID = peerAssist.PartnerID
		}

		out = append(out, AssistGrantInfo{
			ID:            g.ID,
			Direction:     direction,
			HelperNodeID:  g.HelperNodeID,
			TargetNodeID:  g.TargetNodeID,
			PeerName:      peerName,
			PeerUsername:  peerUsername,
			PeerPartnerID: peerPartnerID,
			PeerDNSName:   peerDNS,
			ExpiresAt:     g.ExpiresAt,
			CreatedAt:     g.CreatedAt,
		})
	}

	return out, nil
}

func (s *Service) nodeDNSName(n types.NodeView) string {
	label := strings.TrimSpace(n.GivenName())
	if label == "" {
		label = strings.TrimSpace(n.Hostname())
	}

	base := strings.Trim(strings.TrimSpace(s.backend.BaseDomain()), ".")

	if label == "" {
		return ""
	}

	if base == "" {
		return label
	}

	return label + "." + base
}

func (s *Service) nodeToDeviceInfo(n types.NodeView, assist AssistDevice) DeviceInfo {
	online := false
	if v, ok := n.IsOnline().GetOk(); ok {
		online = v
	}

	var lastSeen *time.Time

	if ts, ok := n.LastSeen().GetOk(); ok && !ts.IsZero() {
		t := ts
		lastSeen = &t
	}

	var osName string
	if hi := n.Hostinfo(); hi.Valid() {
		osName = hi.OS()
	}

	exitNodeOption := false
	for _, r := range n.ApprovedRoutes().AsSlice() {
		if r.Bits() == 0 {
			exitNodeOption = true
			break
		}
	}

	return DeviceInfo{
		OS:             osName,
		ID:             uint64(n.ID()),
		Hostname:       n.Hostname(),
		GivenName:      n.GivenName(),
		DNSName:        s.nodeDNSName(n),
		NodeKey:        n.NodeKey().String(),
		Online:         online,
		ExitNodeOption: exitNodeOption,
		LastSeen:      lastSeen,
		PartnerID:     assist.PartnerID,
		AssistEnabled: assist.AssistEnabled,
	}
}

func normalizePartnerID(raw string) string {
	var sb strings.Builder
	sb.Grow(len(raw))

	for _, r := range raw {
		if r >= '0' && r <= '9' {
			sb.WriteRune(r)
		}
	}

	return sb.String()
}
