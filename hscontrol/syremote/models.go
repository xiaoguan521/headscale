package syremote

import "time"

// Account maps a SyRemote application login to an isolated Headscale User.
type Account struct {
	ID                 uint      `gorm:"primaryKey"                      json:"id"`
	Username           string    `gorm:"uniqueIndex;size:64;not null"    json:"username"`
	DisplayName        string    `gorm:"size:128"                        json:"displayName"`
	PasswordHash       string    `gorm:"not null"                        json:"-"`
	HeadscaleUserID    uint      `gorm:"uniqueIndex;not null"            json:"headscaleUserId"`
	Plan               string    `gorm:"size:32;not null;default:'free'" json:"plan"`
	IsAdmin            bool      `gorm:"not null;default:false"          json:"isAdmin"`
	MustChangePassword bool      `gorm:"not null;default:false"          json:"mustChangePassword"`
	TokenVersion       uint      `gorm:"not null;default:0"              json:"-"`
	CreatedAt          time.Time `json:"createdAt"`
	UpdatedAt          time.Time `json:"updatedAt"`
}

func (Account) TableName() string { return "syremote_accounts" }

// InviteCode optionally gates new account registrations.
type InviteCode struct {
	ID        uint       `gorm:"primaryKey"                   json:"id"`
	Code      string     `gorm:"uniqueIndex;size:64;not null" json:"code"`
	CreatedBy string     `gorm:"size:64"                      json:"createdBy"`
	MaxUses   int        `gorm:"not null;default:1"           json:"maxUses"`
	UsedCount int        `gorm:"not null;default:0"           json:"usedCount"`
	Plan      string     `gorm:"size:32;not null;default:'free'" json:"plan"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
}

func (InviteCode) TableName() string { return "syremote_invite_codes" }

// AssistDevice stores a node's stable 9-digit partner ID and verification code
// settings for cross-user remote assistance.
type AssistDevice struct {
	Revision       uint64     `gorm:"not null;default:1"             json:"revision"`
	NodeID         uint64     `gorm:"primaryKey;autoIncrement:false" json:"nodeId"`
	PartnerID      string     `gorm:"uniqueIndex;size:16;not null"   json:"partnerId"`
	AssistEnabled  bool       `gorm:"not null;default:false"         json:"assistEnabled"`
	CodeHash       string     `gorm:"not null"                       json:"-"`
	CodeEncrypted  string     `gorm:"not null"                       json:"-"`
	IsCustomCode   bool       `gorm:"not null;default:false"         json:"isCustomCode"`
	FailedAttempts int        `gorm:"not null;default:0"             json:"-"`
	LockedUntil    *time.Time `json:"-"`
	UpdatedAt      time.Time  `json:"updatedAt"`
}

func (AssistDevice) TableName() string { return "syremote_assist_devices" }

// AssistGrant represents a temporary, node-to-node cross-user connectivity
// grant bridged dynamically in Headscale's policy overlay.
type AssistGrant struct {
	ID           uint64     `gorm:"primaryKey"     json:"id"`
	HelperNodeID uint64     `gorm:"index;not null" json:"helperNodeId"`
	TargetNodeID uint64     `gorm:"index;not null" json:"targetNodeId"`
	HelperUserID uint       `gorm:"index;not null" json:"helperUserId"`
	TargetUserID uint       `gorm:"index;not null" json:"targetUserId"`
	ExpiresAt    time.Time  `gorm:"index;not null" json:"expiresAt"`
	RevokedAt    *time.Time `gorm:"index"          json:"revokedAt,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
}

func (AssistGrant) TableName() string { return "syremote_assist_grants" }

// ProductDevice represents a stable SyRemote product device owned by an Account,
// decoupled from transient Headscale network node registrations (L3/R09).
type ProductDevice struct {
	ID          string     `gorm:"primaryKey;size:64" json:"deviceId"`
	AccountID   uint       `gorm:"index;not null"     json:"accountId"`
	DisplayName string     `gorm:"size:128"           json:"displayName"`
	PartnerID   string     `gorm:"index;size:16"      json:"partnerId,omitempty"`
	RemovedAt   *time.Time `gorm:"index"              json:"removedAt,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	UpdatedAt   time.Time  `json:"updatedAt"`
}

func (ProductDevice) TableName() string { return "syremote_product_devices" }

// DeviceNodeBinding associates a ProductDevice with a Headscale network Node
// using an explicit binding generation so re-enrollment and rebinding never
// silently inherit stale grants or merge ambiguous devices (L3/L4/R09).
type DeviceNodeBinding struct {
	ID         uint64     `gorm:"primaryKey"             json:"id"`
	DeviceID   string     `gorm:"index;size:64;not null" json:"deviceId"`
	NodeID     uint64     `gorm:"index;not null"         json:"nodeId"`
	NodeKey    string     `gorm:"size:128"               json:"nodeKey,omitempty"`
	Generation uint64     `gorm:"not null;default:1"     json:"generation"`
	BoundAt    time.Time  `gorm:"not null"               json:"boundAt"`
	RevokedAt  *time.Time `gorm:"index"                  json:"revokedAt,omitempty"`
}

func (DeviceNodeBinding) TableName() string { return "syremote_device_bindings" }
