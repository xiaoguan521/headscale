package syremote

import "time"

// Account maps a SyRemote application login to an isolated Headscale User.
type Account struct {
	ID              uint      `gorm:"primaryKey"                 json:"id"`
	Username        string    `gorm:"uniqueIndex;size:64;not null" json:"username"`
	DisplayName     string    `gorm:"size:128"                   json:"displayName"`
	PasswordHash    string    `gorm:"not null"                   json:"-"`
	HeadscaleUserID uint      `gorm:"uniqueIndex;not null"       json:"headscaleUserId"`
	Plan            string    `gorm:"size:32;not null;default:'free'" json:"plan"`
	IsAdmin         bool      `gorm:"not null;default:false"     json:"isAdmin"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

func (Account) TableName() string { return "syremote_accounts" }

// InviteCode optionally gates new account registrations.
type InviteCode struct {
	ID        uint       `gorm:"primaryKey"                   json:"id"`
	Code      string     `gorm:"uniqueIndex;size:64;not null" json:"code"`
	CreatedBy string     `gorm:"size:64"                      json:"createdBy"`
	MaxUses   int        `gorm:"not null;default:1"           json:"maxUses"`
	UsedCount int        `gorm:"not null;default:0"           json:"usedCount"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
}

func (InviteCode) TableName() string { return "syremote_invite_codes" }

// AssistDevice stores a node's stable 9-digit partner ID and verification code
// settings for cross-user remote assistance.
type AssistDevice struct {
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
	ID           uint64     `gorm:"primaryKey"       json:"id"`
	HelperNodeID uint64     `gorm:"index;not null"   json:"helperNodeId"`
	TargetNodeID uint64     `gorm:"index;not null"   json:"targetNodeId"`
	HelperUserID uint       `gorm:"index;not null"   json:"helperUserId"`
	TargetUserID uint       `gorm:"index;not null"   json:"targetUserId"`
	ExpiresAt    time.Time  `gorm:"index;not null"   json:"expiresAt"`
	RevokedAt    *time.Time `gorm:"index"            json:"revokedAt,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
}

func (AssistGrant) TableName() string { return "syremote_assist_grants" }
