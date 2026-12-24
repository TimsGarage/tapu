package oauth

import (
	"time"

	"github.com/google/uuid"
)

type AuthorizationCode struct {
	ID            uuid.UUID  `gorm:"type:uuid;primaryKey" json:"id"`
	CodeHash      []byte     `gorm:"type:bytea;not null;uniqueIndex" json:"-"`
	UserID        uuid.UUID  `gorm:"type:uuid;not null" json:"user_id"`
	OAuthClientID uuid.UUID  `gorm:"column:oauth_client_id;type:uuid;not null" json:"oauth_client_id"`
	ServiceID     uuid.UUID  `gorm:"type:uuid;not null" json:"service_id"`
	RedirectURI   string     `gorm:"not null" json:"redirect_uri"`
	Scope         string     `gorm:"not null" json:"scope"`
	Nonce         *string    `gorm:"type:text" json:"nonce,omitempty"`
	PKCEChallenge string     `gorm:"column:pkce_challenge;not null" json:"pkce_challenge"`
	PKCEMethod    string     `gorm:"column:pkce_method;not null" json:"pkce_method"`
	CreatedAt     time.Time  `gorm:"not null" json:"created_at"`
	ExpiresAt     time.Time  `gorm:"not null" json:"expires_at"`
	UsedAt        *time.Time `gorm:"type:timestamptz" json:"used_at,omitempty"`
}

func (AuthorizationCode) TableName() string {
	return "oauth_authorization_codes"
}

// RefreshToken is a rotated refresh token. The raw token is only ever held
// by the client; the server stores its SHA-256 hash. Rotation chains share a
// family_id so reuse of an already-rotated token can revoke the whole family.
type RefreshToken struct {
	ID            uuid.UUID  `gorm:"type:uuid;primaryKey" json:"id"`
	TokenHash     []byte     `gorm:"type:bytea;not null;uniqueIndex" json:"-"`
	FamilyID      uuid.UUID  `gorm:"type:uuid;not null" json:"family_id"`
	UserID        uuid.UUID  `gorm:"type:uuid;not null" json:"user_id"`
	OAuthClientID uuid.UUID  `gorm:"column:oauth_client_id;type:uuid;not null" json:"oauth_client_id"`
	ServiceID     uuid.UUID  `gorm:"type:uuid;not null" json:"service_id"`
	Scope         string     `gorm:"not null" json:"scope"`
	Nonce         *string    `gorm:"type:text" json:"nonce,omitempty"`
	CreatedAt     time.Time  `gorm:"not null" json:"created_at"`
	ExpiresAt     time.Time  `gorm:"not null" json:"expires_at"`
	RotatedAt     *time.Time `gorm:"type:timestamptz" json:"rotated_at,omitempty"`
	RevokedAt     *time.Time `gorm:"type:timestamptz" json:"revoked_at,omitempty"`
}

func (RefreshToken) TableName() string {
	return "oauth_refresh_tokens"
}
