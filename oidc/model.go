package oidc

import "time"

// Session is what is kept about a single sign-on session, beside the webapp
// session it belongs to.
type Session struct {
	// SessionID is the webapp session's ID.
	SessionID string `gorm:"primaryKey;size:64"`

	Issuer string `gorm:"size:255;not null"`

	// ProviderSID is the provider's "sid" claim, when it sends one. It is
	// how a logout from the provider will name this session.
	ProviderSID string `gorm:"column:provider_sid;size:255;index"`

	Subject string `gorm:"size:255;not null;index"`

	// IDToken is sent back to the provider as the hint when signing out.
	IDToken string `gorm:"type:text"`

	ExpiresAt time.Time `gorm:"not null;index"`
}

// TableName names the table.
func (Session) TableName() string { return "oidc_sessions" }
