package model

import "time"

// SSOIdentity is a row of sso_users: the provider identity bound to a user.
type SSOIdentity struct {
	UserID    string
	Issuer    string
	Subject   string
	CreatedAt time.Time
}

// SSOAuth is a row of sso_auth: one login in flight. Hash fields hold
// SHA-256 hex digests, Sealed fields crypto.Seal output.
type SSOAuth struct {
	StateHash       string
	BindingHash     string
	NonceHash       string
	VerifierSealed  string
	ClientID        string
	RedirectURI     string
	ClientState     string
	ClientChallenge string
	CodeHash        *string
	Failed          bool
	CreatedAt       time.Time
	CallbackAt      *time.Time
	// Set at the callback once the provider authenticated the user.
	Issuer, Subject, Email, Name *string
	EmailVerified                *bool
	ProviderRefreshSealed        *string
	ProviderAccessSealed         *string
	ProviderAccessExpiresAt      *time.Time
}

// SSOSession is a row of sso_sessions: the provider tokens behind a device's
// SSO refresh token chain.
type SSOSession struct {
	DeviceID                string
	UserID                  string
	ProviderRefreshSealed   *string
	ProviderAccessSealed    *string
	ProviderAccessExpiresAt *time.Time
	UpdatedAt               time.Time
}
