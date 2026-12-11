package model

import "time"

// SSOIdentity is a row of sso_users: the provider identity bound to a user.
type SSOIdentity struct {
	UserID    string
	Issuer    string
	Subject   string
	CreatedAt time.Time
}

// SSOAuth is a row of sso_auth: a login the provider completed, waiting
// for the client to redeem wardend's one-time code. Hash fields hold SHA-256
// hex digests, Sealed fields crypto.Seal output.
type SSOAuth struct {
	StateHash               string
	CodeHash                string
	ClientID                string
	RedirectURI             string
	ClientState             string
	ClientChallenge         string
	Issuer, Subject, Email  string
	Name                    string
	EmailVerified           *bool
	ProviderRefreshSealed   *string
	ProviderAccessSealed    *string
	ProviderAccessExpiresAt *time.Time
	CreatedAt               time.Time
	RedeemedAt              *time.Time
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
