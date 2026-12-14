package config

import (
	"strings"
	"testing"
	"time"
)

func ssoEnv(kv ...string) LookupFunc {
	return env(append([]string{"WARDEND_SSO_ENABLED", "true", "WARDEND_SSO_AUTHORITY", "https://idp.example.com/application/o/wardend/",
		"WARDEND_SSO_CLIENT_ID", "wardend", "WARDEND_SSO_CLIENT_SECRET", "s3cret"}, kv...)...)
}

func TestSSODefaults(t *testing.T) {
	c, err := Load(env())
	if err != nil {
		t.Fatal(err)
	}
	s := c.SSO
	if s.Enabled || s.Only || !s.SignupsAllowed || s.SignupsMatchEmail || s.AllowUnknownEmailVerification || !s.PKCE ||
		s.AuthOnlyNotSession || s.HMACIDTokens || strings.Join(s.Scopes, " ") != "email profile" {
		t.Fatalf("defaults: %+v", s)
	}
	c, err = Load(ssoEnv("WARDEND_SSO_SCOPES", "openid email email profile offline_access groups"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.SSO.Scopes, " "); got != "email profile offline_access groups" {
		t.Fatalf("scopes %q", got)
	}
	if c.SSOCallbackURL() != "https://vault.example.com/identity/connect/oidc-signin" || c.SSOOnly() {
		t.Fatal(c.SSOCallbackURL())
	}
}

func TestSSORejects(t *testing.T) {
	tests := []struct {
		name string
		env  LookupFunc
		want string
	}{
		{"only without enabled", env("WARDEND_SSO_ONLY", "true"), "requires WARDEND_SSO_ENABLED"},
		{"enabled without authority", env("WARDEND_SSO_ENABLED", "true", "WARDEND_SSO_CLIENT_ID", "x", "WARDEND_SSO_CLIENT_SECRET", "y"), "requires WARDEND_SSO_AUTHORITY"},
		{"enabled without secret", env("WARDEND_SSO_ENABLED", "true", "WARDEND_SSO_CLIENT_ID", "x", "WARDEND_SSO_AUTHORITY", "https://idp.example.com"), "CLIENT_SECRET"},
		{"http authority", ssoEnv("WARDEND_SSO_AUTHORITY", "http://idp.example.com/"), "http is only allowed for localhost"},
		{"authority with query", ssoEnv("WARDEND_SSO_AUTHORITY", "https://idp.example.com/?x=1"), "without credentials"},
		{"authority with credentials", ssoEnv("WARDEND_SSO_AUTHORITY", "https://a:b@idp.example.com/"), "without credentials"},
		{"authority not a URL", ssoEnv("WARDEND_SSO_AUTHORITY", "idp.example.com"), "WARDEND_SSO_AUTHORITY"},
		{"bad scope", ssoEnv("WARDEND_SSO_SCOPES", "email pro\"file"), "invalid scope"},
		{"reserved extra param", ssoEnv("WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", "prompt=login&redirect_uri=https://evil.example.com"), "cannot be overridden"},
		{"nonce extra param", ssoEnv("WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", "nonce=1"), "cannot be overridden"},
		{"bad audience regex", ssoEnv("WARDEND_SSO_AUDIENCE_TRUSTED", "("), "invalid regular expression"},
		{"policy not json", ssoEnv("WARDEND_SSO_MASTER_PASSWORD_POLICY", "minLength=12"), "WARDEND_SSO_MASTER_PASSWORD_POLICY"},
		{"policy unknown key", ssoEnv("WARDEND_SSO_MASTER_PASSWORD_POLICY", `{"minLenght":12}`), "WARDEND_SSO_MASTER_PASSWORD_POLICY"},
		{"policy wrong type", ssoEnv("WARDEND_SSO_MASTER_PASSWORD_POLICY", `{"minLength":"12"}`), "WARDEND_SSO_MASTER_PASSWORD_POLICY"},
		{"cache too short", ssoEnv("WARDEND_SSO_CLIENT_CACHE_EXPIRATION", "1s"), "must be between"},
		{"bad bool", ssoEnv("WARDEND_SSO_PKCE", "maybe"), "invalid boolean"},
		{"endpoint host with scheme", ssoEnv("WARDEND_SSO_ENDPOINT_HOSTS", "https://oauth2.googleapis.com"), "WARDEND_SSO_ENDPOINT_HOSTS"},
		{"endpoint host with path", ssoEnv("WARDEND_SSO_ENDPOINT_HOSTS", "www.googleapis.com/oauth2"), "WARDEND_SSO_ENDPOINT_HOSTS"},
		{"endpoint host wildcard", ssoEnv("WARDEND_SSO_ENDPOINT_HOSTS", "*.googleapis.com"), "WARDEND_SSO_ENDPOINT_HOSTS"},
		{"endpoint host bad port", ssoEnv("WARDEND_SSO_ENDPOINT_HOSTS", "idp.example.com:0"), "WARDEND_SSO_ENDPOINT_HOSTS"},
		{"max age not a duration", ssoEnv("WARDEND_SSO_MAX_AGE", "3600"), "WARDEND_SSO_MAX_AGE"},
		{"max age negative", ssoEnv("WARDEND_SSO_MAX_AGE", "-1h"), "must be between"},
		{"max age fraction of a second", ssoEnv("WARDEND_SSO_MAX_AGE", "1500ms"), "whole number of seconds"},
		{"max age too long", ssoEnv("WARDEND_SSO_MAX_AGE", "9000h"), "must be between"},
		{"max age twice", ssoEnv("WARDEND_SSO_MAX_AGE", "1h", "WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", "max_age=60"), "max_age is set by WARDEND_SSO_MAX_AGE"},
		{"acr values twice", ssoEnv("WARDEND_SSO_ACR_VALUES", "mfa", "WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", "acr_values=mfa"), "acr_values is set by WARDEND_SSO_ACR_VALUES"},
		{"acr value with a quote", ssoEnv("WARDEND_SSO_ACR_VALUES", `m"fa`), "WARDEND_SSO_ACR_VALUES"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(tt.env)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %v, want %q", err, tt.want)
			}
		})
	}
}

func TestSSOAccepts(t *testing.T) {
	c, err := Load(ssoEnv("WARDEND_SSO_ONLY", "true", "WARDEND_SSO_AUTHORITY", "http://127.0.0.1:9000/app/",
		"WARDEND_SSO_AUDIENCE_TRUSTED", `api-\d+`, "WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", "prompt=login&acr_values=mfa",
		"WARDEND_SSO_MASTER_PASSWORD_POLICY", `{"minComplexity":3,"minLength":12,"requireUpper":true,"enforceOnLogin":false}`,
		"WARDEND_SSO_ENDPOINT_HOSTS", "OAuth2.googleapis.com, www.googleapis.com:443,keys.example.com:8443"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.SSO.EndpointHosts, " "); got != "oauth2.googleapis.com:443 www.googleapis.com:443 keys.example.com:8443" {
		t.Fatalf("endpoint hosts %q", got)
	}
	if !c.SSOOnly() || !c.SSO.AudienceTrusted.MatchString("api-12") || c.SSO.AudienceTrusted.MatchString("xapi-12") ||
		c.SSO.AuthorizeExtraParams.Get("prompt") != "login" || c.SSO.MasterPasswordPolicy["minLength"] == nil {
		t.Fatalf("%+v", c.SSO)
	}
}

func TestSSOAuthContextSettings(t *testing.T) {
	c, err := Load(ssoEnv())
	if err != nil {
		t.Fatal(err)
	}
	if c.SSO.MaxAgeSet || c.SSO.ACRValues != nil {
		t.Fatalf("unset: %+v", c.SSO)
	}
	c, err = Load(ssoEnv("WARDEND_SSO_MAX_AGE", "0s", "WARDEND_SSO_ACR_VALUES", "urn:example:mfa, phr phr,"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.SSO.MaxAgeSet || c.SSO.MaxAge != 0 || strings.Join(c.SSO.ACRValues, " ") != "urn:example:mfa phr" {
		t.Fatalf("set: %+v", c.SSO)
	}
	// Without the explicit settings the extra parameters may still carry
	// them (passed through unchecked, as before).
	c, err = Load(ssoEnv("WARDEND_SSO_MAX_AGE", "12h", "WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", "acr_values=mfa"))
	if err != nil {
		t.Fatal(err)
	}
	if c.SSO.MaxAge != 12*time.Hour || c.SSO.AuthorizeExtraParams.Get("acr_values") != "mfa" {
		t.Fatalf("mixed: %+v", c.SSO)
	}
}

func FuzzMasterPasswordPolicy(f *testing.F) {
	f.Add(`{"minLength":12}`)
	f.Add(`{"requireUpper":true,"minComplexity":4}`)
	f.Add(`[]`)
	f.Fuzz(func(t *testing.T, s string) {
		p, err := parseMasterPasswordPolicy(s)
		if err != nil {
			return
		}
		for k := range p {
			if _, ok := mpPolicyKeys[k]; !ok {
				t.Fatalf("unknown key %q accepted", k)
			}
		}
	})
}
