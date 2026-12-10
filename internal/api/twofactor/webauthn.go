package twofactor

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/JanWelker/wardend/internal/config"
)

// browserExtensionOrigins are the official browser extensions, which may
// answer passkey assertions with their own origin (as upstream accepts).
var browserExtensionOrigins = []string{
	"chrome-extension://nngceckbapebfimnlniiiahkandclblb", // Chrome Web Store (Chromium browsers)
	"chrome-extension://hccnnhgbibccigepcmlgppchkpfdophk", // Chrome Web Store, beta
	"chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh", // Microsoft Edge Add-ons
	"chrome-extension://ccnckbpmaceehanjmeomladnmlffdjgn", // Opera add-ons
}

// newWebAuthn builds the relying parties: the RP ID is the host of the
// configured domain and the origin its scheme://host[:port]. Ceremony
// timeouts are enforced by this module with the injectable clock (signed
// token lifetimes and stored challenge ages), not by the library.
func newWebAuthn(cfg *config.Config) (twoFA, passkey *webauthn.WebAuthn, err error) {
	if cfg.DomainURL == nil {
		return nil, nil, errors.New("no domain")
	}
	base := webauthn.Config{
		RPID:          cfg.DomainURL.Hostname(),
		RPDisplayName: cfg.Domain,
		RPOrigins:     []string{cfg.DomainOrigin},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Timeout: time.Minute, TimeoutUVD: time.Minute},
			Registration: webauthn.TimeoutConfig{Timeout: time.Minute, TimeoutUVD: time.Minute},
		},
	}
	c2 := base
	if twoFA, err = webauthn.New(&c2); err != nil {
		return nil, nil, err
	}
	cp := base
	cp.RPOpaqueOrigins = browserExtensionOrigins
	if passkey, err = webauthn.New(&cp); err != nil {
		return nil, nil, err
	}
	return twoFA, passkey, nil
}

// waUser adapts a user and their credentials to webauthn.User. The user
// handle is the 16 bytes of the user's UUID, as upstream uses.
type waUser struct {
	id      []byte
	name    string
	display string
	creds   []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.id }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.display }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func userHandle(userID string) []byte {
	id, err := uuid.Parse(userID)
	if err != nil {
		return []byte(userID)
	}
	return id[:]
}

func userIDFromHandle(h []byte) (string, bool) {
	id, err := uuid.FromBytes(h)
	if err != nil {
		return "", false
	}
	return id.String(), true
}

// ---- client JSON ----
//
// The official clients serialise the browser's PublicKeyCredential their
// own way: "clientDataJson" instead of "clientDataJSON", "AttestationObject"
// in PascalCase, client extension results under "extensions", and byte
// fields in base64 that may be standard or URL-safe, padded or not. These
// helpers accept that shape and rebuild the spec structures, which the
// library then verifies. Client extension outputs are dropped: the server
// requests no extension (the clients add PRF themselves and its output is
// secret), like upstream.

// maxCredentialJSON bounds an attacker-supplied credential document.
const maxCredentialJSON = 64 << 10

type flexB64 []byte

func (b *flexB64) UnmarshalJSON(data []byte) error {
	if bytes.Equal(data, []byte("null")) {
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	v, err := decodeFlexB64(s)
	if err != nil {
		return err
	}
	*b = v
	return nil
}

func decodeFlexB64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	if strings.ContainsAny(s, "+/") {
		return base64.RawStdEncoding.DecodeString(s)
	}
	return base64.RawURLEncoding.DecodeString(s)
}

type clientCredential struct {
	ID       string  `json:"id"`
	RawID    flexB64 `json:"rawId"`
	Type     string  `json:"type"`
	Response struct {
		AttestationObject flexB64 `json:"attestationObject"`
		ClientDataJSON    flexB64 `json:"clientDataJSON"`
		AuthenticatorData flexB64 `json:"authenticatorData"`
		Signature         flexB64 `json:"signature"`
		UserHandle        flexB64 `json:"userHandle"`
	} `json:"response"`
}

var errBadCredentialJSON = errors.New("invalid credential")

func decodeClientCredential(raw []byte) (*clientCredential, error) {
	if len(raw) == 0 || len(raw) > maxCredentialJSON {
		return nil, errBadCredentialJSON
	}
	var c clientCredential
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errors.Join(errBadCredentialJSON, err)
	}
	if len(c.RawID) == 0 || len(c.RawID) > 1023 || len(c.Response.ClientDataJSON) == 0 {
		return nil, errBadCredentialJSON
	}
	if c.ID != "" {
		id, err := decodeFlexB64(c.ID)
		if err != nil || !bytes.Equal(id, c.RawID) {
			return nil, errBadCredentialJSON
		}
	}
	return &c, nil
}

func (c *clientCredential) publicKeyCredential() protocol.PublicKeyCredential {
	return protocol.PublicKeyCredential{
		Credential: protocol.Credential{ID: base64.RawURLEncoding.EncodeToString(c.RawID), Type: c.Type},
		RawID:      protocol.URLEncodedBase64(c.RawID),
	}
}

// parseAttestation parses a registration response in the client format.
func parseAttestation(raw []byte) (*protocol.ParsedCredentialCreationData, error) {
	c, err := decodeClientCredential(raw)
	if err != nil {
		return nil, err
	}
	if len(c.Response.AttestationObject) == 0 {
		return nil, errBadCredentialJSON
	}
	ccr := protocol.CredentialCreationResponse{
		PublicKeyCredential: c.publicKeyCredential(),
		AttestationResponse: protocol.AuthenticatorAttestationResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: protocol.URLEncodedBase64(c.Response.ClientDataJSON)},
			AttestationObject:     protocol.URLEncodedBase64(c.Response.AttestationObject),
		},
	}
	return ccr.Parse()
}

// parseAssertion parses an authentication response in the client format.
func parseAssertion(raw []byte) (*protocol.ParsedCredentialAssertionData, error) {
	c, err := decodeClientCredential(raw)
	if err != nil {
		return nil, err
	}
	if len(c.Response.AuthenticatorData) == 0 || len(c.Response.Signature) == 0 {
		return nil, errBadCredentialJSON
	}
	car := protocol.CredentialAssertionResponse{
		PublicKeyCredential: c.publicKeyCredential(),
		AssertionResponse: protocol.AuthenticatorAssertionResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: protocol.URLEncodedBase64(c.Response.ClientDataJSON)},
			AuthenticatorData:     protocol.URLEncodedBase64(c.Response.AuthenticatorData),
			Signature:             protocol.URLEncodedBase64(c.Response.Signature),
			UserHandle:            protocol.URLEncodedBase64(c.Response.UserHandle),
		},
	}
	return car.Parse()
}

// optionsJSON marshals library options to a generic map so fields can be
// adjusted before they go to the client.
func optionsJSON(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	err = json.Unmarshal(b, &m)
	return m, err
}
