package twofactor

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: the YubiCloud validation protocol 2.0 mandates HMAC-SHA1 signatures
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// YubiKey OTP (provider 3), ported from vaultwarden's yubikey.rs. OTPs are
// checked against YubiCloud (or a compatible validation server the operator
// names) with the validation protocol 2.0, implemented here with the
// standard library: the request is signed with the API key, and the answer is
// only trusted when its signature checks out and it echoes our OTP and nonce.
//
// Deviations from upstream:
//   - A 12-character entry (a key id without an OTP) is only accepted when
//     that key is already registered; a new key must always be proven with an
//     OTP the validation server accepts.
//   - The validation server is operator-configured only (never from a
//     request), so it is not behind the SSRF dial guard: operators may run a
//     self-hosted validation server on a private network. The client still
//     uses no proxy from the environment, no redirects, TLS verification,
//     short timeouts and a response size cap.

const (
	yubicoDefaultServer = "https://api.yubico.com/wsapi/2.0/verify"
	yubiKeyIDLen        = 12 // the public id clients register: the OTP's first 12 characters
	yubiOTPMin          = 32 // the encrypted part alone
	yubiOTPMax          = 48 // a 16-character public id plus the encrypted part
	yubiMaxKeys         = 5
	yubicoNonceLen      = 32
	yubicoMaxResponse   = 4 << 10
	yubicoTimeout       = 10 * time.Second
)

// yubicoTestRoots replaces the system roots for the validation server's TLS
// certificate. Only _test.go files assign it (see export_test.go); it is not
// reachable from configuration or the environment.
var yubicoTestRoots *x509.CertPool

// yubico is a configured validation client; nil when YubiKey OTP is off.
type yubico struct {
	clientID string
	key      []byte
	server   string // https URL of the verify endpoint
	hc       *http.Client
}

// newYubico reads the YubiKey OTP settings. Both credentials or neither
// must be set; a partial or invalid configuration stops startup.
func newYubico(cfg *config.Config) (*yubico, error) {
	r := config.NewReader(cfg.Lookup)
	id := r.String("WARDEND_YUBICO_CLIENT_ID", "")
	secret := r.Secret("WARDEND_YUBICO_SECRET_KEY")
	server := r.String("WARDEND_YUBICO_SERVER", yubicoDefaultServer)
	if err := r.Err(); err != nil {
		return nil, err
	}
	if id == "" && secret == "" {
		return nil, nil
	}
	if id == "" || secret == "" {
		return nil, errors.New("WARDEND_YUBICO_CLIENT_ID and WARDEND_YUBICO_SECRET_KEY must be set together")
	}
	if n, err := strconv.ParseUint(id, 10, 32); err != nil || n == 0 {
		return nil, errors.New("WARDEND_YUBICO_CLIENT_ID: must be the numeric client id")
	}
	key, err := base64.StdEncoding.DecodeString(secret)
	if err != nil || len(key) < 16 || len(key) > 64 {
		return nil, errors.New("WARDEND_YUBICO_SECRET_KEY: must be the base64 API key")
	}
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Opaque != "" {
		return nil, errors.New("WARDEND_YUBICO_SERVER: must be an https URL without credentials, query or fragment")
	}
	return &yubico{clientID: id, key: key, server: u.String(), hc: newYubicoClient()}, nil
}

func newYubicoClient() *http.Client {
	tr := &http.Transport{
		Proxy:                  httpx.ProxyFromEnv().For, // operator-configured host: see httpx.Proxy
		DialContext:            (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: yubicoTestRoots},
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxIdleConns:           4,
		MaxIdleConnsPerHost:    4,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		ForceAttemptHTTP2:      true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   yubicoTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ---- OTP format ----

var modhexOTP = regexp.MustCompile(`^[cbdefghijklnrtuv]{32,48}$`)

// validOTP reports whether otp is a well-formed modhex OTP.
func validOTP(otp string) bool {
	return len(otp) >= yubiOTPMin && len(otp) <= yubiOTPMax && modhexOTP.MatchString(otp)
}

// otpKeyID returns the key id of an OTP: its first 12 characters. An OTP
// whose public id is shorter than 12 characters has no usable key id.
func otpKeyID(otp string) (string, bool) {
	if !validOTP(otp) || len(otp)-yubiOTPMin < yubiKeyIDLen {
		return "", false
	}
	return otp[:yubiKeyIDLen], true
}

var modhexKeyID = regexp.MustCompile(`^[cbdefghijklnrtuv]{12}$`)

func validKeyID(id string) bool { return modhexKeyID.MatchString(id) }

// ---- validation protocol 2.0 ----

var errYubicoResponse = errors.New("yubico: untrusted or unexpected response")

// yubicoSign returns the base64 HMAC-SHA1 over the parameters sorted by
// key and joined as key=value&... (values as sent, not URL-encoded).
func yubicoSign(key []byte, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		if k != "h" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(params[k])
	}
	m := hmac.New(sha1.New, key)
	m.Write([]byte(b.String()))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

var yubicoKey = regexp.MustCompile(`^[a-z_]{1,32}$`)

// parseYubicoResponse parses the key=value lines of a verify answer. It is
// strict: no duplicate keys, bounded size and line count, no empty keys.
func parseYubicoResponse(body string) (map[string]string, error) {
	if len(body) > yubicoMaxResponse {
		return nil, errYubicoResponse
	}
	out := map[string]string{}
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !yubicoKey.MatchString(k) || len(out) >= 32 {
			return nil, errYubicoResponse
		}
		if _, dup := out[k]; dup {
			return nil, errYubicoResponse
		}
		out[k] = v
	}
	return out, nil
}

// checkYubicoResponse verifies the signature (constant time) and that the
// answer is for our OTP and nonce. It returns the status.
func checkYubicoResponse(key []byte, resp map[string]string, otp, nonce string) (string, error) {
	got, err := base64.StdEncoding.DecodeString(resp["h"])
	if err != nil || len(got) != sha1.Size {
		return "", fmt.Errorf("%w: signature missing", errYubicoResponse)
	}
	want, _ := base64.StdEncoding.DecodeString(yubicoSign(key, resp))
	if !hmac.Equal(got, want) {
		return "", fmt.Errorf("%w: bad signature", errYubicoResponse)
	}
	status := resp["status"]
	if status == "" {
		return "", fmt.Errorf("%w: no status", errYubicoResponse)
	}
	// Every signed answer about an OTP echoes it and our nonce; an answer
	// for another request (a replayed or mixed-up response) is refused.
	if !crypto.ConstantTimeEqual(resp["otp"], otp) || !crypto.ConstantTimeEqual(resp["nonce"], nonce) {
		return "", fmt.Errorf("%w: otp or nonce mismatch (status %s)", errYubicoResponse, status)
	}
	return status, nil
}

// verify checks an OTP with the validation server. It returns true for
// status OK, false (and no error) when the server rejected the OTP itself
// (BAD_OTP, REPLAYED_OTP), and an error for anything else: transport
// failures, unsigned or mismatched answers, and server-side errors.
func (y *yubico) verify(ctx context.Context, otp string) (bool, error) {
	if !validOTP(otp) {
		return false, nil
	}
	nonce := crypto.RandomAlnum(yubicoNonceLen)
	params := map[string]string{"id": y.clientID, "otp": otp, "nonce": nonce}
	q := "id=" + url.QueryEscape(y.clientID) + "&nonce=" + nonce + "&otp=" + otp +
		"&h=" + url.QueryEscape(yubicoSign(y.key, params))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, y.server+"?"+q, http.NoBody)
	if err != nil {
		return false, fmt.Errorf("yubico request: %w", err)
	}
	req.Header.Set("User-Agent", "wardend")
	resp, err := y.hc.Do(req) //nolint:gosec // G704: the URL is the operator-configured validation server, never request data
	if err != nil {
		return false, fmt.Errorf("yubico request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("yubico: http status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, yubicoMaxResponse+1))
	if err != nil {
		return false, fmt.Errorf("yubico read: %w", err)
	}
	fields, err := parseYubicoResponse(string(body))
	if err != nil {
		return false, err
	}
	status, err := checkYubicoResponse(y.key, fields, otp, nonce)
	if err != nil {
		return false, err
	}
	switch status {
	case "OK":
		return true, nil
	case "BAD_OTP", "REPLAYED_OTP":
		return false, nil
	}
	return false, fmt.Errorf("yubico: status %s", status)
}

// ---- stored data and handlers ----

// yubiKeyData is twofactor.data of provider 3 (same shape as upstream).
type yubiKeyData struct {
	Keys []string `json:"keys"`
	NFC  bool     `json:"nfc"`
}

func parseYubiKeyData(s string) (yubiKeyData, error) {
	var yd yubiKeyData
	err := json.Unmarshal([]byte(s), &yd)
	return yd, err
}

func (yd yubiKeyData) json() string {
	b, _ := json.Marshal(yd)
	return string(b)
}

// binding ties a userVerificationToken to the registered keys.
func (yd yubiKeyData) binding() string { return strings.Join(yd.Keys, ",") }

// hasKey compares id with every registered key in constant time.
func (yd yubiKeyData) hasKey(id string) bool {
	found := false
	for _, k := range yd.Keys {
		if crypto.ConstantTimeEqual(k, id) {
			found = true
		}
	}
	return found
}

func yubiKeyBody(enabled bool, yd yubiKeyData, object string) map[string]any {
	details := map[string]any{"enabled": enabled, "nfc": yd.NFC}
	for i := range yubiMaxKeys {
		var v *string
		if i < len(yd.Keys) {
			v = &yd.Keys[i]
		}
		details["key"+itoa(i+1)] = v
	}
	// Current clients read the nested object; the flat copy is for older ones.
	body := map[string]any{"yubiKey": details, "object": object}
	for k, v := range details {
		body[k] = v
	}
	return body
}

func (h *handler) requireYubico() error {
	if h.yubi == nil {
		return httpx.BadRequest("YubiKey OTP is not configured on this server.")
	}
	return nil
}

// loadYubiKey returns the user's stored keys (empty when none).
func (h *handler) loadYubiKey(ctx context.Context, userID string) (yubiKeyData, bool, error) {
	tf, err := h.d.Store.GetTwoFactor(ctx, userID, TypeYubiKey)
	if errors.Is(err, store.ErrNotFound) {
		return yubiKeyData{}, false, nil
	}
	if err != nil {
		return yubiKeyData{}, false, err
	}
	yd, err := parseYubiKeyData(tf.Data)
	if err != nil {
		return yubiKeyData{}, false, fmt.Errorf("parse yubikey data: %w", err)
	}
	return yd, tf.Enabled && len(yd.Keys) > 0, nil
}

func (h *handler) getYubiKey(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	if err := h.requireYubico(); err != nil {
		return err
	}
	var sd secretData
	if err := h.decode(w, r, &sd); err != nil {
		return err
	}
	if err := h.verifySecret(ctx, u, sd); err != nil {
		return err
	}
	yd, enabled, err := h.loadYubiKey(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	tok, err := h.verifyToken(u, TypeYubiKey, enabled, yd.binding())
	if err != nil {
		return httpx.Internal(err)
	}
	body := yubiKeyBody(enabled, yd, "twoFactorYubiKey")
	body["userVerificationToken"] = tok
	return httpx.JSON(w, body)
}

func (h *handler) activateYubiKey(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		Key1, Key2, Key3, Key4, Key5 *string
		NFC                          bool   `json:"nfc"`
		UserVerificationToken        string `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	c, err := h.checkVerifyToken(u, req.UserVerificationToken, TypeYubiKey)
	if err != nil {
		return err
	}
	if err := h.requireYubico(); err != nil {
		return err
	}
	old, _, err := h.loadYubiKey(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	// The token was issued for the keys stored then; a concurrent change
	// voids it.
	if !crypto.ConstantTimeEqual(c.Binding, old.binding()) {
		return httpx.BadRequest(msgVerifyFailed)
	}
	var entries []string
	for _, k := range []*string{req.Key1, req.Key2, req.Key3, req.Key4, req.Key5} {
		if k != nil && strings.TrimSpace(*k) != "" {
			entries = append(entries, strings.TrimSpace(*k))
		}
	}
	if len(entries) == 0 {
		// Saving no keys would lock the user out; disabling is a separate call.
		return httpx.BadRequest("A key is required.")
	}
	limKey := "2fa:" + u.ID
	var ids []string
	for i, e := range entries {
		name := "Key" + itoa(i+1)
		var id string
		if len(e) == yubiKeyIDLen {
			// An already registered key, sent back unchanged.
			if !validKeyID(e) || !old.hasKey(e) {
				return httpx.BadRequest(name + " is invalid.")
			}
			id = e
		} else {
			kid, ok := otpKeyID(e)
			if !ok {
				return httpx.BadRequest(name + " is invalid.")
			}
			// Every OTP is charged before it is verified and given back
			// when it was right (or could not be judged).
			if !h.d.Limits.TwoFactor.Allow(limKey) {
				return httpx.TooManyRequests()
			}
			valid, err := h.yubi.verify(ctx, e)
			if err != nil {
				h.d.Limits.TwoFactor.Refund(limKey)
				h.d.Log.Error("yubikey OTP verification failed", "err", err)
				return httpx.BadRequest(name + " could not be verified.")
			}
			if !valid {
				return httpx.BadRequest(name + " is invalid.")
			}
			h.d.Limits.TwoFactor.Refund(limKey)
			id = kid
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	yd := yubiKeyData{Keys: ids, NFC: req.NFC}
	err = h.d.Store.UpsertTwoFactor(ctx, &model.TwoFactor{ID: crypto.NewUUID(), UserID: u.ID, Type: TypeYubiKey,
		Enabled: true, Data: yd.json()})
	if err != nil {
		return httpx.Internal(err)
	}
	h.logEvent(ctx, eventUserUpdated2fa, u, deviceType(ctx))
	h.notifyAdded(ctx, u)
	return httpx.JSON(w, yubiKeyBody(true, yd, "twoFactorYubiKeyUpdate"))
}

func (h *handler) deleteYubiKey(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		UserVerificationToken string `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	c, err := h.checkVerifyToken(u, req.UserVerificationToken, TypeYubiKey)
	if err != nil {
		return err
	}
	yd, _, err := h.loadYubiKey(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	if !crypto.ConstantTimeEqual(c.Binding, yd.binding()) {
		return httpx.BadRequest(msgVerifyFailed)
	}
	deleted, err := h.d.Store.DeleteTwoFactor(ctx, u.ID, TypeYubiKey)
	if err != nil {
		return httpx.Internal(err)
	}
	if deleted {
		h.logEvent(ctx, eventUserDisabled2fa, u, deviceType(ctx))
	}
	if err := h.afterRemoval(ctx, u, deleted); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

// verifyYubiKeyLogin checks a login OTP: well-formed, from a registered key,
// and accepted by the validation server.
func (h *handler) verifyYubiKeyLogin(ctx context.Context, tf *model.TwoFactor, otp string) (bool, error) {
	yd, err := parseYubiKeyData(tf.Data)
	if err != nil {
		return false, fmt.Errorf("parse yubikey data: %w", err)
	}
	otp = strings.TrimSpace(otp)
	id, ok := otpKeyID(otp)
	if !ok || !yd.hasKey(id) {
		return false, nil
	}
	return h.yubi.verify(ctx, otp)
}

// yubiKeyPrompt is the provider data of the "Two factor required." answer.
func (h *handler) yubiKeyPrompt(ctx context.Context, userID string) (map[string]any, error) {
	yd, _, err := h.loadYubiKey(ctx, userID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Nfc": yd.NFC}, nil
}
