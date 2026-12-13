package twofactor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Duo two-factor (provider 2) with the Duo Universal Prompt (OIDC), ported
// from vaultwarden's duo_oidc.rs and the setup endpoints of duo.rs.
//
// The login prompt carries an AuthUrl: a signed (HS512, client secret)
// authorization request to Duo with a random state and nonce. The client
// opens it, Duo sends the browser back to the web vault's
// duo-redirect-connector.html, and the client submits "code|state" as the
// two-factor token. The server takes the state (single use, five minutes),
// exchanges the code at https://<host>/oauth/v1/token with a signed client
// assertion and verifies the returned id_token: HS512 with the client
// secret only, issuer, audience, expiry, nonce and that preferred_username
// is the account's email.
//
// Deviations from upstream:
//   - State and nonce are stored hashed; the nonce is bound to the device by
//     hashing it together with the device identifier.
//   - The API host (global and per user) must look like
//     api-XXXXXXXX.duosecurity.com and is reached over https only, through
//     a dialer that refuses private, loopback and link-local addresses, so a
//     per-user host cannot be used to reach internal services.
//   - Setup validates the keys with the Universal Prompt health check (like
//     the official server) instead of the legacy Auth API.
//   - The client secret is never returned in full: get-duo shows its first
//     four characters only. Saving the masked value unchanged keeps the
//     stored secret.
//   - The legacy iframe (Duo Web SDK v2) flow and organization Duo (type 6)
//     are not supported.

const (
	duoRedirectPath  = "/duo-redirect-connector.html"
	duoJWTTTL        = 5 * time.Minute // client assertions and authorization requests
	duoContextTTL    = 5 * time.Minute // pending state and nonce
	duoStateLen      = 64
	duoMaxResponse   = 64 << 10
	duoTimeout       = 10 * time.Second
	duoUserAgent     = "wardend Duo/1.0"
	duoGlobalMessage = "<global_secret>"
	duoUseGlobal     = "<To use the global Duo keys, please leave these fields untouched>"
	msgDuoInvalid    = "Duo configuration settings are not valid. Please re-check the Duo Admin panel."
)

var (
	duoHostRe     = regexp.MustCompile(`^api-[0-9a-z]{8}\.duosecurity\.com$`)
	duoClientIDRe = regexp.MustCompile(`^[A-Z0-9]{20}$`)
	duoSecretRe   = regexp.MustCompile(`^[A-Za-z0-9]{40}$`)
	duoClientRe   = regexp.MustCompile(`^[a-z]{1,16}$`)
)

// duoKeys are the credentials of one Duo application. Stored per user as
// twofactor.data (same JSON shape as upstream); an empty data column means
// "use the global keys".
type duoKeys struct {
	Host string `json:"host"`
	IK   string `json:"ik"`
	SK   string `json:"sk"`
}

// normalizeDuoHost accepts a bare API hostname or an https:// URL of it and
// returns the hostname. Anything else (other domains, ports, paths, http)
// is refused, because a per-user host must not become an SSRF vector.
func normalizeDuoHost(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if rest, ok := strings.CutPrefix(s, "https://"); ok {
		s = strings.TrimSuffix(rest, "/")
	}
	if !duoHostRe.MatchString(s) {
		return "", false
	}
	return s, true
}

func (k duoKeys) valid() bool {
	h, ok := normalizeDuoHost(k.Host)
	return ok && h == k.Host && duoClientIDRe.MatchString(k.IK) && duoSecretRe.MatchString(k.SK)
}

func maskDuoSecret(sk string) string {
	if len(sk) <= 4 {
		return "************"
	}
	return sk[:4] + "************"
}

// duoTestHooks lets tests reach an httptest server: dial replaces the
// dialer (and with it the address check) and roots the trusted CAs. Only
// _test.go files assign it (export_duo_test.go); it is not reachable from
// configuration or the environment.
type duoTestHooks struct {
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	roots *x509.CertPool
}

var duoHooks *duoTestHooks

type duoService struct {
	global *duoKeys // nil without WARDEND_DUO_*
	hc     *http.Client
}

// newDuo reads the global Duo keys: all three or none.
func newDuo(cfg *config.Config) (*duoService, error) {
	r := config.NewReader(cfg.Lookup)
	ik := r.String("WARDEND_DUO_IKEY", "")
	sk := r.Secret("WARDEND_DUO_SKEY")
	host := r.String("WARDEND_DUO_HOST", "")
	if err := r.Err(); err != nil {
		return nil, err
	}
	s := &duoService{hc: newDuoClient()}
	if ik == "" && sk == "" && host == "" {
		return s, nil
	}
	if ik == "" || sk == "" || host == "" {
		return nil, errors.New("WARDEND_DUO_IKEY, WARDEND_DUO_SKEY and WARDEND_DUO_HOST must be set together")
	}
	if strings.HasPrefix(strings.ToLower(host), "http://") {
		return nil, errors.New("WARDEND_DUO_HOST: https only")
	}
	h, ok := normalizeDuoHost(host)
	if !ok {
		return nil, errors.New("WARDEND_DUO_HOST: must be the Duo API hostname, api-XXXXXXXX.duosecurity.com")
	}
	k := duoKeys{Host: h, IK: ik, SK: sk}
	if !k.valid() {
		return nil, errors.New("WARDEND_DUO_IKEY/WARDEND_DUO_SKEY: expected a 20-character client id and a 40-character client secret")
	}
	s.global = &k
	return s, nil
}

// ---- outbound client ----

var (
	errDuoBlockedAddr = errors.New("duo: blocked address")
	nat64Prefix       = netip.MustParsePrefix("64:ff9b::/96")
	duoBlocked        = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("2001::/32"),
	}
)

// publicAddr reports whether a is a public unicast address. The host name
// is already pinned to duosecurity.com; this is the dial-time backstop
// against DNS answers pointing inside.
func publicAddr(a netip.Addr) bool {
	a = a.WithZone("").Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return false
	}
	if nat64Prefix.Contains(a) {
		b := a.As16()
		return publicAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	for _, p := range duoBlocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func duoDialControl(_, address string, _ syscall.RawConn) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return errDuoBlockedAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !publicAddr(ip) {
		return errDuoBlockedAddr
	}
	return nil
}

func newDuoClient() *http.Client {
	// The proxy rule of httpx.Proxy: the host is pinned to duosecurity.com
	// by name, so the environment's proxy may carry the request. The
	// address check stays on every direct connection; the configured proxy
	// itself is let through (it may well sit on a private address).
	px := httpx.ProxyFromEnv()
	checked := (&net.Dialer{Timeout: 3 * time.Second, Control: duoDialControl}).DialContext
	toProxy := (&net.Dialer{Timeout: 3 * time.Second}).DialContext
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if px.IsProxyAddr(addr) {
			return toProxy(ctx, network, addr)
		}
		return checked(ctx, network, addr)
	}
	proxy := px.For
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if h := duoHooks; h != nil {
		dial, tlsCfg.RootCAs, proxy = h.dial, h.roots, nil
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  proxy,
			DialContext:            dial,
			TLSClientConfig:        tlsCfg,
			TLSHandshakeTimeout:    3 * time.Second,
			ResponseHeaderTimeout:  5 * time.Second,
			MaxIdleConns:           8,
			MaxIdleConnsPerHost:    2,
			IdleConnTimeout:        30 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
			ForceAttemptHTTP2:      true,
		},
		Timeout: duoTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// post sends a form to https://<host><path> and decodes a JSON answer of at
// most duoMaxResponse bytes. It returns the HTTP status.
func (s *duoService) post(ctx context.Context, k duoKeys, path string, form url.Values, out any) (int, error) {
	if !k.valid() {
		return 0, errors.New("duo: invalid keys")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+k.Host+path, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, fmt.Errorf("duo request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", duoUserAgent)
	resp, err := s.hc.Do(req) //nolint:gosec // G704: host validated against api-XXXXXXXX.duosecurity.com; the dialer refuses non-public addresses
	if err != nil {
		return 0, fmt.Errorf("duo request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, duoMaxResponse+1))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("duo read: %w", err)
	}
	if len(body) > duoMaxResponse {
		return resp.StatusCode, errors.New("duo: response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("duo: http status %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return resp.StatusCode, fmt.Errorf("duo: decode: %w", err)
	}
	return resp.StatusCode, nil
}

type duoAssertion struct {
	jwt.RegisteredClaims
}

// clientAssertion signs the JWT Duo expects for health checks and the code
// exchange: iss and sub are the client id, aud the endpoint URL.
func clientAssertion(k duoKeys, endpoint string, now time.Time) (string, error) {
	c := duoAssertion{jwt.RegisteredClaims{
		Issuer:    k.IK,
		Subject:   k.IK,
		Audience:  jwt.ClaimStrings{endpoint},
		ExpiresAt: jwt.NewNumericDate(now.Add(duoJWTTTL)),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        crypto.RandomAlnum(duoStateLen),
	}}
	return jwt.NewWithClaims(jwt.SigningMethodHS512, c).SignedString([]byte(k.SK))
}

// healthCheck is the call Duo requires before sending users to the prompt;
// it also proves that the keys and host belong together.
func (s *duoService) healthCheck(ctx context.Context, k duoKeys, now time.Time) error {
	endpoint := "https://" + k.Host + "/oauth/v1/health_check"
	a, err := clientAssertion(k, endpoint, now)
	if err != nil {
		return err
	}
	var res struct {
		Stat string `json:"stat"`
	}
	if _, err := s.post(ctx, k, "/oauth/v1/health_check", url.Values{"client_id": {k.IK}, "client_assertion": {a}}, &res); err != nil {
		return err
	}
	if res.Stat != "OK" {
		return fmt.Errorf("duo health check: stat %q", res.Stat)
	}
	return nil
}

type duoAuthzRequest struct {
	jwt.RegisteredClaims
	ResponseType string `json:"response_type"`
	Scope        string `json:"scope"`
	ClientID     string `json:"client_id"`
	RedirectURI  string `json:"redirect_uri"`
	State        string `json:"state"`
	DuoUname     string `json:"duo_uname"`
	Nonce        string `json:"nonce"`
}

func authURL(k duoKeys, redirectURI, username, state, nonce string, now time.Time) (string, error) {
	c := duoAuthzRequest{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    k.IK,
			Audience:  jwt.ClaimStrings{"https://" + k.Host},
			ExpiresAt: jwt.NewNumericDate(now.Add(duoJWTTTL)),
		},
		ResponseType: "code", Scope: "openid", ClientID: k.IK, RedirectURI: redirectURI,
		State: state, DuoUname: username, Nonce: nonce,
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS512, c).SignedString([]byte(k.SK))
	if err != nil {
		return "", err
	}
	q := url.Values{"response_type": {"code"}, "client_id": {k.IK}, "request": {tok}}
	return "https://" + k.Host + "/oauth/v1/authorize?" + q.Encode(), nil
}

type duoIDClaims struct {
	jwt.RegisteredClaims
	Nonce             string `json:"nonce"`
	PreferredUsername string `json:"preferred_username"`
}

// verifyIDToken checks the id_token from the code exchange: HS512 with the
// client secret only (no "none", no asymmetric algorithms), issuer is the
// token endpoint, audience the client id, not expired, the nonce accepted by
// checkNonce and the username the account's.
func verifyIDToken(k duoKeys, tok, username string, checkNonce func(string) bool, now func() time.Time) error {
	c := &duoIDClaims{}
	_, err := jwt.ParseWithClaims(tok, c, func(*jwt.Token) (any, error) { return []byte(k.SK), nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS512.Alg()}),
		jwt.WithIssuer("https://"+k.Host+"/oauth/v1/token"),
		jwt.WithAudience(k.IK),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
		jwt.WithTimeFunc(now))
	if err != nil {
		return fmt.Errorf("duo id_token: %w", err)
	}
	if c.Nonce == "" || !checkNonce(c.Nonce) {
		return errors.New("duo id_token: nonce mismatch")
	}
	if !crypto.ConstantTimeEqual(store.NormalizeEmail(c.PreferredUsername), store.NormalizeEmail(username)) {
		return errors.New("duo id_token: username mismatch")
	}
	return nil
}

// exchange trades the authorization code for the id_token and verifies it.
// errDuoRejected means Duo or the token refused the login (the user's
// failure); other errors are transport or server problems.
func (s *duoService) exchange(ctx context.Context, k duoKeys, code, redirectURI, username string,
	checkNonce func(string) bool, now func() time.Time) error {
	endpoint := "https://" + k.Host + "/oauth/v1/token"
	a, err := clientAssertion(k, endpoint, now())
	if err != nil {
		return err
	}
	var res struct {
		IDToken string `json:"id_token"`
	}
	st, err := s.post(ctx, k, "/oauth/v1/token", url.Values{
		"grant_type":            {"authorization_code"},
		"code":                  {code},
		"redirect_uri":          {redirectURI},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {a},
	}, &res)
	if err != nil {
		if st >= 400 && st < 500 {
			return fmt.Errorf("%w: %w", errDuoRejected, err)
		}
		return err
	}
	if err := verifyIDToken(k, res.IDToken, username, checkNonce, now); err != nil {
		return fmt.Errorf("%w: %w", errDuoRejected, err)
	}
	return nil
}

var errDuoRejected = errors.New("duo login rejected")

// ---- keys of a user ----

// duoKeysFor returns the keys a Duo row uses: the user's own when the row
// holds valid ones, the global keys when the row is empty.
func (h *handler) duoKeysFor(tf *model.TwoFactor) (duoKeys, bool) {
	if tf.Data != "" {
		var k duoKeys
		s, err := openSecret(h.d.CodeKey, tf)
		if err == nil && json.Unmarshal([]byte(s), &k) == nil && k.valid() {
			return k, true
		}
		return duoKeys{}, false
	}
	if h.duo.global != nil {
		return *h.duo.global, true
	}
	return duoKeys{}, false
}

// usableRow is usable with the Duo row's own keys taken into account: a
// Duo row is usable when it has valid keys of its own or the server has
// global keys.
func (h *handler) usableRow(tf *model.TwoFactor) bool {
	if tf.Type == TypeDuo {
		_, ok := h.duoKeysFor(tf)
		return ok
	}
	return h.usable(tf.Type)
}

// duoView is what get-duo and the update answer show, and what the
// verification token is bound to.
type duoView struct {
	enabled             bool
	host, ik, sk, value string
	null                bool
}

func (h *handler) duoViewOf(tf *model.TwoFactor) duoView {
	switch {
	case tf == nil && h.duo.global != nil:
		return duoView{host: duoUseGlobal, ik: duoUseGlobal, sk: duoUseGlobal, value: "unset"}
	case tf == nil:
		return duoView{null: true, value: ""}
	case tf.Data == "":
		return duoView{enabled: tf.Enabled, host: duoGlobalMessage, ik: duoGlobalMessage, sk: duoGlobalMessage, value: "global"}
	}
	s, err := openSecret(h.d.CodeKey, tf)
	if err != nil {
		// Keys that do not decrypt (code.key replaced) are not shown; the
		// user enters them again or turns Duo off.
		return duoView{enabled: tf.Enabled, value: "unreadable"}
	}
	var k duoKeys
	_ = json.Unmarshal([]byte(s), &k)
	return duoView{enabled: tf.Enabled, host: k.Host, ik: k.IK, sk: maskDuoSecret(k.SK),
		value: "user:" + k.Host + "|" + k.IK + "|" + maskDuoSecret(k.SK)}
}

func (v duoView) body(object string) map[string]any {
	details := map[string]any{"enabled": v.enabled, "host": nil, "clientId": nil, "clientSecret": nil}
	if !v.null {
		details["host"], details["clientId"], details["clientSecret"] = v.host, v.ik, v.sk
	}
	body := map[string]any{"duo": details, "object": object}
	for k, val := range details {
		body[k] = val
	}
	return body
}

func (h *handler) loadDuo(ctx context.Context, userID string) (*model.TwoFactor, error) {
	tf, err := h.d.Store.GetTwoFactor(ctx, userID, TypeDuo)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return tf, err
}

// ---- setup endpoints ----

func (h *handler) getDuo(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var sd secretData
	if err := h.decode(w, r, &sd); err != nil {
		return err
	}
	if err := h.verifySecret(ctx, u, sd); err != nil {
		return err
	}
	tf, err := h.loadDuo(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	v := h.duoViewOf(tf)
	tok, err := h.verifyToken(u, TypeDuo, v.enabled, v.value)
	if err != nil {
		return httpx.Internal(err)
	}
	body := v.body("twoFactorDuo")
	body["userVerificationToken"] = tok
	return httpx.JSON(w, body)
}

func isDuoPlaceholder(s string) bool {
	s = strings.TrimSpace(s)
	return s == "" || s == duoUseGlobal || s == duoGlobalMessage
}

func (h *handler) activateDuo(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		Host                  string `json:"host"`
		ClientID              string `json:"clientId"`
		ClientSecret          string `json:"clientSecret"`
		UserVerificationToken string `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	c, err := h.checkVerifyToken(u, req.UserVerificationToken, TypeDuo)
	if err != nil {
		return err
	}
	old, err := h.loadDuo(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	// The token was issued for the configuration stored then.
	if !crypto.ConstantTimeEqual(c.Binding, h.duoViewOf(old).value) {
		return httpx.BadRequest(msgVerifyFailed)
	}
	data := ""
	if isDuoPlaceholder(req.Host) && isDuoPlaceholder(req.ClientID) && isDuoPlaceholder(req.ClientSecret) {
		if h.duo.global == nil {
			return httpx.BadRequest("Duo is not configured on this server; enter the keys of your Duo application.")
		}
	} else {
		host, ok := normalizeDuoHost(req.Host)
		if !ok {
			return httpx.BadRequest("Invalid Duo API hostname.")
		}
		k := duoKeys{Host: host, IK: strings.TrimSpace(req.ClientID), SK: strings.TrimSpace(req.ClientSecret)}
		// The masked secret sent back unchanged keeps the stored one, as
		// long as host and client id did not change either.
		if old != nil && old.Data != "" {
			var prev duoKeys
			s, err := openSecret(h.d.CodeKey, old)
			if err == nil && json.Unmarshal([]byte(s), &prev) == nil && prev.Host == k.Host && prev.IK == k.IK &&
				crypto.ConstantTimeEqual(k.SK, maskDuoSecret(prev.SK)) {
				k.SK = prev.SK
			}
		}
		if !k.valid() {
			return httpx.BadRequest(msgDuoInvalid)
		}
		// Every check is an outbound call; bound them per user.
		if !h.d.Limits.TwoFactor.Allow("duo-setup:" + u.ID) {
			return httpx.TooManyRequests()
		}
		if err := h.duo.healthCheck(ctx, k, h.d.Now()); err != nil {
			h.d.Log.Info("duo setup: health check failed", "user", u.ID, "err", err)
			return httpx.BadRequest(msgDuoInvalid)
		}
		b, _ := json.Marshal(k)
		data = sealSecret(h.d.CodeKey, u.ID, TypeDuo, string(b))
	}
	tf := &model.TwoFactor{ID: crypto.NewUUID(), UserID: u.ID, Type: TypeDuo, Enabled: true, Data: data}
	if err := h.d.Store.UpsertTwoFactor(ctx, tf); err != nil {
		return httpx.Internal(err)
	}
	h.logEvent(ctx, eventUserUpdated2fa, u, deviceType(ctx))
	h.notifyAdded(ctx, u)
	return httpx.JSON(w, h.duoViewOf(tf).body("twoFactorDuoUpdate"))
}

func (h *handler) deleteDuo(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		UserVerificationToken string `json:"userVerificationToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	c, err := h.checkVerifyToken(u, req.UserVerificationToken, TypeDuo)
	if err != nil {
		return err
	}
	old, err := h.loadDuo(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	if !crypto.ConstantTimeEqual(c.Binding, h.duoViewOf(old).value) {
		return httpx.BadRequest(msgVerifyFailed)
	}
	deleted, err := h.d.Store.DeleteTwoFactor(ctx, u.ID, TypeDuo)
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

// ---- login ----

// duoRedirectURI is where Duo sends the browser back: the web vault's
// connector, told which kind of client is waiting.
func (h *handler) duoRedirectURI(clientID string) string {
	if !duoClientRe.MatchString(clientID) {
		clientID = "web"
	}
	return h.d.Config.DomainOrigin + h.d.Config.DomainPath + duoRedirectPath + "?" +
		url.Values{"client": {clientID}}.Encode()
}

// duoNonceHash binds the nonce to the device that started the login.
func duoNonceHash(deviceIdentifier, nonce string) string {
	return crypto.HashToken(strconv.Itoa(len(deviceIdentifier)) + ":" + deviceIdentifier + ":" + nonce)
}

// duoPrompt runs the health check, stores a fresh state and nonce and
// returns the AuthUrl for the "Two factor required." answer.
func (h *handler) duoPrompt(ctx context.Context, in app.TwoFactorLogin) (map[string]any, error) {
	tf, err := h.loadDuo(ctx, in.User.ID)
	if err != nil {
		return nil, err
	}
	if tf == nil {
		return nil, errors.New("duo: no row")
	}
	k, ok := h.duoKeysFor(tf)
	if !ok {
		return nil, errors.New("duo: no usable keys")
	}
	now := h.d.Now()
	if err := h.duo.healthCheck(ctx, k, now); err != nil {
		return nil, err
	}
	state, nonce := crypto.RandomAlnum(duoStateLen), crypto.RandomAlnum(duoStateLen)
	err = h.d.Store.SaveDuoContext(ctx, &model.TwoFactorDuoContext{State: crypto.HashToken(state),
		UserEmail: in.User.Email, Nonce: duoNonceHash(in.DeviceIdentifier, nonce), Exp: now.Add(duoContextTTL).Unix()})
	if err != nil {
		return nil, err
	}
	u, err := authURL(k, h.duoRedirectURI(in.ClientID), in.User.Email, state, nonce, now)
	if err != nil {
		return nil, err
	}
	return map[string]any{"AuthUrl": u}, nil
}

// parseDuoToken splits the "<code>|<state>" token clients submit.
func parseDuoToken(tok string) (code, state string, ok bool) {
	code, state, ok = strings.Cut(strings.TrimSpace(tok), "|")
	if !ok || code == "" || len(code) > 512 || len(state) != duoStateLen || strings.Contains(state, "|") {
		return "", "", false
	}
	for _, r := range code + state {
		if r <= ' ' || r > '~' {
			return "", "", false
		}
	}
	return code, state, true
}

// verifyDuoLogin checks a "code|state" token. The state is consumed first
// (single use, also when the rest fails), must be unexpired and belong to
// this account and device; then the code is exchanged with Duo.
func (h *handler) verifyDuoLogin(ctx context.Context, in app.TwoFactorLogin, tf *model.TwoFactor) (bool, error) {
	code, state, ok := parseDuoToken(in.Token)
	if !ok {
		return false, nil
	}
	dc, err := h.d.Store.TakeDuoContext(ctx, crypto.HashToken(state))
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if dc.Exp <= h.d.Now().Unix() || !crypto.ConstantTimeEqual(dc.UserEmail, in.User.Email) {
		return false, nil
	}
	k, ok := h.duoKeysFor(tf)
	if !ok {
		return false, errors.New("duo: no usable keys")
	}
	// The nonce is not stored in clear: the id_token's nonce must hash, with
	// this device, to the stored value.
	checkNonce := func(got string) bool {
		return crypto.ConstantTimeEqual(duoNonceHash(in.DeviceIdentifier, got), dc.Nonce)
	}
	err = h.duo.exchange(ctx, k, code, h.duoRedirectURI(in.ClientID), in.User.Email, checkNonce, h.d.Now)
	if errors.Is(err, errDuoRejected) {
		h.d.Log.Info("duo login rejected", "user", in.User.ID, "err", err)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// purgeDuoContexts drops expired pending Duo logins.
func (h *handler) purgeDuoContexts(ctx context.Context) error {
	return h.d.Store.PurgeDuoContexts(ctx, h.d.Now().Unix())
}
