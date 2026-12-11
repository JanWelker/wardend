package twofactor_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/JanWelker/wardend/internal/api/twofactor"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

const (
	duoHost  = "api-1234abcd.duosecurity.com"
	duoIK    = "DIABCDEFGHIJKLMNOPQR"
	duoSK    = "abcdefghijklmnopqrstuvwxyz0123456789ABCD"
	duoHost2 = "api-9999ffff.duosecurity.com"
	duoIK2   = "DIZYXWVUTSRQPONMLKJI"
	duoSK2   = "ZYXWVUTSRQPONMLKJIHGFEDCBA9876543210abcd"
)

// fakeDuo plays Duo's OIDC endpoints for any number of applications. It
// checks the signed authorization request and client assertions with the
// application secret, hands out single-use codes and issues id_tokens;
// mode switches it to a misbehaviour.
type fakeDuo struct {
	*httptest.Server
	t    *testing.T
	now  func() time.Time
	apps map[string]duoApp // by client id

	mu         sync.Mutex
	codes      map[string]duoCode
	mode       string
	healthDown bool
	calls      int
}

type duoApp struct{ host, sk string }

type duoCode struct{ ik, nonce, uname, redirect string }

func newFakeDuo(t *testing.T) *fakeDuo {
	t.Helper()
	f := &fakeDuo{t: t, now: time.Now, codes: map[string]duoCode{}, apps: map[string]duoApp{
		duoIK: {duoHost, duoSK}, duoIK2: {duoHost2, duoSK2},
	}}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake duo"},
		DNSNames:  []string{"*.duosecurity.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	f.Server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	f.StartTLS()
	t.Cleanup(f.Close)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	t.Cleanup(twofactor.SetDuoTestServer(f.Listener.Addr().String(), roots))
	return f
}

func (f *fakeDuo) set(fn func(*fakeDuo)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeDuo) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeDuo) fail(w http.ResponseWriter, msg string) {
	f.t.Logf("fake duo: %s", msg)
	w.WriteHeader(http.StatusBadRequest)
	_, _ = fmt.Fprintf(w, `{"error":"invalid_request","error_description":%q}`, msg)
}

// checkAssertion verifies a client assertion for endpoint and returns the app.
func (f *fakeDuo) checkAssertion(r *http.Request, endpoint string) (string, duoApp, error) {
	var ik string
	tok, err := jwt.Parse(r.PostForm.Get("client_assertion"), func(tok *jwt.Token) (any, error) {
		iss, _ := tok.Claims.GetIssuer()
		app, ok := f.apps[iss]
		if !ok {
			return nil, fmt.Errorf("unknown client %q", iss)
		}
		ik = iss
		return []byte(app.sk), nil
	}, jwt.WithValidMethods([]string{"HS512"}), jwt.WithAudience(endpoint), jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(f.now))
	if err != nil {
		return "", duoApp{}, err
	}
	if sub, _ := tok.Claims.GetSubject(); sub != ik || f.apps[ik].host != r.Host {
		return "", duoApp{}, fmt.Errorf("sub %q host %q", sub, r.Host)
	}
	return ik, f.apps[ik], nil
}

func (f *fakeDuo) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		f.fail(w, "bad request")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/oauth/v1/health_check":
		ik, _, err := f.checkAssertion(r, "https://"+r.Host+"/oauth/v1/health_check")
		if err != nil || r.PostForm.Get("client_id") != ik {
			f.fail(w, fmt.Sprintf("health check assertion: %v", err))
			return
		}
		if f.healthDown {
			_, _ = w.Write([]byte(`{"stat":"FAIL","message":"down"}`))
			return
		}
		_, _ = fmt.Fprintf(w, `{"stat":"OK","response":{"timestamp":%d}}`, f.now().Unix())
	case "/oauth/v1/token":
		endpoint := "https://" + r.Host + "/oauth/v1/token"
		ik, app, err := f.checkAssertion(r, endpoint)
		if err != nil || r.PostForm.Get("grant_type") != "authorization_code" ||
			r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			f.fail(w, fmt.Sprintf("token assertion: %v", err))
			return
		}
		c, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		if !ok || c.ik != ik || c.redirect != r.PostForm.Get("redirect_uri") {
			f.fail(w, "unknown code or redirect_uri")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": f.idToken(ik, app, endpoint, c),
			"access_token": "x", "expires_in": 3600, "token_type": "Bearer"})
	default:
		f.fail(w, "unknown path")
	}
}

func (f *fakeDuo) idToken(ik string, app duoApp, endpoint string, c duoCode) string {
	now := f.now()
	claims := jwt.MapClaims{"iss": endpoint, "aud": ik, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"sub": c.uname, "nonce": c.nonce, "preferred_username": c.uname}
	key, method := []byte(app.sk), jwt.SigningMethodHS512
	switch f.mode {
	case "wrong nonce":
		claims["nonce"] = strings.Repeat("n", 64)
	case "wrong audience":
		claims["aud"] = duoIK2
	case "wrong issuer":
		claims["iss"] = "https://" + duoHost2 + "/oauth/v1/token"
	case "wrong username":
		claims["preferred_username"] = "mallory@example.com"
	case "no username":
		delete(claims, "preferred_username")
	case "expired":
		claims["exp"] = now.Add(-time.Minute).Unix()
	case "no expiry":
		delete(claims, "exp")
	case "bad signature":
		key = []byte(duoSK2)
	case "HS256":
		method = jwt.SigningMethodHS256
	case "none":
		s, _ := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
		return s
	case "RS256 with HMAC secret":
		// The classic confusion: an asymmetric alg in the header, the
		// signature an HMAC with the shared secret.
		enc := base64.RawURLEncoding
		hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
		body, _ := json.Marshal(claims)
		in := enc.EncodeToString(hdr) + "." + enc.EncodeToString(body)
		m := hmac.New(sha512.New, []byte(app.sk))
		m.Write([]byte(in))
		return in + "." + enc.EncodeToString(m.Sum(nil))
	}
	s, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// authorize plays the browser and Duo's prompt: it checks the AuthUrl and
// its signed request and returns the "code|state" the client would submit.
func (f *fakeDuo) authorize(t *testing.T, authURL string) (token, state string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil || u.Scheme != "https" || u.Path != "/oauth/v1/authorize" {
		t.Fatalf("AuthUrl: %q", authURL)
	}
	q := u.Query()
	ik := q.Get("client_id")
	app, ok := f.apps[ik]
	if !ok || u.Host != app.host || q.Get("response_type") != "code" {
		t.Fatalf("AuthUrl: %q", authURL)
	}
	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(q.Get("request"), claims, func(*jwt.Token) (any, error) { return []byte(app.sk), nil },
		jwt.WithValidMethods([]string{"HS512"}), jwt.WithAudience("https://"+app.host), jwt.WithIssuer(ik),
		jwt.WithExpirationRequired(), jwt.WithTimeFunc(f.now))
	if err != nil {
		t.Fatalf("authorization request: %v", err)
	}
	str := func(k string) string { s, _ := claims[k].(string); return s }
	if str("client_id") != ik || str("response_type") != "code" || str("scope") != "openid" ||
		!strings.Contains(str("redirect_uri"), "/duo-redirect-connector.html?client=web") ||
		len(str("state")) < 16 || len(str("nonce")) < 16 {
		t.Fatalf("authorization request claims: %v", claims)
	}
	code := strings.Repeat("x", 8) + fmt.Sprint(time.Now().UnixNano())
	f.set(func(f *fakeDuo) {
		f.codes[code] = duoCode{ik: ik, nonce: str("nonce"), uname: str("duo_uname"), redirect: str("redirect_uri")}
	})
	return code + "|" + str("state"), str("state")
}

func duoGlobal(c *config.Config) {
	c.Lookup = config.MapLookup(map[string]string{
		"WARDEND_DUO_IKEY": duoIK, "WARDEND_DUO_SKEY": duoSK, "WARDEND_DUO_HOST": duoHost,
	})
}

type duoResp struct {
	Duo struct {
		Enabled      bool
		Host         *string
		ClientID     *string
		ClientSecret *string
	}
	UserVerificationToken string
	Object                string
}

func getDuo(t *testing.T, c *testutil.Client) duoResp {
	t.Helper()
	var got duoResp
	c.MustPostJSON("/api/two-factor/get-duo", pw(c), &got)
	if got.Object != "twoFactorDuo" || got.UserVerificationToken == "" {
		t.Fatalf("get-duo: %+v", got)
	}
	return got
}

// enableDuo saves the fields get-duo showed (global keys) or the given ones.
func enableDuo(t *testing.T, c *testutil.Client, host, ik, sk string) duoResp {
	t.Helper()
	g := getDuo(t, c)
	if host == "" && g.Duo.Host != nil {
		host, ik, sk = *g.Duo.Host, *g.Duo.ClientID, *g.Duo.ClientSecret
	}
	var got duoResp
	c.MustPutJSON("/api/two-factor/duo", map[string]any{"host": host, "clientId": ik, "clientSecret": sk,
		"userVerificationToken": g.UserVerificationToken}, &got)
	if got.Object != "twoFactorDuoUpdate" || !got.Duo.Enabled {
		t.Fatalf("activate duo: %+v", got)
	}
	return got
}

// duoPrompt logs in with the password and returns the AuthUrl.
func duoPrompt(t *testing.T, c *testutil.Client) string {
	t.Helper()
	st, out := c.Login()
	p2, _ := out["TwoFactorProviders2"].(map[string]any)
	d, _ := p2["2"].(map[string]any)
	authURL, _ := d["AuthUrl"].(string)
	if st != http.StatusBadRequest || authURL == "" {
		t.Fatalf("duo prompt: %d %v", st, out)
	}
	return authURL
}

func TestDuoLoginFlow(t *testing.T) {
	fake := newFakeDuo(t)
	srv := testutil.NewServer(t, duoGlobal)
	fake.now = srv.Clock.Now
	alice := srv.NewUser("alice@example.com")

	g := getDuo(t, alice)
	if g.Duo.Enabled || g.Duo.Host == nil || !strings.Contains(*g.Duo.Host, "global") {
		t.Fatalf("get-duo before setup: %+v", g)
	}
	got := enableDuo(t, alice, "", "", "")
	if *got.Duo.ClientSecret == duoSK || strings.Contains(*got.Duo.ClientSecret, duoSK[6:]) {
		t.Fatalf("global secret disclosed: %+v", got)
	}
	var list struct{ Data []map[string]any }
	alice.MustGetJSON("/api/two-factor", &list)
	if len(list.Data) != 1 || list.Data[0]["type"] != float64(2) {
		t.Fatalf("providers: %v", list.Data)
	}

	tok, _ := fake.authorize(t, duoPrompt(t, alice))
	if st, out := loginWith(alice, twoFA(2, tok)); st != http.StatusOK {
		t.Fatalf("duo login: %d %v", st, out)
	}
	// The state is single use.
	if st, out := loginWith(alice, twoFA(2, tok)); st != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("replayed state: %d %v", st, out)
	}

	// An unknown state never reaches Duo.
	before := fake.callCount()
	if st, _ := loginWith(alice, twoFA(2, "code|"+strings.Repeat("s", 64))); st != http.StatusBadRequest {
		t.Fatalf("wrong state: %d", st)
	}
	if st, _ := loginWith(alice, twoFA(2, "no-separator")); st != http.StatusBadRequest {
		t.Fatalf("malformed token: %d", st)
	}
	if fake.callCount() != before {
		t.Fatal("unknown state reached Duo")
	}

	// Expired state (5 minutes).
	tok, _ = fake.authorize(t, duoPrompt(t, alice))
	srv.Clock.Advance(6 * time.Minute)
	if st, _ := loginWith(alice, twoFA(2, tok)); st != http.StatusBadRequest {
		t.Fatalf("expired state: %d", st)
	}

	// The nonce is bound to the device that asked for the prompt.
	tok, _ = fake.authorize(t, duoPrompt(t, alice))
	other := *alice
	other.DeviceID = "11111111-2222-3333-4444-555555555555"
	if st, _ := loginWith(&other, twoFA(2, tok)); st != http.StatusBadRequest {
		t.Fatalf("state used from another device: %d", st)
	}

	// Five failures above locked two-step login; wait it out.
	if st, _ := loginWith(alice, twoFA(2, tok)); st != http.StatusTooManyRequests {
		t.Fatalf("not locked: %d", st)
	}
	srv.Clock.Advance(16 * time.Minute)

	// Answers that must not log in. A successful login after each resets the
	// failure counter, so the lockout does not hide a case.
	for _, mode := range []string{"wrong nonce", "wrong audience", "wrong issuer", "wrong username", "no username",
		"expired", "no expiry", "bad signature", "HS256", "none", "RS256 with HMAC secret"} {
		fake.set(func(f *fakeDuo) { f.mode = mode })
		tok, _ := fake.authorize(t, duoPrompt(t, alice))
		if st, out := loginWith(alice, twoFA(2, tok)); st != http.StatusBadRequest || out["error"] != "invalid_grant" {
			t.Fatalf("%s: %d %v", mode, st, out)
		}
		fake.set(func(f *fakeDuo) { f.mode = "" })
		tok, _ = fake.authorize(t, duoPrompt(t, alice))
		if st, out := loginWith(alice, twoFA(2, tok)); st != http.StatusOK {
			t.Fatalf("after %s: %d %v", mode, st, out)
		}
	}
	// A code Duo does not know is the user's failure, not a server error.
	_, state := fake.authorize(t, duoPrompt(t, alice))
	if st, _ := loginWith(alice, twoFA(2, "forged|"+state)); st != http.StatusBadRequest {
		t.Fatalf("unknown code: %d", st)
	}
}

func TestDuoCrossUserState(t *testing.T) {
	fake := newFakeDuo(t)
	srv := testutil.NewServer(t, duoGlobal)
	fake.now = srv.Clock.Now
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	enableDuo(t, alice, "", "", "")
	enableDuo(t, bob, "", "", "")

	// Bob completes his own Duo prompt but submits alice's state, and the
	// other way round: neither logs in.
	aliceTok, _ := fake.authorize(t, duoPrompt(t, alice))
	bobTok, _ := fake.authorize(t, duoPrompt(t, bob))
	if st, _ := loginWith(bob, twoFA(2, aliceTok)); st != http.StatusBadRequest {
		t.Fatalf("bob with alice's state: %d", st)
	}
	bobCode, _, _ := strings.Cut(bobTok, "|")
	_, aliceState, _ := strings.Cut(aliceTok, "|")
	if st, _ := loginWith(alice, twoFA(2, bobCode+"|"+aliceState)); st != http.StatusBadRequest {
		t.Fatalf("alice's state with bob's code: %d", st)
	}

	// Setup tokens are per user.
	aliceUVT := getDuo(t, alice).UserVerificationToken
	if st := bob.Delete("/api/two-factor/duo", map[string]any{"userVerificationToken": aliceUVT}); st != http.StatusBadRequest {
		t.Fatalf("bob deleting with alice's token: %d", st)
	}
	if st := bob.PutJSON("/api/two-factor/duo", map[string]any{"host": duoHost2, "clientId": duoIK2,
		"clientSecret": duoSK2, "userVerificationToken": aliceUVT}, nil); st != http.StatusBadRequest {
		t.Fatalf("bob updating with alice's token: %d", st)
	}
	var list struct{ Data []map[string]any }
	alice.MustGetJSON("/api/two-factor", &list)
	if len(list.Data) != 1 {
		t.Fatalf("alice's providers changed: %v", list.Data)
	}
}

func TestDuoPerUserKeys(t *testing.T) {
	fake := newFakeDuo(t)
	srv := testutil.NewServer(t) // no global keys
	fake.now = srv.Clock.Now
	alice := srv.NewUser("alice@example.com")

	g := getDuo(t, alice)
	if g.Duo.Enabled || g.Duo.Host != nil {
		t.Fatalf("get-duo without global keys: %+v", g)
	}
	// Saving "use the global keys" needs global keys.
	if st := alice.PutJSON("/api/two-factor/duo", map[string]any{"host": "", "clientId": "", "clientSecret": "",
		"userVerificationToken": g.UserVerificationToken}, nil); st != http.StatusBadRequest {
		t.Fatalf("placeholders without global keys: %d", st)
	}

	// Hosts outside the Duo API pattern are refused before any call.
	before := fake.callCount()
	for _, host := range []string{"http://" + duoHost2, duoHost2 + ".evil.example", "169.254.169.254", "localhost",
		duoHost2 + ":8443", "https://" + duoHost2 + "/x", "api-9999ffff.duofederal.com"} {
		if st := alice.PutJSON("/api/two-factor/duo", map[string]any{"host": host, "clientId": duoIK2,
			"clientSecret": duoSK2, "userVerificationToken": g.UserVerificationToken}, nil); st != http.StatusBadRequest {
			t.Fatalf("host %q: %d", host, st)
		}
	}
	if fake.callCount() != before {
		t.Fatal("an invalid host was contacted")
	}
	// Wrong secret: the health check fails.
	if st := alice.PutJSON("/api/two-factor/duo", map[string]any{"host": duoHost2, "clientId": duoIK2,
		"clientSecret": duoSK, "userVerificationToken": g.UserVerificationToken}, nil); st != http.StatusBadRequest {
		t.Fatalf("wrong secret: %d", st)
	}

	got := enableDuo(t, alice, "https://"+duoHost2, duoIK2, duoSK2)
	if *got.Duo.Host != duoHost2 || *got.Duo.ClientID != duoIK2 || *got.Duo.ClientSecret == duoSK2 ||
		!strings.HasPrefix(*got.Duo.ClientSecret, duoSK2[:4]) || strings.Contains(*got.Duo.ClientSecret, duoSK2[4:10]) {
		t.Fatalf("per-user keys: %+v", got)
	}
	// Saving the masked secret unchanged keeps the stored one.
	g = getDuo(t, alice)
	if *g.Duo.ClientSecret != *got.Duo.ClientSecret {
		t.Fatalf("get-duo secret: %+v", g)
	}
	enableDuo(t, alice, "", "", "")

	authURL := duoPrompt(t, alice)
	if !strings.HasPrefix(authURL, "https://"+duoHost2+"/") {
		t.Fatalf("AuthUrl host: %s", authURL)
	}
	tok, _ := fake.authorize(t, authURL)
	if st, out := loginWith(alice, twoFA(2, tok)); st != http.StatusOK {
		t.Fatalf("per-user duo login: %d %v", st, out)
	}

	// A stale token cannot delete; a fresh one can.
	stale := getDuo(t, alice).UserVerificationToken
	enableDuo(t, alice, duoHost, duoIK, duoSK)
	if st := alice.Delete("/api/two-factor/duo", map[string]any{"userVerificationToken": stale}); st != http.StatusBadRequest {
		t.Fatalf("stale token: %d", st)
	}
	if st := alice.Delete("/api/two-factor/duo", map[string]any{
		"userVerificationToken": getDuo(t, alice).UserVerificationToken}); st != http.StatusOK {
		t.Fatalf("delete: %d", st)
	}
	if st, out := alice.Login(); st != http.StatusOK {
		t.Fatalf("login after delete: %d %v", st, out)
	}
}

func TestDuoDownFallsBack(t *testing.T) {
	fake := newFakeDuo(t)
	srv := testutil.NewServer(t, duoGlobal)
	fake.now = srv.Clock.Now
	alice := srv.NewUser("alice@example.com")
	enableDuo(t, alice, "", "", "")

	fake.set(func(f *fakeDuo) { f.healthDown = true })
	if st, _ := alice.Login(); st != http.StatusInternalServerError {
		t.Fatalf("duo down, only provider: %d", st)
	}
	enableTOTP(t, srv, alice)
	st, out := alice.Login()
	if st != http.StatusBadRequest || fmt.Sprint(out["TwoFactorProviders"]) != "[0]" {
		t.Fatalf("duo down with TOTP: %d %v", st, out)
	}
}

func TestDuoUnusableWithoutKeys(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	// A row that uses the global keys, after the operator removed them.
	if err := srv.Deps.Store.UpsertTwoFactor(t.Context(), &model.TwoFactor{ID: crypto.NewUUID(), UserID: alice.UserID,
		Type: twofactor.TypeDuo, Enabled: true, Data: ""}); err != nil {
		t.Fatal(err)
	}
	var list struct{ Data []map[string]any }
	alice.MustGetJSON("/api/two-factor", &list)
	if len(list.Data) != 0 {
		t.Fatalf("providers: %v", list.Data)
	}
	if st, out := alice.Login(); st != http.StatusBadRequest || strings.Contains(fmt.Sprint(out), "Two factor required") {
		t.Fatalf("login: %d %v", st, out)
	}
}
