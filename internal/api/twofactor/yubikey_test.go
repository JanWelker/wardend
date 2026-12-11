package twofactor_test

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/twofactor"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// fakeYubiCloud is an independent implementation of the server side of the
// validation protocol 2.0: it checks the request signature, remembers used
// OTPs and signs its answers. Its misbehaviours are switchable.
type fakeYubiCloud struct {
	*httptest.Server
	key []byte
	id  string

	mu        sync.Mutex
	seen      map[string]bool
	calls     int
	badSig    bool // sign answers with another key
	badNonce  bool // echo a different nonce
	badStatus string
}

func newFakeYubiCloud(t *testing.T) *fakeYubiCloud {
	t.Helper()
	f := &fakeYubiCloud{key: make([]byte, 20), id: "4711", seen: map[string]bool{}}
	_, _ = rand.Read(f.key)
	f.Server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	roots := x509.NewCertPool()
	roots.AddCert(f.Certificate())
	t.Cleanup(twofactor.SetYubicoRootCAs(roots))
	return f
}

func (f *fakeYubiCloud) sign(key []byte, kv map[string]string) string {
	keys := make([]string, 0, len(kv))
	for k := range kv {
		if k != "h" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + kv[k]
	}
	m := hmac.New(sha1.New, key)
	m.Write([]byte(strings.Join(parts, "&")))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func (f *fakeYubiCloud) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	q := r.URL.Query()
	req := map[string]string{}
	for k := range q {
		req[k] = q.Get(k)
	}
	status := "OK"
	switch {
	case r.URL.Path != "/wsapi/2.0/verify" || req["id"] != f.id:
		status = "NO_SUCH_CLIENT"
	case !hmac.Equal([]byte(f.sign(f.key, req)), []byte(req["h"])):
		status = "BAD_SIGNATURE"
	case len(req["nonce"]) < 16 || len(req["nonce"]) > 40:
		status = "MISSING_PARAMETER"
	case f.badStatus != "":
		status = f.badStatus
	case f.seen[req["otp"]]:
		status = "REPLAYED_OTP"
	}
	if status == "OK" {
		f.seen[req["otp"]] = true
	}
	resp := map[string]string{"t": "2026-06-01T12:00:00Z0123", "otp": req["otp"], "nonce": req["nonce"],
		"sl": "100", "status": status}
	if f.badNonce {
		resp["nonce"] = strings.Repeat("x", 32)
	}
	key := f.key
	if f.badSig {
		key = []byte("not the shared api key")
	}
	resp["h"] = f.sign(key, resp)
	for k, v := range resp {
		_, _ = fmt.Fprintf(w, "%s=%s\r\n", k, v)
	}
}

func (f *fakeYubiCloud) set(fn func(*fakeYubiCloud)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeYubiCloud) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeYubiCloud) configure(c *config.Config) {
	c.Lookup = config.MapLookup(map[string]string{
		"WARDEND_YUBICO_CLIENT_ID":  f.id,
		"WARDEND_YUBICO_SECRET_KEY": base64.StdEncoding.EncodeToString(f.key),
		"WARDEND_YUBICO_SERVER":     f.URL + "/wsapi/2.0/verify",
	})
}

// yubiOTP returns a fresh OTP of the key with the 12-character id.
func yubiOTP(id string) string {
	const modhex = "cbdefghijklnrtuv"
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = modhex[b[i]%16]
	}
	return id + string(b)
}

const (
	yubiKeyA = "cccccbdefghi"
	yubiKeyB = "cccccvvvvvvv"
)

type yubiResp struct {
	YubiKey struct {
		Enabled bool
		Key1    *string
		Key2    *string
		NFC     bool
	}
	UserVerificationToken string
	Object                string
}

func getYubiKey(t *testing.T, c *testutil.Client) yubiResp {
	t.Helper()
	var got yubiResp
	c.MustPostJSON("/api/two-factor/get-yubikey", pw(c), &got)
	if got.Object != "twoFactorYubiKey" || got.UserVerificationToken == "" {
		t.Fatalf("get-yubikey: %+v", got)
	}
	return got
}

func enableYubiKey(t *testing.T, c *testutil.Client, keys map[string]any) yubiResp {
	t.Helper()
	body := map[string]any{"userVerificationToken": getYubiKey(t, c).UserVerificationToken, "nfc": true}
	for k, v := range keys {
		body[k] = v
	}
	var got yubiResp
	c.MustPutJSON("/api/two-factor/yubikey", body, &got)
	return got
}

func TestYubiKeyUnconfigured(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	if st := alice.PostJSON("/api/two-factor/get-yubikey", pw(alice), nil); st != http.StatusBadRequest {
		t.Fatalf("get-yubikey without config: %d", st)
	}
	// A row left from a time it was configured is not offered at login.
	err := srv.Deps.Store.UpsertTwoFactor(t.Context(), &model.TwoFactor{ID: crypto.NewUUID(),
		UserID: alice.UserID, Type: twofactor.TypeYubiKey, Enabled: true, Data: `{"keys":["` + yubiKeyA + `"],"nfc":false}`})
	if err != nil {
		t.Fatal(err)
	}
	var list struct{ Data []map[string]any }
	alice.MustGetJSON("/api/two-factor", &list)
	if len(list.Data) != 0 {
		t.Fatalf("providers: %v", list.Data)
	}
	if st, out := alice.Login(); st != http.StatusBadRequest || strings.Contains(fmt.Sprint(out), "Two factor required") {
		t.Fatalf("login with unusable provider: %d %v", st, out)
	}
}

func TestYubiKeyLoginFlow(t *testing.T) {
	fake := newFakeYubiCloud(t)
	srv := testutil.NewServer(t, fake.configure)
	alice := srv.NewUser("alice@example.com")

	got := enableYubiKey(t, alice, map[string]any{"key1": yubiOTP(yubiKeyA)})
	if got.Object != "twoFactorYubiKeyUpdate" || !got.YubiKey.Enabled || got.YubiKey.Key1 == nil ||
		*got.YubiKey.Key1 != yubiKeyA || got.YubiKey.Key2 != nil || !got.YubiKey.NFC {
		t.Fatalf("activate: %+v", got)
	}
	if g := getYubiKey(t, alice); !g.YubiKey.Enabled || g.YubiKey.Key1 == nil || *g.YubiKey.Key1 != yubiKeyA {
		t.Fatalf("get after activate: %+v", g)
	}

	st, out := alice.Login()
	if st != http.StatusBadRequest || fmt.Sprint(out["TwoFactorProviders"]) != "[3]" {
		t.Fatalf("2FA required: %d %v", st, out)
	}
	if p2, _ := out["TwoFactorProviders2"].(map[string]any); fmt.Sprint(p2["3"]) != "map[Nfc:true]" {
		t.Fatalf("TwoFactorProviders2: %v", out["TwoFactorProviders2"])
	}

	otp := yubiOTP(yubiKeyA)
	if st, out := loginWith(alice, twoFA(3, otp)); st != http.StatusOK {
		t.Fatalf("login with OTP: %d %v", st, out)
	}
	// YubiCloud refuses the same OTP again.
	if st, out := loginWith(alice, twoFA(3, otp)); st != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("replayed OTP: %d %v", st, out)
	}

	// An OTP of a key that is not registered never reaches the server.
	before := fake.callCount()
	for _, bad := range []string{yubiOTP(yubiKeyB), "not an otp", yubiOTP(yubiKeyA)[:43], strings.ToUpper(yubiOTP(yubiKeyA))} {
		if st, _ := loginWith(alice, twoFA(3, bad)); st != http.StatusBadRequest {
			t.Fatalf("OTP %q: %d", bad, st)
		}
	}
	if n := fake.callCount(); n != before {
		t.Fatalf("server called %d times for malformed or foreign OTPs", n-before)
	}

	// Five wrong OTPs locked two-step login; wait it out.
	if st, _ := loginWith(alice, twoFA(3, yubiOTP(yubiKeyA))); st != http.StatusTooManyRequests {
		t.Fatalf("not locked: %d", st)
	}
	srv.Clock.Advance(16 * time.Minute)

	// Answers that cannot be trusted never log in. Untrusted answers are a
	// server-side failure (500, logged), an OTP the server rejects is the
	// user's (400, counted).
	for _, tc := range []struct {
		name string
		mis  func(*fakeYubiCloud)
		want int
	}{
		{"bad signature", func(f *fakeYubiCloud) { f.badSig = true }, http.StatusInternalServerError},
		{"wrong nonce", func(f *fakeYubiCloud) { f.badNonce = true }, http.StatusInternalServerError},
		{"backend error", func(f *fakeYubiCloud) { f.badStatus = "BACKEND_ERROR" }, http.StatusInternalServerError},
		{"replayed", func(f *fakeYubiCloud) { f.badStatus = "REPLAYED_OTP" }, http.StatusBadRequest},
		{"bad otp", func(f *fakeYubiCloud) { f.badStatus = "BAD_OTP" }, http.StatusBadRequest},
	} {
		fake.set(tc.mis)
		if st, out := loginWith(alice, twoFA(3, yubiOTP(yubiKeyA))); st != tc.want {
			t.Fatalf("%s: %d %v", tc.name, st, out)
		}
		fake.set(func(f *fakeYubiCloud) { f.badSig, f.badNonce, f.badStatus = false, false, "" })
	}
	if st, out := loginWith(alice, twoFA(3, yubiOTP(yubiKeyA))); st != http.StatusOK {
		t.Fatalf("login after recovery: %d %v", st, out)
	}
}

func TestYubiKeySetup(t *testing.T) {
	fake := newFakeYubiCloud(t)
	srv := testutil.NewServer(t, fake.configure)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")

	// A new key must be proven with an OTP: a bare key id is refused.
	tok := getYubiKey(t, alice).UserVerificationToken
	if st, _ := alice.ErrorMessage(http.MethodPut, "/api/two-factor/yubikey", map[string]any{"key1": yubiKeyA,
		"userVerificationToken": tok}); st != http.StatusBadRequest {
		t.Fatalf("bare key id: %d", st)
	}
	if st, _ := alice.ErrorMessage(http.MethodPut, "/api/two-factor/yubikey", map[string]any{
		"userVerificationToken": tok}); st != http.StatusBadRequest {
		t.Fatalf("no keys: %d", st)
	}
	// A rejected OTP is refused.
	fake.set(func(f *fakeYubiCloud) { f.badStatus = "BAD_OTP" })
	if st, _ := alice.ErrorMessage(http.MethodPut, "/api/two-factor/yubikey", map[string]any{"key1": yubiOTP(yubiKeyA),
		"userVerificationToken": tok}); st != http.StatusBadRequest {
		t.Fatalf("bad OTP: %d", st)
	}
	fake.set(func(f *fakeYubiCloud) { f.badStatus = "" })

	enableYubiKey(t, alice, map[string]any{"key1": yubiOTP(yubiKeyA)})
	// Sending the registered id back keeps the key; a second key is added
	// with an OTP.
	got := enableYubiKey(t, alice, map[string]any{"key1": yubiKeyA, "key2": yubiOTP(yubiKeyB)})
	if got.YubiKey.Key1 == nil || *got.YubiKey.Key1 != yubiKeyA || got.YubiKey.Key2 == nil || *got.YubiKey.Key2 != yubiKeyB {
		t.Fatalf("two keys: %+v", got)
	}
	if st, _ := loginWith(alice, twoFA(3, yubiOTP(yubiKeyB))); st != http.StatusOK {
		t.Fatalf("login with second key: %d", st)
	}

	// Cross-user: bob's token is useless for alice's keys and the other way
	// round; bob cannot add alice's key id without an OTP.
	aliceTok := getYubiKey(t, alice).UserVerificationToken
	if st := bob.PutJSON("/api/two-factor/yubikey", map[string]any{"key1": yubiOTP(yubiKeyA),
		"userVerificationToken": aliceTok}, nil); st != http.StatusBadRequest {
		t.Fatalf("bob with alice's token: %d", st)
	}
	if st := bob.Delete("/api/two-factor/yubikey", map[string]any{"userVerificationToken": aliceTok}); st != http.StatusBadRequest {
		t.Fatalf("bob deleting with alice's token: %d", st)
	}
	bobTok := getYubiKey(t, bob).UserVerificationToken
	if st := bob.PutJSON("/api/two-factor/yubikey", map[string]any{"key1": yubiKeyA,
		"userVerificationToken": bobTok}, nil); st != http.StatusBadRequest {
		t.Fatalf("bob claiming alice's key id: %d", st)
	}

	// A token issued before the keys changed cannot delete them.
	stale := getYubiKey(t, alice).UserVerificationToken
	enableYubiKey(t, alice, map[string]any{"key1": yubiKeyA})
	if st := alice.Delete("/api/two-factor/yubikey", map[string]any{"userVerificationToken": stale}); st != http.StatusBadRequest {
		t.Fatalf("stale token: %d", st)
	}
	if st := alice.Delete("/api/two-factor/yubikey", map[string]any{
		"userVerificationToken": getYubiKey(t, alice).UserVerificationToken}); st != http.StatusOK {
		t.Fatalf("delete: %d", st)
	}
	if st, out := alice.Login(); st != http.StatusOK {
		t.Fatalf("login after delete: %d %v", st, out)
	}
}
