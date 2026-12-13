// Package testutil runs a real wardend server for HTTP-level tests and
// provides a client that does the same cryptography as the official
// clients.
//
// Typical use:
//
//	func TestSomething(t *testing.T) {
//		srv := testutil.NewServer(t)                 // temp db, fake clock, recording mailer
//		alice := srv.NewClient("alice@example.com")  // fresh keys, nothing sent yet
//		alice.MustRegister()                         // send-verification-email + register/finish
//		alice.MustLogin()                            // password grant, stores access/refresh token
//
//		var profile map[string]any
//		alice.MustGetJSON("/api/accounts/profile", &profile)
//
//		bob := srv.NewUser("bob@example.com")        // NewClient + MustRegister + MustLogin
//		status := bob.GetJSON("/api/ciphers/"+id, nil)
//		if status != http.StatusNotFound { ... }      // cross-user access must fail
//
//		name := alice.UserKey.EncryptString("my login") // type-2 EncString with the user key
//	}
//
// Options adjust the config before the server is built:
//
//	srv := testutil.NewServer(t, func(c *config.Config) { c.SignupsAllowed = false })
//
// srv.Mailer records mails (srv.Mailer.Last("VerifyEmail", email) gives the
// token) even when SMTP is configured (the mail module keeps the injected
// recording mailer, so tests run with mail enabled and still read tokens), srv.Notifier records pushes, srv.Clock is a clock.Fake shared by
// JWTs, the store and rate limiters (srv.Clock.Advance to expire tokens),
// srv.Deps gives direct access to the store for setup and assertions.
//
// The database is SQLite in a temp dir, or a fresh PostgreSQL schema when
// WARDEND_TEST_DATABASE_URL is set (see internal/db/dbtest).
//
// Defaults favour speed: low KDF iteration counts (5000 client, 1000 server)
// and rate limits high enough not to trigger. Tests about limits set their
// own values through an option.
package testutil

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/db/dbtest"
	"github.com/JanWelker/wardend/internal/server"
)

// Epoch is the fake clock's start time.
var Epoch = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// Test KDF settings.
const (
	ClientKDFIter      = 5000
	PasswordIterations = 1000
)

// Well-formed encrypted strings for tests that only need a value the server
// accepts: symmetric (type 2, 16-byte IV, 32-byte MAC) and RSA (type 4).
const (
	EncSym  = "2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	EncSym2 = "2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydB==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	EncRSA  = "4.QmFzZTY0UGFydA=="
	EncRSA2 = "4.QmFzZTY0UGFydB=="
)

// Server is a running test server.
type Server struct {
	*httptest.Server
	T        testing.TB
	Deps     *app.Deps
	Config   *config.Config
	Mailer   *app.RecordingMailer
	Notifier *app.RecordingNotifier
	Clock    *clock.Fake
	App      *server.Server
}

// TestConfig returns the config NewServer starts from.
func TestConfig(t testing.TB) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	if dbtest.Postgres() {
		cfg.DatabaseURL = dbtest.SchemaURL(t)
	}
	cfg.SignupsAllowed = true
	cfg.PasswordIterations = PasswordIterations
	cfg.ClientKDFIter = ClientKDFIter
	high := config.RateLimit{PerMinute: 100_000, Burst: 100_000}
	cfg.LoginRateLimit, cfg.UnauthRateLimit, cfg.AdminRateLimit, cfg.TwoFactorRateLimit = high, high, high, high
	cfg.LoginAccountRateLimit = high
	cfg.MailPerRecipientPerHour, cfg.MailUnauthPerHour = 1000, 1_000_000
	return cfg
}

// NewServer starts a server on a temp-dir database. The server is closed
// when the test ends.
func NewServer(t testing.TB, opts ...func(*config.Config)) *Server {
	t.Helper()
	return NewServerWith(t, Options{}, opts...)
}

// Options are wiring options beyond config.
type Options struct {
	// SkipModules leaves modules unregistered (see server.Options), e.g. to
	// test a hook contract with a fake provider: NewServerWith(t,
	// Options{SkipModules: []string{"twofactor"}}).
	SkipModules []string
	// Log replaces the server's logger (default: warnings and above into the
	// test log), e.g. to read security log lines.
	Log *slog.Logger
}

// NewServerWith is NewServer with wiring options.
func NewServerWith(t testing.TB, o Options, opts ...func(*config.Config)) *Server {
	t.Helper()
	cfg := TestConfig(t)
	for _, o := range opts {
		o(cfg)
	}
	clk := clock.NewFake(Epoch)
	mailer := &app.RecordingMailer{}
	notifier := &app.RecordingNotifier{}
	log := slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if o.Log != nil {
		log = o.Log
	}
	srv, err := server.New(context.Background(), cfg, server.Options{Log: log, Clock: clk, Mailer: mailer, Notifier: notifier,
		SkipModules: o.SkipModules})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	hs := httptest.NewServer(srv.Handler)
	t.Cleanup(func() {
		hs.Close()
		srv.Close()
	})
	return &Server{Server: hs, T: t, Deps: srv.Deps, Config: cfg, Mailer: mailer, Notifier: notifier, Clock: clk, App: srv}
}

type testWriter struct{ t testing.TB }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// Client acts like an official client for one account.
type Client struct {
	Srv        *Server
	T          testing.TB
	Email      string
	Password   string
	Name       string
	KDFIter    int
	DeviceID   string
	DeviceType int

	MasterKey     []byte
	StretchedKey  SymmetricKey
	UserKey       SymmetricKey
	RSA           *rsa.PrivateKey
	ProtectedKey  string // user key wrapped with the stretched master key ("key")
	EncPrivateKey string // private key wrapped with the user key
	PublicKey     string // base64 SPKI
	UserID        string
	AccessToken   string
	RefreshToken  string
	ExtraHeaders  http.Header
}

// NewClient returns a client with fresh key material for email. Nothing is
// sent to the server.
func (s *Server) NewClient(email string) *Client {
	c := &Client{
		Srv: s, T: s.T, Email: strings.ToLower(email), Password: "correct horse battery staple " + email,
		KDFIter: ClientKDFIter, DeviceID: crypto.NewUUID(), DeviceType: 9, // Chrome browser
		ExtraHeaders: http.Header{},
	}
	c.deriveKeys()
	c.UserKey = NewSymmetricKey()
	c.ProtectedKey = c.StretchedKey.Encrypt(c.UserKey.Bytes())
	rk := NewRSAKey()
	c.RSA = rk
	c.PublicKey = PublicKeyB64(rk)
	c.EncPrivateKey = c.UserKey.Encrypt(PrivateKeyDER(rk))
	return c
}

func (c *Client) deriveKeys() {
	c.MasterKey = MasterKey(c.Password, c.Email, c.KDFIter)
	c.StretchedKey = StretchMasterKey(c.MasterKey)
}

// NewUser registers and logs in a client.
func (s *Server) NewUser(email string) *Client {
	c := s.NewClient(email)
	c.MustRegister()
	c.MustLogin()
	return c
}

// PasswordHash returns the master password hash the client sends.
func (c *Client) PasswordHash() string { return MasterPasswordHash(c.MasterKey, c.Password) }

// RegisterBody returns the register/finish body for token.
func (c *Client) RegisterBody(token string) map[string]any {
	kdf := map[string]any{"kdfType": 0, "iterations": c.KDFIter}
	return map[string]any{
		"email":                  c.Email,
		"emailVerificationToken": token,
		"masterPasswordHint":     nil,
		"masterPasswordAuthentication": map[string]any{
			"kdf": kdf, "salt": c.Email, "masterPasswordAuthenticationHash": c.PasswordHash(),
		},
		"masterPasswordUnlock": map[string]any{
			"kdf": kdf, "salt": c.Email, "masterKeyWrappedUserKey": c.ProtectedKey,
		},
		"userAsymmetricKeys": map[string]any{"publicKey": c.PublicKey, "encryptedPrivateKey": c.EncPrivateKey},
	}
}

// Register runs the current two-step registration and returns the status of
// the final request.
func (c *Client) Register() (int, error) {
	var tok string
	st := c.PostJSON("/identity/accounts/register/send-verification-email",
		map[string]any{"email": c.Email, "name": c.Name, "receiveMarketingEmails": false}, &tok)
	if st != http.StatusOK {
		return st, fmt.Errorf("send-verification-email: status %d", st)
	}
	st = c.PostJSON("/identity/accounts/register/finish", c.RegisterBody(tok), nil)
	if st != http.StatusOK {
		return st, fmt.Errorf("register/finish: status %d", st)
	}
	return st, nil
}

// MustRegister registers or fails the test.
func (c *Client) MustRegister() {
	c.T.Helper()
	if _, err := c.Register(); err != nil {
		c.T.Fatalf("register %s: %v", c.Email, err)
	}
}

// LoginForm returns the password-grant form.
func (c *Client) LoginForm() url.Values {
	return url.Values{
		"grant_type":       {"password"},
		"username":         {c.Email},
		"password":         {c.PasswordHash()},
		"scope":            {"api offline_access"},
		"client_id":        {"web"},
		"deviceType":       {fmt.Sprint(c.DeviceType)},
		"deviceIdentifier": {c.DeviceID},
		"deviceName":       {"test"},
	}
}

// Token posts form to /identity/connect/token and decodes the JSON answer.
func (c *Client) Token(form url.Values) (status int, out map[string]any) {
	c.T.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, c.Srv.URL+"/identity/connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		c.T.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range c.ExtraHeaders {
		req.Header[k] = v
	}
	resp, err := c.Srv.Client().Do(req)
	if err != nil {
		c.T.Fatal(err)
	}
	defer resp.Body.Close()
	_ = json.NewDecoder(resp.Body).Decode(&out) // non-JSON answers leave out nil
	return resp.StatusCode, out
}

// Login performs a password login and stores the tokens.
func (c *Client) Login() (status int, out map[string]any) {
	c.T.Helper()
	st, out := c.Token(c.LoginForm())
	if st == http.StatusOK {
		c.AccessToken, _ = out["access_token"].(string)
		c.RefreshToken, _ = out["refresh_token"].(string)
		if k, ok := out["Key"].(string); ok {
			// Verify the server returned our protected key unchanged.
			if b, err := c.StretchedKey.Decrypt(k); err == nil {
				c.UserKey = SymmetricKeyFromBytes(b)
			} else {
				c.T.Errorf("login: cannot decrypt returned Key: %v", err)
			}
		}
		var p struct {
			ID string `json:"id"`
		}
		if c.GetJSON("/api/accounts/profile", &p) == http.StatusOK {
			c.UserID = p.ID
		}
	}
	return st, out
}

// MustLogin logs in or fails the test.
func (c *Client) MustLogin() map[string]any {
	c.T.Helper()
	st, out := c.Login()
	if st != http.StatusOK {
		c.T.Fatalf("login %s: status %d: %v", c.Email, st, out)
	}
	return out
}

// Refresh uses the refresh token and stores the new tokens.
func (c *Client) Refresh() (status int, out map[string]any) {
	c.T.Helper()
	st, out := c.Token(url.Values{"grant_type": {"refresh_token"}, "client_id": {"web"}, "refresh_token": {c.RefreshToken}})
	if st == http.StatusOK {
		c.AccessToken, _ = out["access_token"].(string)
		c.RefreshToken, _ = out["refresh_token"].(string)
	}
	return st, out
}

// Do sends an authenticated request. body may be nil, an io.Reader or any
// value encoded as JSON. The caller closes the response body.
func (c *Client) Do(method, path string, body any) *http.Response {
	c.T.Helper()
	var r io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case io.Reader:
		// A raw body is JSON unless the caller's ExtraHeaders say otherwise
		// (multipart uploads): JSON routes refuse a body of another type.
		r, ct = b, "application/json"
	default:
		buf, err := json.Marshal(b)
		if err != nil {
			c.T.Fatal(err)
		}
		r, ct = bytes.NewReader(buf), "application/json"
	}
	req, err := http.NewRequestWithContext(context.Background(), method, c.Srv.URL+path, r)
	if err != nil {
		c.T.Fatal(err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if c.AccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.AccessToken)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Bitwarden-Client-Name", "web")
	req.Header.Set("Bitwarden-Client-Version", "2026.11.0")
	for k, v := range c.ExtraHeaders {
		req.Header[k] = v
	}
	resp, err := c.Srv.Client().Do(req)
	if err != nil {
		c.T.Fatal(err)
	}
	return resp
}

// JSON sends a request and decodes a JSON response into out (if non-nil
// and the status is 2xx). Returns the status.
func (c *Client) JSON(method, path string, in, out any) int {
	c.T.Helper()
	resp := c.Do(method, path, in)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode/100 == 2 && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			c.T.Fatalf("%s %s: decode %q: %v", method, path, b, err)
		}
	}
	return resp.StatusCode
}

// GetJSON is JSON with GET.
func (c *Client) GetJSON(path string, out any) int {
	c.T.Helper()
	return c.JSON(http.MethodGet, path, nil, out)
}

// PostJSON is JSON with POST.
func (c *Client) PostJSON(path string, in, out any) int {
	c.T.Helper()
	return c.JSON(http.MethodPost, path, in, out)
}

// PutJSON is JSON with PUT.
func (c *Client) PutJSON(path string, in, out any) int {
	c.T.Helper()
	return c.JSON(http.MethodPut, path, in, out)
}

// Delete sends DELETE and returns the status.
func (c *Client) Delete(path string, in any) int {
	c.T.Helper()
	return c.JSON(http.MethodDelete, path, in, nil)
}

// MustGetJSON fails the test unless GET returns 200.
func (c *Client) MustGetJSON(path string, out any) {
	c.T.Helper()
	if st := c.GetJSON(path, out); st != http.StatusOK {
		c.T.Fatalf("GET %s: status %d", path, st)
	}
}

// MustPostJSON fails the test unless POST returns 200.
func (c *Client) MustPostJSON(path string, in, out any) {
	c.T.Helper()
	if st := c.PostJSON(path, in, out); st != http.StatusOK {
		c.T.Fatalf("POST %s: status %d", path, st)
	}
}

// ErrorMessage sends a request and returns status and the Bitwarden error
// message (errorModel.message, ErrorModel.Message or message).
func (c *Client) ErrorMessage(method, path string, in any) (status int, msg string) {
	c.T.Helper()
	resp := c.Do(method, path, in)
	defer resp.Body.Close()
	var e map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&e) // an unparsable body yields an empty message
	return resp.StatusCode, ErrorText(e)
}

// ErrorText extracts the client-visible message of an error body.
func ErrorText(e map[string]any) string {
	for _, k := range []string{"errorModel", "ErrorModel"} {
		if m, ok := e[k].(map[string]any); ok {
			for _, mk := range []string{"message", "Message"} {
				if s, ok := m[mk].(string); ok {
					return s
				}
			}
		}
	}
	if s, ok := e["message"].(string); ok {
		return s
	}
	return ""
}

// MustPutJSON fails the test unless PUT returns 200.
func (c *Client) MustPutJSON(path string, in, out any) {
	c.T.Helper()
	if st := c.PutJSON(path, in, out); st != http.StatusOK {
		c.T.Fatalf("PUT %s: status %d", path, st)
	}
}

// LogoutPushes returns how many LogOut pushes were sent for userID.
func (s *Server) LogoutPushes(userID string) int {
	n := 0
	for _, x := range s.Notifier.Recorded() {
		if x.Type == app.LogOut && len(x.UserIDs) == 1 && x.UserIDs[0] == userID {
			n++
		}
	}
	return n
}

// RequireLogoutPush fails the test unless a LogOut push for userID was sent
// since the count before was taken.
func (s *Server) RequireLogoutPush(t testing.TB, userID string, before int) {
	t.Helper()
	if s.LogoutPushes(userID) <= before {
		t.Errorf("no LogOut push for user %s", userID)
	}
}

// Multipart sends an authenticated multipart/form-data POST with the given
// fields and one file part named fileField, and returns the status.
func (c *Client) Multipart(path string, fields map[string]string, fileField, fileName string, data []byte) int {
	c.T.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			c.T.Fatal(err)
		}
	}
	fw, err := mw.CreateFormFile(fileField, fileName)
	if err != nil {
		c.T.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		c.T.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		c.T.Fatal(err)
	}
	c.ExtraHeaders.Set("Content-Type", mw.FormDataContentType())
	defer c.ExtraHeaders.Del("Content-Type")
	resp := c.Do(http.MethodPost, path, &buf)
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// UploadAttachment adds an attachment to a cipher the way current clients
// do (attachment/v2 metadata, then the encrypted file) and returns its id.
// fileKey is the attachment key wrapped with key; data are the file bytes as
// stored (the caller encrypts them).
func (c *Client) UploadAttachment(cipherID string, key SymmetricKey, fileName string, data []byte) string {
	c.T.Helper()
	var a struct {
		AttachmentID string `json:"attachmentId"`
		URL          string `json:"url"`
	}
	c.MustPostJSON("/api/ciphers/"+cipherID+"/attachment/v2", map[string]any{
		"key": key.Encrypt(NewSymmetricKey().Bytes()), "fileName": key.EncryptString(fileName), "fileSize": len(data),
	}, &a)
	if st := c.Multipart("/api"+a.URL, nil, "data", "file", data); st/100 != 2 {
		c.T.Fatalf("upload attachment: %d", st)
	}
	return a.AttachmentID
}

// Download fetches a URL the server handed out (signed download links)
// without credentials and returns status and body. Only the path and query
// are used: the configured domain is not the test server's address.
func (s *Server) Download(link string) (status int, body []byte) {
	s.T.Helper()
	u, err := url.Parse(link)
	if err != nil {
		s.T.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, s.URL+u.RequestURI(), http.NoBody)
	if err != nil {
		s.T.Fatal(err)
	}
	resp, err := s.Client().Do(req)
	if err != nil {
		s.T.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		s.T.Fatal(err)
	}
	return resp.StatusCode, b
}

// Eventually polls cond every few milliseconds until it returns true and
// fails the test with "timed out waiting for <what>" after timeout (5 s when
// zero). Use it to wait for something that is bound to happen; never to show
// that something did not. cond runs on the test goroutine, so state it reads
// from server goroutines needs atomics or a lock.
func Eventually(t testing.TB, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}
