// Command wardend-e2e registers an account on a running wardend server the
// way an official client does (client-side KDF and key generation, only the
// master password hash and wrapped keys leave the process) and then logs in
// to prove the account works. It is used by CI after the container starts.
//
//	BW_PASSWORD=... wardend-e2e register --server http://127.0.0.1:8080 \
//	    --email e2e@example.invalid --password-env BW_PASSWORD
//
// Exit status 0 only if registration and login both succeeded. The password,
// keys and tokens are never printed.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	var run func([]string, io.Writer) error
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "register":
			run = register
		case "fake-oidc":
			run = fakeOIDC
		case "sso-browser":
			run = ssoBrowser
		}
	}
	if run == nil {
		fmt.Fprintln(os.Stderr, "usage: wardend-e2e register --server URL --email EMAIL --password-env VAR [--verification-token TOKEN]\n       wardend-e2e fake-oidc --listen ADDR [--issuer URL] --email EMAIL\n       wardend-e2e sso-browser [--cacert FILE] HUB_URL")
		os.Exit(2)
	}
	if err := run(os.Args[2:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "wardend-e2e: FAIL:", err)
		os.Exit(1)
	}
}

func register(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	server := fs.String("server", "http://127.0.0.1:8000", "base URL of the server")
	email := fs.String("email", "", "account email")
	pwEnv := fs.String("password-env", "BW_PASSWORD", "name of the environment variable holding the master password")
	iterations := fs.Int("kdf-iterations", 600000, "PBKDF2 iterations for the new account (the server must accept them)")
	token := fs.String("verification-token", "", "email verification token, when the server verifies email addresses")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pw := os.Getenv(*pwEnv)
	if *email == "" || pw == "" {
		return fmt.Errorf("--email and a non-empty $%s are required", *pwEnv)
	}
	base := strings.TrimRight(*server, "/")
	c := &client{base: base, http: &http.Client{Timeout: 30 * time.Second}}
	*email = strings.ToLower(strings.TrimSpace(*email))

	// The server answers prelogin for an unknown email with a random but
	// plausible KDF (anti-enumeration), so a new account must not take its
	// settings from there: a real client registers with its own default.
	pre := struct {
		Kdf           int `json:"kdf"`
		KdfIterations int `json:"kdfIterations"`
	}{0, *iterations}
	if pre.KdfIterations < 100000 {
		return errors.New("--kdf-iterations must be at least 100000")
	}

	masterKey, err := pbkdf2.Key(sha256.New, pw, []byte(*email), pre.KdfIterations, 32)
	if err != nil {
		return err
	}
	hashRaw, err := pbkdf2.Key(sha256.New, string(masterKey), []byte(pw), 1, 32)
	if err != nil {
		return err
	}
	pwHash := base64.StdEncoding.EncodeToString(hashRaw)
	encKey, _ := hkdf.Expand(sha256.New, masterKey, "enc", 32)
	macKey, _ := hkdf.Expand(sha256.New, masterKey, "mac", 32)
	stretched := symKey{encKey, macKey}

	userKey := symKey{randBytes(32), randBytes(32)}
	wrapped := stretched.encrypt(append(append([]byte{}, userKey.enc...), userKey.mac...))
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	privDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	pub := base64.StdEncoding.EncodeToString(pubDER)
	encPriv := userKey.encrypt(privDER)

	// Step 1: ask for a registration token. Without mail the server returns
	// it directly; with SIGNUPS_VERIFY it mails it (204) and the caller must
	// pass it in.
	tok := *token
	if tok == "" {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/identity/accounts/register/send-verification-email",
			strings.NewReader(mustJSON(map[string]any{"email": *email, "name": "", "receiveMarketingEmails": false})))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := c.http.Do(req)
		if err != nil {
			return fmt.Errorf("send-verification-email: %w", err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
			if err := json.Unmarshal(body, &tok); err != nil || tok == "" {
				return errors.New("send-verification-email: unexpected response")
			}
		case http.StatusNoContent:
			return errors.New("the server verifies email addresses by mail; re-run with --verification-token")
		default:
			return fmt.Errorf("send-verification-email: HTTP %d (%s)", resp.StatusCode, errMsg(body))
		}
	}
	fmt.Fprintln(out, "verification token obtained")

	kdf := map[string]any{"kdfType": 0, "iterations": pre.KdfIterations}
	finish := map[string]any{
		"email": *email, "emailVerificationToken": tok, "masterPasswordHint": nil,
		"masterPasswordAuthentication": map[string]any{"kdf": kdf, "salt": *email, "masterPasswordAuthenticationHash": pwHash},
		"masterPasswordUnlock":         map[string]any{"kdf": kdf, "salt": *email, "masterKeyWrappedUserKey": wrapped},
		"userAsymmetricKeys":           map[string]any{"publicKey": pub, "encryptedPrivateKey": encPriv},
	}
	if err := c.json("POST", "/identity/accounts/register/finish", finish, nil, 200); err != nil {
		return fmt.Errorf("register/finish: %w", err)
	}
	fmt.Fprintln(out, "registered", *email)

	// Now that the account exists prelogin must report the KDF we registered.
	var post struct {
		Kdf           int `json:"kdf"`
		KdfIterations int `json:"kdfIterations"`
	}
	if err := c.json("POST", "/identity/accounts/prelogin", map[string]any{"email": *email}, &post, 200); err != nil {
		return fmt.Errorf("prelogin: %w", err)
	}
	if post.Kdf != 0 || post.KdfIterations != pre.KdfIterations {
		return errors.New("prelogin after registration reports different KDF settings")
	}
	fmt.Fprintf(out, "prelogin ok (PBKDF2, %d iterations)\n", post.KdfIterations)

	// Log in exactly as a client does and check the returned key unwraps.
	form := url.Values{
		"grant_type": {"password"}, "username": {*email}, "password": {pwHash}, "scope": {"api offline_access"},
		"client_id": {"web"}, "deviceType": {"9"}, "deviceIdentifier": {newUUID()}, "deviceName": {"wardend-e2e"},
	}
	treq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/identity/connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	treq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(treq)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("login: HTTP %d (%s)", resp.StatusCode, errMsg(body))
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		Key         string `json:"Key"`
	}
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" {
		return errors.New("login: no access token in response")
	}
	if tr.Key != wrapped {
		return errors.New("login: server returned a different protected key")
	}
	fmt.Fprintln(out, "login ok, protected key round-trips")

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/api/accounts/profile", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+tr.AccessToken)
	pr, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("profile: %w", err)
	}
	pr.Body.Close()
	if pr.StatusCode != http.StatusOK {
		return fmt.Errorf("profile: HTTP %d", pr.StatusCode)
	}
	fmt.Fprintln(out, "profile ok")
	return nil
}

type client struct {
	base string
	http *http.Client
}

func (c *client) json(method, path string, in, out any, want int) error {
	req, err := http.NewRequestWithContext(context.Background(), method, c.base+path, strings.NewReader(mustJSON(in)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != want {
		return fmt.Errorf("HTTP %d (%s)", resp.StatusCode, errMsg(body))
	}
	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

// errMsg extracts the server's message without echoing arbitrary bodies.
func errMsg(b []byte) string {
	var e struct {
		Message          string `json:"message"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(b, &e)
	m := e.Message
	if m == "" {
		m = e.ErrorDescription
	}
	if len(m) > 200 {
		m = m[:200]
	}
	return m
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func newUUID() string {
	b := randBytes(16)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// symKey is an AES-256-CBC + HMAC-SHA256 key pair (EncString type 2).
type symKey struct{ enc, mac []byte }

func (k symKey) encrypt(plain []byte) string {
	iv := randBytes(16)
	pad := 16 - len(plain)%16
	buf := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	block, err := aes.NewCipher(k.enc)
	if err != nil {
		panic(err)
	}
	ct := make([]byte, len(buf))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, buf)
	m := hmac.New(sha256.New, k.mac)
	m.Write(iv)
	m.Write(ct)
	b64 := base64.StdEncoding.EncodeToString
	return "2." + b64(iv) + "|" + b64(ct) + "|" + b64(m.Sum(nil))
}
