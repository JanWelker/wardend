package notify_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
)

// M2 regression (was PoC TestPoCAccessTokenToSession): a thief holding only
// an access token created an auth request for the token's own device,
// approved it with that same token and logged in, getting a fresh session
// with a refresh token without ever knowing the master password.
func TestSelfApprovedAuthRequestRefused(t *testing.T) {
	srv := testutil.NewServer(t)
	v := srv.NewUser("v@example.com")
	thief := srv.NewClient("v@example.com")
	thief.AccessToken = v.AccessToken
	var devs struct {
		Data []struct {
			Identifier string `json:"identifier"`
		} `json:"data"`
	}
	thief.MustGetJSON("/api/devices", &devs)
	devID := devs.Data[0].Identifier

	code := crypto.RandomAlnum(25)
	anon := srv.NewClient("v@example.com")
	anon.ExtraHeaders.Set("Device-Type", "9")
	anon.DeviceID = devID
	var ar struct {
		ID string `json:"id"`
	}
	if st := anon.PostJSON("/api/auth-requests", map[string]any{"email": v.Email, "accessCode": code,
		"deviceIdentifier": devID, "publicKey": anon.PublicKey}, &ar); st != http.StatusOK {
		t.Fatalf("create %d", st)
	}
	key, err := testutil.RSAEncrypt(anon.PublicKey, crypto.RandomBytes(64))
	if err != nil {
		t.Fatal(err)
	}
	if st := thief.PutJSON("/api/auth-requests/"+ar.ID, map[string]any{"deviceIdentifier": devID,
		"key": key, "requestApproved": true}, nil); st != http.StatusBadRequest {
		t.Fatalf("self-approval accepted: %d", st)
	}
	f := anon.LoginForm()
	f.Set("password", code)
	f.Set("authRequest", ar.ID)
	if st, out := anon.Token(f); st == http.StatusOK {
		t.Fatalf("login through a self-approved request: %v", out)
	}
}

// The approved request only logs in the device that created it, and the
// approval must carry an RSA-encrypted key.
func TestAuthRequestBoundToRequestingDevice(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)
	p := request(t, srv, dev1)

	for _, bad := range []string{"4.garbage", "2.aGVsbG8=|aGVsbG8=|aGVsbG8=", "4." + crypto.RandomToken(64)} {
		body := approveBody(dev2, p.priv.pub, t)
		body["key"] = bad
		if st := dev2.PutJSON("/api/auth-requests/"+p.id, body, nil); st != http.StatusBadRequest {
			t.Fatalf("approval with key %q: %d", bad, st)
		}
	}
	if st := dev2.PutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), nil); st != http.StatusOK {
		t.Fatalf("approve: %d", st)
	}
	// Another device presenting the right code and id is refused.
	other := *dev1
	other.DeviceID = crypto.NewUUID()
	f := p.loginForm()
	f.Set("deviceIdentifier", other.DeviceID)
	if st, _ := other.Token(f); st != http.StatusBadRequest {
		t.Fatalf("auth request used by another device: %d", st)
	}
	if st, out := dev1.Token(p.loginForm()); st != http.StatusOK {
		t.Fatalf("requesting device login: %d %v", st, out)
	}
}
