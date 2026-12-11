package sends_test

import (
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Every reason a send cannot be reached (unknown id, disabled, expired,
// exhausted) answers the send_access grant and the legacy access endpoint
// identically, whatever the send's protection: a protected send that is not
// reachable must not answer "password required". For a reachable send the
// grant tells the client how to authenticate (password_hash_b64_required,
// email_required); official clients prompt only on those answers and
// upstream's grant validator answers the same way, so that difference is
// deliberate and not covered here.
func TestUnavailableSendsAnswerLikeUnknownIDs(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	pw := base64.StdEncoding.EncodeToString([]byte("pw-hash"))
	soon := f.srv.Clock.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	missing := base64.RawURLEncoding.EncodeToString(crypto.RandomBytes(16))
	wantSt, wantBody := f.token(missing, nil)
	wantLegacySt, wantLegacy := f.anon("POST", "/api/sends/access/"+missing, nil, nil)
	if wantSt != 400 || wantBody["send_access_error_type"] != "send_id_invalid" || wantLegacySt != 404 {
		t.Fatalf("unknown id baseline: %d %v / %d", wantSt, wantBody, wantLegacySt)
	}

	protected := map[string]any{"password": pw, "authType": 1}
	with := func(base map[string]any, more map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	cases := []struct {
		name  string
		extra map[string]any
		spend bool // use up the one allowed access first
	}{
		{"disabled", map[string]any{"disabled": true}, false},
		{"disabled with password", with(protected, map[string]any{"disabled": true}), false},
		{"expired", map[string]any{"expirationDate": soon}, false},
		{"expired with password", with(protected, map[string]any{"expirationDate": soon}), false},
		{"exhausted", map[string]any{"maxAccessCount": 1}, true},
		{"exhausted with password", with(protected, map[string]any{"maxAccessCount": 1}), true},
	}
	// Create and spend every send first, then let the expiring ones lapse.
	aids := make([]string, len(cases))
	for i, c := range cases {
		s := f.createText(alice, testutil.NewSymmetricKey(), "x", c.extra)
		aids[i] = s["accessId"].(string)
		if c.spend {
			body := map[string]any{}
			if c.extra["password"] != nil {
				body["password"] = pw
			}
			if st, _ := f.anon("POST", "/api/sends/access/"+aids[i], body, nil); st != 200 {
				t.Fatalf("%s: first access: %d", c.name, st)
			}
		}
	}
	f.srv.Clock.Advance(2 * time.Hour)
	for i, c := range cases {
		aid := aids[i]
		st, body := f.token(aid, nil)
		if st != wantSt || !reflect.DeepEqual(body, wantBody) {
			t.Errorf("%s: grant: %d %v, unknown id gives %d %v", c.name, st, body, wantSt, wantBody)
		}
		st, body = f.anon("POST", "/api/sends/access/"+aid, nil, nil)
		if st != wantLegacySt || !reflect.DeepEqual(body, wantLegacy) {
			t.Errorf("%s: legacy: %d %v, unknown id gives %d %v", c.name, st, body, wantLegacySt, wantLegacy)
		}
	}
}
