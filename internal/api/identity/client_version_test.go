package identity

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
)

// The version comparison reads an untrusted header: anything that is not a
// clean dotted number must be refused, never read as "new enough".
func TestVersionAtLeast(t *testing.T) {
	minVer := [3]int{2026, 10, 1}
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"2026.10.1", true},
		{"2026.10.2", true},
		{"2026.11.0", true},
		{"2027.1.0", true},
		{"2026.10", false}, // missing patch counts as 0
		{"2026.10.0", false},
		{"2026.9.99", false},
		{"2025.12.31", false},
		{"2026.10.1-beta", true}, // pre-release suffix is ignored
		{"2026.10.0-rc1", false},
		{"2026", false},
		{"", false},
		{"abc", false},
		{"2026.x.1", false},
		{"2026.10.1.7", true}, // extra components are ignored
		{"-2026.10.1", false},
		{"99999999999999999999.0.0", false}, // overflow is a parse error, not "huge"
	} {
		if got := versionAtLeast(tc.v, minVer); got != tc.want {
			t.Errorf("versionAtLeast(%q) = %v, want %v", tc.v, got, tc.want)
		}
	}
}

func FuzzVersionAtLeast(f *testing.F) {
	for _, s := range []string{"2026.10.1", "", "1.2", "a.b.c", "1.2.3-x", "....", "-1.-1.-1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		// Must not panic; a version below the minimum in every component
		// must never pass.
		if versionAtLeast(v, [3]int{1 << 30, 0, 0}) && len(v) < 10 {
			t.Fatalf("%q accepted as at least 2^30", v)
		}
	})
}

// Accounts with the v2 key format (private key "7.") must be refused by a
// client that cannot read it; older accounts keep working with any client.
func TestCheckClientVersion(t *testing.T) {
	two, one := 2, 1
	v7, v2key := "7.abc", "2.abc"
	v2User := &model.User{SecurityVersion: &two, PrivateKey: &v7}
	for _, tc := range []struct {
		name    string
		user    *model.User
		header  *string
		device  string
		wantErr string // OAuth error code, "" for success
	}{
		{"no security version", &model.User{PrivateKey: &v7}, nil, "", ""},
		{"security version 1", &model.User{SecurityVersion: &one, PrivateKey: &v7}, nil, "", ""},
		{"v1 key format", &model.User{SecurityVersion: &two, PrivateKey: &v2key}, nil, "", ""},
		{"no private key", &model.User{SecurityVersion: &two}, nil, "", ""},
		{"header missing", v2User, nil, "", "version_header_missing"},
		{"header empty", v2User, ptr(""), "", "version_header_missing"},
		{"too old", v2User, ptr("2026.9.0"), "", "invalid_client_version"},
		{"garbage", v2User, ptr("latest"), "", "invalid_client_version"},
		{"new enough", v2User, ptr("2026.10.1"), "", ""},
		{"desktop needs one patch more", v2User, ptr("2026.10.1"), "6", "invalid_client_version"},
		{"desktop new enough", v2User, ptr("2026.10.2"), "6", ""},
		{"unparsable device type is not desktop", v2User, ptr("2026.10.1"), "x", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/identity/connect/token", http.NoBody)
			if tc.header != nil {
				r.Header.Set("Bitwarden-Client-Version", *tc.header)
			}
			err := CheckClientVersion(tc.user, r, httpx.Form{"devicetype": tc.device}) // form keys are stored normalised
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			var he *httpx.Error
			if !errors.As(err, &he) || he.Status != http.StatusBadRequest {
				t.Fatalf("err = %v, want a 400", err)
			}
			if body, _ := he.Body.(map[string]any); body["error"] != tc.wantErr {
				t.Fatalf("error code %v, want %s", body["error"], tc.wantErr)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }
