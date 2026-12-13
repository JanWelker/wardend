package httpx

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type decTarget struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

func statusOf(t *testing.T, err error) int {
	t.Helper()
	var he *Error
	if !errors.As(err, &he) {
		t.Fatalf("not an *Error: %v", err)
	}
	return he.Status
}

func jsonReq(body string) (*httptest.ResponseRecorder, *http.Request) {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return httptest.NewRecorder(), r
}

func TestDecodeJSON(t *testing.T) {
	nested := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	tests := []struct {
		name   string
		body   string
		limit  int64
		status int // 0 = success
		want   decTarget
	}{
		{"valid", `{"name":"a","n":3}`, 0, 0, decTarget{"a", 3}},
		{"surrounding whitespace", " \n{\"name\":\"a\"}\n ", 0, 0, decTarget{"a", 0}},
		{"unknown fields ignored", `{"name":"a","extra":{"x":[1,2]}}`, 0, 0, decTarget{"a", 0}},
		{"empty", ``, 0, 400, decTarget{}},
		{"whitespace only", "  \n", 0, 400, decTarget{}},
		{"trailing garbage", `{"name":"a"} x`, 0, 400, decTarget{}},
		{"trailing second object", `{"name":"a"}{"name":"b"}`, 0, 400, decTarget{}},
		{"trailing comma", `{"name":"a"},`, 0, 400, decTarget{}},
		{"truncated", `{"name":`, 0, 400, decTarget{}},
		{"wrong type", `{"n":"x"}`, 0, 400, decTarget{}},
		{"too large", `{"name":"` + strings.Repeat("a", 100) + `"}`, 50, 413, decTarget{}},
		{"exact limit ok", `{"n":1}`, 7, 0, decTarget{N: 1}},
		{"nested 65 rejected", nested(65), 0, 400, decTarget{}},
		{"nested 1000 rejected", nested(1000), 0, 400, decTarget{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, r := jsonReq(tt.body)
			var got decTarget
			err := DecodeJSON(w, r, tt.limit, &got)
			if tt.status == 0 {
				if err != nil {
					t.Fatal(err)
				}
				if got != tt.want {
					t.Errorf("got %+v", got)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
			if s := statusOf(t, err); s != tt.status {
				t.Errorf("status %d want %d", s, tt.status)
			}
		})
	}
}

func TestDecodeJSONDepthBoundary(t *testing.T) {
	var v any
	ok := strings.Repeat("[", 64) + strings.Repeat("]", 64)
	if err := DecodeJSONBytes([]byte(ok), &v); err != nil {
		t.Errorf("depth 64 should pass: %v", err)
	}
	bad := strings.Repeat("[", 65) + strings.Repeat("]", 65)
	if err := DecodeJSONBytes([]byte(bad), &v); err == nil {
		t.Error("depth 65 should fail")
	}
	// Brackets inside strings do not count.
	inStr := `{"a":"` + strings.Repeat("[", 500) + `\"` + strings.Repeat("[", 500) + `"}`
	if err := DecodeJSONBytes([]byte(inStr), &v); err != nil {
		t.Errorf("brackets in strings: %v", err)
	}
}

func TestDecodeJSONContentLengthTooLarge(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{}`))
	r.ContentLength = 1 << 30 // lying / large declared length
	var v map[string]any
	err := DecodeJSON(httptest.NewRecorder(), r, 1024, &v)
	if err == nil || statusOf(t, err) != 413 {
		t.Errorf("err = %v", err)
	}
}

func TestDecodeJSONUnknownLengthStillLimited(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat(" ", 5000)+`{}`))
	r.ContentLength = -1
	var v map[string]any
	err := DecodeJSON(httptest.NewRecorder(), r, 1000, &v)
	if err == nil || statusOf(t, err) != 413 {
		t.Errorf("err = %v", err)
	}
}

func TestDecodeJSONErrorDoesNotLeakDetails(t *testing.T) {
	var v decTarget
	err := DecodeJSONBytes([]byte(`{"n":"secret-ish"}`), &v)
	var he *Error
	if !errors.As(err, &he) {
		t.Fatal(err)
	}
	if strings.Contains(he.Message, "secret-ish") {
		t.Errorf("client message leaks decode details: %q", he.Message)
	}
	if he.Err == nil {
		t.Error("cause should be kept for logging")
	}
}

func formReq(ct, body string) (*httptest.ResponseRecorder, *http.Request) {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	return httptest.NewRecorder(), r
}

func TestDecodeForm(t *testing.T) {
	const ct = "application/x-www-form-urlencoded"
	t.Run("key normalisation", func(t *testing.T) {
		w, r := formReq(ct, "grant_type=password&Client_Id=web&USERNAME=a%40b.c")
		f, err := DecodeForm(w, r, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"grant_type", "GrantType", "granttype", "GRANT_TYPE"} {
			if f.Get(k) != "password" {
				t.Errorf("Get(%q) = %q", k, f.Get(k))
			}
		}
		if f.Get("client_id") != "web" || f.Get("username") != "a@b.c" {
			t.Errorf("form = %v", f)
		}
		if !f.Has("GrantType") || f.Has("missing") {
			t.Error("Has")
		}
	})
	t.Run("charset param accepted", func(t *testing.T) {
		w, r := formReq(ct+"; charset=UTF-8", "a=1")
		if f, err := DecodeForm(w, r, 0); err != nil || f.Get("a") != "1" {
			t.Errorf("f=%v err=%v", f, err)
		}
	})
	t.Run("first value wins", func(t *testing.T) {
		w, r := formReq(ct, "a=1&a=2")
		f, _ := DecodeForm(w, r, 0)
		if f.Get("a") != "1" {
			t.Errorf("a = %q", f.Get("a"))
		}
	})
	t.Run("lookup treats empty as absent", func(t *testing.T) {
		w, r := formReq(ct, "a=&b=x")
		f, _ := DecodeForm(w, r, 0)
		if _, ok := f.Lookup("a"); ok {
			t.Error("empty should be absent")
		}
		if !f.Has("a") {
			t.Error("Has should see empty key")
		}
		if v, ok := f.Lookup("b"); !ok || v != "x" {
			t.Error("b")
		}
	})
	t.Run("empty body", func(t *testing.T) {
		w, r := formReq(ct, "")
		if f, err := DecodeForm(w, r, 0); err != nil || len(f) != 0 {
			t.Errorf("f=%v err=%v", f, err)
		}
	})
	for _, bad := range []string{"", "application/json", "multipart/form-data", "text/plain", "garbage;;"} {
		t.Run("wrong content type "+bad, func(t *testing.T) {
			w, r := formReq(bad, "a=1")
			_, err := DecodeForm(w, r, 0)
			if err == nil || statusOf(t, err) != 400 {
				t.Errorf("err = %v", err)
			}
		})
	}
	t.Run("oversized", func(t *testing.T) {
		w, r := formReq(ct, "a="+strings.Repeat("x", 500))
		_, err := DecodeForm(w, r, 100)
		if err == nil || statusOf(t, err) != 413 {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("invalid escape", func(t *testing.T) {
		w, r := formReq(ct, "a=%zz")
		_, err := DecodeForm(w, r, 0)
		if err == nil || statusOf(t, err) != 400 {
			t.Errorf("err = %v", err)
		}
	})
}

func TestNumberOrString(t *testing.T) {
	type S struct {
		V NumberOrString `json:"v"`
	}
	tests := []struct {
		in   string
		want string
		err  bool
	}{
		{`{"v":"123456"}`, "123456", false},
		{`{"v":123456}`, "123456", false},
		{`{"v":"007"}`, "007", false},
		{`{"v":1.5}`, "1.5", false},
		{`{"v":""}`, "", false},
		{`{"v":true}`, "", true},
		{`{"v":{"a":1}}`, "", true},
		{`{"v":[1]}`, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			var s S
			err := json.Unmarshal([]byte(tt.in), &s)
			if (err != nil) != tt.err {
				t.Fatalf("err = %v", err)
			}
			if !tt.err && string(s.V) != tt.want {
				t.Errorf("got %q", s.V)
			}
		})
	}
}

func TestIntOrString(t *testing.T) {
	type S struct {
		V IntOrString `json:"v"`
	}
	tests := []struct {
		in   string
		want int
		err  bool
	}{
		{`{"v":5}`, 5, false},
		{`{"v":"5"}`, 5, false},
		{`{"v":" 7 "}`, 7, false},
		{`{"v":-3}`, -3, false},
		{`{"v":"abc"}`, 0, true},
		{`{"v":""}`, 0, true},
		{`{"v":1.5}`, 0, true},
		{`{"v":true}`, 0, true},
		{`{"v":99999999999999999999}`, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			var s S
			err := json.Unmarshal([]byte(tt.in), &s)
			if (err != nil) != tt.err {
				t.Fatalf("err = %v", err)
			}
			if !tt.err && int(s.V) != tt.want {
				t.Errorf("got %d", s.V)
			}
		})
	}
}

func TestDecodeFormFirstNormalizedKeyWins(t *testing.T) {
	for i := 0; i < 50; i++ {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("grant_type=password&GrantType=refresh_token"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		f, err := DecodeForm(httptest.NewRecorder(), r, 1024)
		if err != nil {
			t.Fatal(err)
		}
		if f.Get("grant_type") != "password" {
			t.Fatalf("got %q", f.Get("grant_type"))
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("a=%ZZ"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := DecodeForm(httptest.NewRecorder(), r, 1024); err == nil {
		t.Fatal("bad escape accepted")
	}
}

// A body must be declared as application/json (parameters allowed, case
// ignored); any other type, or none, is a 415. A request without a body is not
// judged by its Content-Type.
func TestDecodeJSONContentType(t *testing.T) {
	tests := []struct {
		name, ct, body string
		status         int
	}{
		{"plain", "application/json", `{"n":1}`, 0},
		{"charset", "application/json; charset=utf-8", `{"n":1}`, 0},
		{"upper case", "Application/JSON;charset=UTF-8", `{"n":1}`, 0},
		{"text/plain", "text/plain", `{"n":1}`, 415},
		{"form", "application/x-www-form-urlencoded", `{"n":1}`, 415},
		{"multipart", "multipart/form-data; boundary=x", `{"n":1}`, 415},
		{"json lookalike", "application/jsonx", `{"n":1}`, 415},
		{"missing", "", `{"n":1}`, 415},
		{"malformed", "application/json;;=", `{"n":1}`, 415},
		{"empty body without type", "", ``, 400},
		{"empty body with other type", "text/plain", ``, 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tt.body))
			if tt.ct != "" {
				r.Header.Set("Content-Type", tt.ct)
			}
			var got decTarget
			err := DecodeJSON(httptest.NewRecorder(), r, 0, &got)
			if tt.status == 0 {
				if err != nil || got.N != 1 {
					t.Fatalf("got %+v, %v", got, err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
			if s := statusOf(t, err); s != tt.status {
				t.Errorf("status %d want %d", s, tt.status)
			}
		})
	}
}
