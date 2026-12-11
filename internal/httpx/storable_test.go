package httpx

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/db"
)

// Text no database text column can hold (NUL, invalid UTF-8) is refused at
// decode time on both databases, in any string of the body.
func TestDecodeJSONRefusesUnstorableText(t *testing.T) {
	cases := []struct {
		name string
		body string
		ok   bool
	}{
		{"plain", `{"name":"a"}`, true},
		{"NUL in a field", `{"name":"a\u0000b"}`, false},
		{"NUL in an ignored field", `{"name":"a","x":{"y":["\u0000"]}}`, false},
		{"NUL in a key", `{"na\u0000me":"a"}`, false},
		{"escaped backslash then u0000", `{"name":"a\\u0000"}`, true},
		{"other escapes", `{"name":"\u0001\n\t\"\\"}`, true},
		{"invalid UTF-8", "{\"name\":\"a\xffb\"}", false},
		{"truncated escape at the end", `{"name":"\u000`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w, r := jsonReq(c.body)
			var got decTarget
			err := DecodeJSON(w, r, 0, &got)
			if c.ok {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted")
			}
			if s := statusOf(t, err); s != http.StatusBadRequest {
				t.Fatalf("status %d", s)
			}
		})
	}
}

func TestDecodeFormRefusesUnstorableText(t *testing.T) {
	for _, body := range []string{"username=a%00b", "a%00=b", "username=%FF"} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if _, err := DecodeForm(httptest.NewRecorder(), r, 0); err == nil || statusOf(t, err) != http.StatusBadRequest {
			t.Errorf("%s: err = %v, want 400", body, err)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{"username": {"ä@example.com"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := DecodeForm(httptest.NewRecorder(), r, 0); err != nil {
		t.Errorf("UTF-8 form value refused: %v", err)
	}
}

// The database's refusal of such text, from any other input, is the
// client's error: 400, not 500.
func TestWriteErrorUnstorableTextIsBadRequest(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, err := range []error{
		fmt.Errorf("create device: %w", db.ErrUnstorableText),
		Internal(fmt.Errorf("save: %w", db.ErrUnstorableText)),
	} {
		w := httptest.NewRecorder()
		WriteError(w, httptest.NewRequest(http.MethodGet, "/", http.NoBody), log, err)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%v: status %d, want 400", err, w.Code)
		}
	}
}
