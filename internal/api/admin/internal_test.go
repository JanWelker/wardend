package admin

import (
	"strings"
	"testing"
)

func TestSafeNext(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/admin", "/admin"},
		{"/admin/users/overview", "/admin/users/overview"},
		{"/admin?x=1", "/admin?x=1"},
		{"", ""},
		{"//evil.com", ""},
		{"https://evil.com", ""},
		{"/\\evil.com", ""},
		{"/admin\\evil", ""},
		{"/adminx", ""},
		{"/admin//evil.com", ""},
		{"/admin/..//evil.com", ""},
		{"/admin/../x", ""},
		{"/admin/./x", ""},
		{"/admin/x/", ""},
		{"/admin/users/overview?a=1", "/admin/users/overview?a=1"},
		{"/admin/\r\nSet-Cookie: x=1", ""},
		{"/admin/a b", ""},
		{"/other", ""},
		{"admin", ""},
	}
	for _, c := range cases {
		if got := safeNext(c.in); got != c.want {
			t.Errorf("safeNext(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func FuzzSafeNext(f *testing.F) {
	for _, s := range []string{"/admin", "//x", "/admin/..;/", "/admin\\", "http://x", "/admin?\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := safeNext(s)
		if got == "" {
			return
		}
		if got != s || !strings.HasPrefix(got, "/admin") || strings.ContainsAny(got, "\\\r\n \t") || strings.HasPrefix(got, "//") {
			t.Fatalf("safeNext(%q) = %q is unsafe", s, got)
		}
	})
}
