package icons

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBlockedAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.255.255.254", "0.0.0.0", "0.1.2.3", "10.0.0.1", "172.16.0.1", "172.31.255.255",
		"192.168.1.1", "100.64.0.1", "100.127.255.255", "169.254.169.254", "169.254.0.1", "224.0.0.1",
		"255.255.255.255", "192.0.2.1", "198.18.0.1", "198.51.100.7", "203.0.113.9", "240.0.0.1", "192.0.0.8",
		"::", "::1", "::ffff:127.0.0.1", "::ffff:10.1.2.3", "::ffff:169.254.169.254", "::ffff:0:127.0.0.1",
		"64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1",
		"fd00::1", "fc00::1", "fe80::1", "fe80::1%eth0", "fec0::1", "ff02::1", "2001:db8::1", "2001::1",
		"2002:7f00:1::", "2002:0a00:1::1", "100::1", "::127.0.0.1", "3fff::1",
	}
	for _, s := range blocked {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		if !isBlockedAddr(a) {
			t.Errorf("%s should be blocked", s)
		}
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2a00:1450:4001::200e", "64:ff9b::808:808", "::ffff:8.8.8.8"}
	for _, s := range allowed {
		if isBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
	if !isBlockedAddr(netip.Addr{}) {
		t.Error("invalid addr must be blocked")
	}
}

// TestBlockedAddrTable covers cloud metadata and platform addresses and the
// IANA special-purpose ranges in each form an attacker can present them.
func TestBlockedAddrTable(t *testing.T) {
	blocked := map[string][]string{
		"Azure WireServer, plain, mapped, NAT64, 6to4": {"168.63.129.16", "::ffff:168.63.129.16", "64:ff9b::a83f:8110", "2002:a83f:8110::1"},
		"AWS IMDS and ECS":                        {"169.254.169.254", "169.254.170.2", "fd00:ec2::254", "::ffff:169.254.170.2", "64:ff9b::a9fe:aa02"},
		"GCP, Azure IMDS, DO, OpenStack, Hetzner": {"169.254.169.254", "fd20:ce::254", "169.254.0.23"},
		"Oracle":               {"192.0.0.192", "::ffff:192.0.0.192", "64:ff9b::c000:c0"},
		"Alibaba":              {"100.100.100.200", "::ffff:100.100.100.200", "64:ff9b::6464:64c8"},
		"IPv4 special purpose": {"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "192.0.0.1", "192.0.2.1", "192.31.196.1", "192.52.193.1", "192.88.99.1", "192.168.0.1", "192.175.48.1", "198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1", "233.252.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255"},
		"IPv6 special purpose": {"::", "::1", "::127.0.0.1", "::ffff:0:1.2.3.4", "64:ff9b:1::1", "100::1", "2001::1", "2001:2::1", "2001:3::1", "2001:4:112::1", "2001:10::1", "2001:20::1", "2001:db8::1", "2002::1", "2620:4f:8000::1", "3fff::1", "5f00::1", "fc00::1", "fd12::1", "fe80::1", "fec0::1", "ff02::1", "ff0e::1"},
		"IPv6 reserved space":  {"4000::1", "8000::1", "c000::1", "e000::1", "1000::1", "0100::1"},
		"embedded in NAT64":    {"64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::c0a8:1"},
	}
	for name, addrs := range blocked {
		for _, s := range addrs {
			if !isBlockedAddr(netip.MustParseAddr(s)) {
				t.Errorf("%s: %s should be blocked", name, s)
			}
		}
	}
	for _, s := range []string{"168.63.129.15", "168.63.129.17", "8.8.8.8", "2606:4700:4700::1111", "2a00:1450:4001::200e", "64:ff9b::808:808", "2001:4860:4860::8888", "2620:fe::fe"} {
		if isBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestControlPorts(t *testing.T) {
	for addr, wantErr := range map[string]bool{
		"8.8.8.8:80": false, "8.8.8.8:443": false, "8.8.8.8:22": true, "8.8.8.8:8080": true,
		"127.0.0.1:80": true, "[::1]:443": true, "[fd00::1]:80": true, "example.com:80": true, "garbage": true,
	} {
		err := control("tcp", addr, nil)
		if (err != nil) != wantErr {
			t.Errorf("control(%q) err=%v wantErr=%v", addr, err, wantErr)
		}
	}
}

func TestValidateDomain(t *testing.T) {
	ok := map[string]string{
		"example.com": "example.com", "Example.COM": "example.com", "a-b.c-d.example.co.uk": "a-b.c-d.example.co.uk",
		"bücher.de": "xn--bcher-kva.de", "xn--bcher-kva.de": "xn--bcher-kva.de", "1password.com": "1password.com",
		"sub.1.example.com": "sub.1.example.com",
	}
	for in, want := range ok {
		got, err := ValidateDomain(in)
		if err != nil || got != want {
			t.Errorf("ValidateDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "localhost", "example", "127.0.0.1", "127.1", "2130706433", "0x7f.0.0.1", "0x7f000001", "017700000001",
		"1.2.3.4", "::1", "[::1]", "[::ffff:127.0.0.1]", "example.com:80", "example.com:", "user@example.com",
		"example.com/", "example.com/path", "example.com?x", "example.com#x", "example.com.", ".example.com",
		"exa mple.com", "example.com\n", "example.com\x00", "exa_mple.com", "-a.example.com", "a-.example.com",
		"a..example.com", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 100) + "com", "foo.local", "foo.internal",
		"foo.localhost", "metadata.google.internal", "example.c", "example.123", "a.b.0x7f", "%2e%2e.example.com",
		"example.com\\evil.com", "ex\u202eample.com", "例え.テスト\x7f", "a.b.example.com%00",
	}
	for _, s := range bad {
		if got, err := ValidateDomain(s); err == nil {
			t.Errorf("ValidateDomain(%q) = %q, want error", s, got)
		}
	}
}

func FuzzValidateDomain(f *testing.F) {
	for _, s := range []string{"example.com", "127.0.0.1", "bücher.de", "a..b", "[::1]", "0x7f.1", "xn--a.b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := ValidateDomain(s)
		if err != nil {
			return
		}
		if len(got) > maxDomainLen || !strings.Contains(got, ".") || got != strings.ToLower(got) {
			t.Fatalf("bad output %q for %q", got, s)
		}
		if _, ip := netip.ParseAddr(got); ip == nil {
			t.Fatalf("IP literal accepted: %q -> %q", s, got)
		}
		if strings.ContainsAny(got, ":@/\\?#% \t\r\n\x00") {
			t.Fatalf("unsafe char in %q -> %q", s, got)
		}
		again, err := ValidateDomain(got)
		if err != nil || again != got {
			t.Fatalf("not idempotent: %q -> %q -> %q (%v)", s, got, again, err)
		}
	})
}

func TestDetectImage(t *testing.T) {
	pad := func(h string) []byte { return append([]byte(h), make([]byte, 32)...) }
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"png", pad("\x89PNG\r\n\x1a\n"), "image/png"},
		{"ico", pad("\x00\x00\x01\x00\x01\x00"), "image/x-icon"},
		{"ico zero images", pad("\x00\x00\x01\x00\x00\x00"), ""},
		{"jpeg", pad("\xff\xd8\xff\xe0"), "image/jpeg"},
		{"jpeg low marker", pad("\xff\xd8\xff\x10"), ""},
		{"gif89", pad("GIF89a"), "image/gif"},
		{"gif87", pad("GIF87a"), "image/gif"},
		{"webp", pad("RIFF\x00\x00\x00\x00WEBP"), "image/webp"},
		{"wav", pad("RIFF\x00\x00\x00\x00WAVE"), ""},
		{"bmp", pad("BM\x00\x00\x00\x00\x00\x00\x00\x00"), "image/bmp"},
		{"svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), ""},
		{"xml svg", []byte(`<?xml version="1.0"?><svg></svg>`), ""},
		{"html", []byte(`<html><script>alert(1)</script>`), ""},
		{"short", []byte("\x89PNG"), ""},
		{"empty", nil, ""},
	}
	for _, c := range cases {
		if got := detectImage(c.in); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func hrefs(c []candidate) []string {
	var out []string
	for _, x := range c {
		out = append(out, x.href)
	}
	return out
}

func TestParseIcons(t *testing.T) {
	page, _ := url.Parse("https://example.com/dir/page.html")
	tiny := "data:image/png;base64,iVBORw0KGgo="
	cases := []struct {
		name, html string
		want       []string
	}{
		{"basic", `<head><link rel="icon" href="/a.png"></head>`, []string{"https://example.com/a.png"}},
		{"sizes ordering", `<link rel=icon href=/s16.png sizes=16x16><link rel=icon href=/s32.png sizes="32x32"><link rel=icon href=/s64.png sizes=64x64>`,
			[]string{"https://example.com/s32.png", "https://example.com/s64.png", "https://example.com/s16.png"}},
		{"non-square last", `<link rel=icon href=/w.png sizes=100x20><link rel=icon href=/x.ico>`,
			[]string{"https://example.com/x.ico", "https://example.com/w.png"}},
		{"relative", `<link rel="shortcut icon" href="fav.ico">`, []string{"https://example.com/dir/fav.ico"}},
		{"apple", `<link rel="apple-touch-icon" href="//cdn.example.net/a.png">`, []string{"https://cdn.example.net/a.png"}},
		{"base href", `<base href="https://static.example.org/x/"><link rel=icon href=i.png>`, []string{"https://static.example.org/x/i.png"}},
		{"first base wins", `<base href="/one/"><base href="/two/"><link rel=icon href=i.png>`, []string{"https://example.com/one/i.png"}},
		{"data base ignored", `<base href="data:text/html,x"><link rel=icon href=i.png>`, []string{"https://example.com/dir/i.png"}},
		{"mask-icon", `<link rel="mask-icon" href="/m.svg">`, nil},
		{"stylesheet", `<link rel="stylesheet" href="/s.css">`, nil},
		{"javascript", `<link rel=icon href="javascript:alert(1)">`, nil},
		{"file scheme", `<link rel=icon href="file:///etc/passwd">`, nil},
		{"userinfo", `<link rel=icon href="http://u:p@evil.com/a.png">`, nil},
		{"stops at body", `<body><link rel=icon href=/late.png>`, nil},
		{"stops at /head", `</head><link rel=icon href=/late.png>`, nil},
		{"data uri", `<link rel=icon href="` + tiny + `">`, []string{tiny}},
		{"data uri mixed case", `<link rel=icon href="DaTa:image/png;base64,iVBORw0KGgo=">`, []string{"DaTa:image/png;base64,iVBORw0KGgo="}},
		{"data non-image", `<link rel=icon href="data:text/html;base64,PHNjcmlwdD4=">`, nil},
		{"uppercase", `<LINK REL="ICON" HREF="/U.png">`, []string{"https://example.com/U.png"}},
		{"in comment", `<!-- <link rel=icon href=/c.png> --><link rel=icon href=/r.png>`, []string{"https://example.com/r.png"}},
		{"no href", `<link rel=icon>`, nil},
		{"fragment dropped", `<link rel=icon href="/a.png#frag">`, []string{"https://example.com/a.png"}},
		{"garbage", "\x00\x01<<<link rel=icon href=/g.png", nil},
	}
	for _, c := range cases {
		got := hrefs(parseIcons(strings.NewReader(c.html), page))
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestParseIconsBounded(t *testing.T) {
	page, _ := url.Parse("https://example.com/")
	var b strings.Builder
	for i := 0; i < 5000; i++ {
		b.WriteString(`<link rel=icon href="/i.png">`)
	}
	if n := len(parseIcons(strings.NewReader(b.String()), page)); n > maxCandidates {
		t.Fatalf("%d candidates", n)
	}
}

func FuzzParseIcons(f *testing.F) {
	f.Add(`<link rel=icon href=/a.png sizes=32x32>`)
	f.Add(`<base href="//x/"><link rel="apple-touch-icon" href="data:image/png;base64,AAAA">`)
	f.Add("<<<<link rel='icon' href=")
	page, _ := url.Parse("https://example.com/p")
	f.Fuzz(func(t *testing.T, s string) {
		for _, c := range parseIcons(strings.NewReader(s), page) {
			if len(c.href) >= 11 && strings.EqualFold(c.href[:11], "data:image/") {
				continue
			}
			u, err := url.Parse(c.href)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
				t.Fatalf("unsafe candidate %q", c.href)
			}
		}
	})
}

func TestIconPriority(t *testing.T) {
	for _, c := range []struct {
		href, sizes string
		want        int
	}{
		{"/a.png", "32x32", 1}, {"/a.png", "64x64", 2}, {"/a.png", "48x48", 3}, {"/a.png", "16x16", 4}, {"/a.png", "512x512", 5},
		{"/a.png", "16x32", 200}, {"/a.png", "", 10}, {"/a.JPG", "", 20}, {"/a.ico", "", 30}, {"/a", "any", 30},
	} {
		if got := iconPriority(c.href, c.sizes); got != c.want {
			t.Errorf("iconPriority(%q,%q)=%d want %d", c.href, c.sizes, got, c.want)
		}
	}
}

// ---- network tests: the fake internet ----

var pngBytes = append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 100)...)

// fakeNet starts an httptest server standing in for every host name, with
// DNS replaced by the test hooks. Names listed in private resolve to
// addresses that stay blocked even in tests.
func fakeNet(t *testing.T, h http.Handler, private ...string) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(h)
	u, _ := url.Parse(ts.URL)
	hooks.Store(fakeHooks(u.Port(), private...))
	t.Cleanup(func() { hooks.Store(nil); ts.Close() })
	return ts
}

func siteMux(hits *atomic.Int32) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<html><head><link rel="icon" sizes="32x32" href="/icon32.png"></head><body></body></html>`)
	})
	mux.HandleFunc("/icon32.png", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Write(pngBytes)
	})
	return mux
}

func newFetcher() *fetcher { return &fetcher{client: newSafeClient(5*time.Second, nil)} }

func TestDownloadDiscovers(t *testing.T) {
	var hits atomic.Int32
	fakeNet(t, siteMux(&hits))
	data, ct, err := newFetcher().download(context.Background(), "icons.example.com")
	if err != nil || ct != "image/png" || len(data) != len(pngBytes) {
		t.Fatalf("got %d bytes %q err=%v", len(data), ct, err)
	}
}

func TestDownloadFavicon404AndSVGRefused(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			io.WriteString(w, `<link rel=icon href="/x.svg"><link rel=icon href="/x.html">`)
			return
		}
		w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
	})
	fakeNet(t, mux)
	if _, _, err := newFetcher().download(context.Background(), "svg.example.com"); err == nil {
		t.Fatal("svg/html must not be accepted as icon")
	}
}

func TestDNSRebindingBlockedAtDial(t *testing.T) {
	var hits atomic.Int32
	// "rebind.example.com" passes name validation but resolves to a private
	// address; the dialer must refuse it.
	fakeNet(t, siteMux(&hits), "rebind.example.com")
	_, _, err := newFetcher().download(context.Background(), "rebind.example.com")
	if err == nil || !isBlocked(err) {
		t.Fatalf("want blocked error, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("request reached the server")
	}
}

func TestLocalhostNameBlockedWithoutHooks(t *testing.T) {
	// Real resolver, no hooks: a name that really resolves to loopback.
	var hits atomic.Int32
	ts := httptest.NewServer(siteMux(&hits))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	for _, target := range []string{ts.URL + "/", "http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/latest/meta-data/",
		"http://localhost:" + u.Port() + "/", "http://example.com:22/", "ftp://example.com/", "http://user:pw@example.com/"} {
		if _, err := newFetcher().get(context.Background(), target, "", 1024, false); err == nil {
			t.Errorf("%s: expected error", target)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("blocked request reached the server")
	}
}

func TestRedirects(t *testing.T) {
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/to-ip", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	})
	mux.HandleFunc("/to-private-name", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://internal-svc.example.com/", http.StatusFound)
	})
	mux.HandleFunc("/to-file", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
	})
	mux.HandleFunc("/to-port", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://good.example.com:6379/", http.StatusFound)
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, _ *http.Request) { w.Write(pngBytes) })
	fakeNet(t, mux, "internal-svc.example.com")
	f := newFetcher()
	for _, p := range []string{"to-ip", "to-private-name", "to-file", "to-port"} {
		_, err := f.get(context.Background(), "http://good.example.com/"+p, "", 1024, false)
		if err == nil || !isBlocked(err) {
			t.Errorf("%s: want blocked, got %v", p, err)
		}
	}
	if _, err := f.get(context.Background(), "http://good.example.com/loop", "", 1024, false); err == nil || hits.Load() > maxRedirects+2 {
		t.Errorf("loop: err=%v hits=%d", err, hits.Load())
	}
	p, err := f.get(context.Background(), "http://good.example.com/ok", "", 1024, false)
	if err != nil || p.url.Path != "/final" {
		t.Fatalf("ok redirect: %v", err)
	}
}

func TestBodyLimit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		w.Write(pngBytes)
		w.Write(make([]byte, 4096))
	})
	fakeNet(t, mux)
	f := newFetcher()
	if _, err := f.get(context.Background(), "http://big.example.com/big", "", 8192, false); err != nil {
		t.Fatalf("under limit: %v", err)
	}
	if _, err := f.get(context.Background(), "http://big.example.com/big", "", 500, false); err == nil {
		t.Fatal("over limit must fail")
	}
	p, err := f.get(context.Background(), "http://big.example.com/big", "", 500, true)
	if err != nil || len(p.body) != 500 {
		t.Fatalf("truncate: %v len=%d", err, len(p.body))
	}
}

func TestNoHeadersForwardedNoCookies(t *testing.T) {
	var seen http.Header
	mux := http.NewServeMux()
	mux.HandleFunc("/set", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"})
		http.Redirect(w, r, "/check", http.StatusFound)
	})
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) { seen = r.Header.Clone(); w.Write(pngBytes) })
	fakeNet(t, mux)
	if _, err := newFetcher().get(context.Background(), "http://c.example.com/set", "", 1024, false); err != nil {
		t.Fatal(err)
	}
	if seen.Get("Cookie") != "" || seen.Get("User-Agent") != userAgent {
		t.Fatalf("headers: %v", seen)
	}
}

func TestExpired(t *testing.T) {
	now := time.Now()
	if expired(now.Add(-time.Minute), now, time.Hour) || !expired(now.Add(-2*time.Hour), now, time.Hour) || expired(now.Add(-1000*time.Hour), now, 0) {
		t.Fatal("expired logic")
	}
}
