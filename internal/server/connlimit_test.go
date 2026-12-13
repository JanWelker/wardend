package server

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

// Open connections are capped. Past the cap a few more are accepted for the
// health routes only (other routes 503 with Retry-After); past that reserve
// a connection gets a bare 503 at once. A closed connection frees its slot.
func TestConnectionCap(t *testing.T) {
	const capN = 64
	cfg := loadCfg(t, map[string]string{
		"WARDEND_DOMAIN":               "http://localhost:8000",
		"WARDEND_DATA_DIR":             t.TempDir(),
		"WARDEND_LISTEN_ADDR":          "127.0.0.1:0",
		"WARDEND_HTTP_MAX_CONNECTIONS": "64",
	})
	s, err := New(context.Background(), cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ln, err := s.Listen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ll, ok := ln.(*limitListener)
	if !ok {
		t.Fatalf("listener %T is not capped", ln)
	}
	hs := s.HTTPServer()
	go func() { _ = hs.Serve(ln) }()
	defer hs.Close()

	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	waitOpen := func(n int64) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for ll.open.Load() != n {
			if time.Now().After(deadline) {
				t.Fatalf("open connections %d, want %d", ll.open.Load(), n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	// get returns what the tests look at, so no body is left open.
	type answer struct {
		StatusCode int
		Header     http.Header
		Close      bool
	}
	get := func(c net.Conn, path string) answer {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: localhost:8000\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		return answer{resp.StatusCode, resp.Header, resp.Close}
	}

	idle := make([]net.Conn, 0, capN)
	for range capN {
		idle = append(idle, dial())
	}
	waitOpen(capN)

	// The reserve: health routes answer, everything else is refused, and the
	// connection does not stay.
	if resp := get(dial(), "/alive"); resp.StatusCode != http.StatusOK || !resp.Close {
		t.Fatalf("health check past the cap: %d close=%v", resp.StatusCode, resp.Close)
	}
	if resp := get(dial(), "/api/config"); resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("API route past the cap: %d Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	waitOpen(capN)

	// Cap and reserve full: refused without reading the request.
	for range healthReserve {
		dial()
	}
	waitOpen(capN + healthReserve)
	if resp := get(dial(), "/alive"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("past cap and reserve: %d", resp.StatusCode)
	}

	// Closing connections frees slots for normal requests again.
	for _, c := range idle[:healthReserve+1] {
		c.Close()
	}
	waitOpen(capN - 1)
	if resp := get(dial(), "/api/config"); resp.StatusCode != http.StatusOK {
		t.Fatalf("after connections closed: %d", resp.StatusCode)
	}
}
