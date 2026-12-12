package httpx

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func bigBody(n int) []byte { return []byte(strings.Repeat("x", n)) }

// A client that stops reading loses its connection after the progress
// timeout instead of holding the handler forever.
func TestWriteProgressTimeoutEndsStalledResponse(t *testing.T) {
	done := make(chan error, 1)
	h := WriteProgressTimeout(300 * time.Millisecond)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, err := w.Write(bigBody(256 << 20)) // far more than the socket buffers hold
		done <- err
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select { // never read
	case err := <-done:
		if err == nil {
			t.Fatal("write to a client that reads nothing succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("handler still blocked on a client that stopped reading")
	}
}

// A slow client that keeps taking data is not cut off, although the whole
// transfer takes much longer than the timeout.
func TestWriteProgressTimeoutKeepsSlowDownloadsAlive(t *testing.T) {
	const size = 6 << 20
	h := WriteProgressTimeout(1500 * time.Millisecond)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bigBody(size))
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// Shrink what the kernel buffers so the server really waits for us.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(64 << 10)
	}
	br := bufio.NewReader(conn)
	start := time.Now()
	got := 0
	buf := make([]byte, 64<<10)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := br.Read(buf)
		got += n
		if err != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got < size {
		t.Fatalf("slow download cut after %d of %d bytes (%v)", got, size, time.Since(start))
	}
}

// The deadline is armed when the request starts, so a websocket-style
// hijack still works through the wrapper.
func TestWriteProgressTimeoutKeepsHijack(t *testing.T) {
	h := WriteProgressTimeout(time.Second)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\n\r\n")
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

// A handler that works longer than the timeout before it answers still
// delivers its answer: the deadline counts time without write progress, not
// the time a handler takes. Covers an answer without a body, one with a
// body, and one that never calls WriteHeader.
func TestWriteProgressTimeoutAllowsSlowHandlers(t *testing.T) {
	const d = 200 * time.Millisecond
	cases := map[string]struct {
		answer func(w http.ResponseWriter)
		status int
	}{
		"no body":       {func(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) }, http.StatusNoContent},
		"body":          {func(w http.ResponseWriter) { _, _ = w.Write([]byte("ok")) }, http.StatusOK},
		"implicit 200":  {func(http.ResponseWriter) {}, http.StatusOK},
		"header, pause": {func(w http.ResponseWriter) { w.WriteHeader(http.StatusAccepted); time.Sleep(3 * d) }, http.StatusAccepted},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := WriteProgressTimeout(d)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				time.Sleep(3 * d)
				c.answer(w)
			}))
			srv := httptest.NewServer(h)
			defer srv.Close()
			resp, err := http.Get(srv.URL)
			if err != nil {
				t.Fatalf("no answer from a handler slower than the timeout: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != c.status {
				t.Fatalf("status %d, want %d", resp.StatusCode, c.status)
			}
		})
	}
}
