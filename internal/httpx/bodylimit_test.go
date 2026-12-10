package httpx

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// M3: DecodeForm refuses by Content-Length before reading anything.
func TestDecodeFormRejectsByContentLength(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("a=b"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ContentLength = MaxUnauthBody + 1
	_, err := DecodeForm(httptest.NewRecorder(), r, MaxUnauthBody)
	if got := statusOf(t, err); got != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d", got)
	}
}

// slowBody sends headers announcing a body, then only part of it, and
// reports how long the server took to give up.
func slowBody(t *testing.T, h http.Handler) time.Duration {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ReadTimeout = time.Minute // the long server-wide timeout
	srv.Start()
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"name\":")
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, _ = bufio.NewReader(conn).ReadString('\n') // response or EOF
	return time.Since(start)
}

func TestBodyReadTimeout(t *testing.T) {
	decode := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v decTarget
		if err := DecodeJSON(w, r, 0, &v); err != nil {
			WriteError(w, r, nil, err)
		}
	})
	if d := slowBody(t, BodyReadTimeout(200*time.Millisecond)(decode)); d > 5*time.Second {
		t.Fatalf("trickled body held the connection for %v", d)
	}
	// LongBodyRead opts a route out: the read waits for the server timeout
	// (here longer than the 10 s the probe waits).
	if d := slowBody(t, BodyReadTimeout(200*time.Millisecond)(LongBodyRead(decode))); d < 5*time.Second {
		t.Fatalf("opted-out route cut off after %v", d)
	}
}
