package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A client that requests a large file and then never reads loses its
// connection after the write-progress timeout; the server itself still has no
// total write timeout.
func TestStalledDownloadIsClosed(t *testing.T) {
	dir := t.TempDir()
	vault := filepath.Join(dir, "web-vault")
	if err := os.Mkdir(vault, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(vault, "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(256 << 20); err != nil { // sparse, far more than the socket buffers hold
		t.Fatal(err)
	}
	f.Close()
	cfg := loadCfg(t, map[string]string{
		"WARDEND_DOMAIN":                      "http://localhost:8000",
		"WARDEND_DATA_DIR":                    dir,
		"WARDEND_WEB_VAULT_DIR":               vault,
		"WARDEND_HTTP_WRITE_PROGRESS_TIMEOUT": "5s",
	})
	s, err := New(context.Background(), cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	hs := s.HTTPServer()
	if hs.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout %v is a total cap", hs.WriteTimeout)
	}
	closed := make(chan struct{})
	hs.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed {
			close(closed)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = hs.Serve(ln) }()
	defer hs.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET /app.js HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select { // we never read
	case <-closed:
	case <-time.After(30 * time.Second):
		t.Fatal("connection of a client that stopped reading is still open")
	}
}
