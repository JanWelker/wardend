package main

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestHealthURL(t *testing.T) {
	for _, c := range []struct {
		env  map[string]string
		want string
	}{
		{nil, "http://127.0.0.1:8000/alive"},
		{map[string]string{"WARDEND_LISTEN_ADDR": "0.0.0.0:8080"}, "http://127.0.0.1:8080/alive"},
		{map[string]string{"WARDEND_LISTEN_ADDR": ":8080"}, "http://127.0.0.1:8080/alive"},
		{map[string]string{"WARDEND_LISTEN_ADDR": "[::]:9000"}, "http://127.0.0.1:9000/alive"},
		{map[string]string{"WARDEND_LISTEN_ADDR": "[::1]:9000"}, "http://[::1]:9000/alive"},
		{map[string]string{"WARDEND_LISTEN_ADDR": "127.0.0.1:8080", "WARDEND_DOMAIN": "https://x.example/vault/"}, "http://127.0.0.1:8080/vault/alive"},
		{map[string]string{"WARDEND_LISTEN_ADDR": "garbage"}, "http://127.0.0.1:8000/alive"},
	} {
		if got := healthURL(env(c.env)); got != c.want {
			t.Errorf("%v: got %s want %s", c.env, got, c.want)
		}
	}
}

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/alive" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if status == 302 {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(status)
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	e := env(map[string]string{"WARDEND_LISTEN_ADDR": u.Host})
	for st, want := range map[int]int{200: 0, 500: 1, 503: 1, 302: 1} {
		status = st
		if got := healthcheck(e, healthClient(), io.Discard); got != want {
			t.Errorf("status %d: exit %d want %d", st, got, want)
		}
	}
	ts.Close()
	var sb strings.Builder
	if healthcheck(e, healthClient(), &sb) != 1 || sb.Len() == 0 {
		t.Error("closed server must fail with a message")
	}
}

func TestVersionString(t *testing.T) {
	if !strings.Contains(versionString(), "dev") {
		t.Fatal(versionString())
	}
}

func TestHealthClientIgnoresProxyAndRedirects(t *testing.T) {
	c := healthClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatal("healthcheck transport must not use a proxy")
	}
	if err := c.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect = %v, want ErrUseLastResponse", err)
	}
	var hits int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	if got := healthcheck(env(map[string]string{"WARDEND_LISTEN_ADDR": u.Host}), c, io.Discard); got != 1 || hits != 1 {
		t.Fatalf("exit %d after %d requests; a redirect must fail without being followed", got, hits)
	}
}

// After the first signal, a second one ends the process with a non-zero
// status instead of waiting for the drain.
func TestForceExitOnSecondSignal(t *testing.T) {
	sig := make(chan os.Signal, 1)
	code := make(chan int, 1)
	go forceExit(sig, slog.New(slog.DiscardHandler), func(c int) { code <- c })
	sig <- syscall.SIGTERM
	if c := <-code; c == 0 {
		t.Fatalf("exit status %d, want non-zero", c)
	}

	closed := make(chan os.Signal)
	close(closed)
	forceExit(closed, slog.New(slog.DiscardHandler), func(int) { t.Fatal("exit without a signal") })
}
