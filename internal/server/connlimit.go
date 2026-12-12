package server

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JanWelker/wardend/internal/httpx"
)

// Connection cap.
//
// LimitListener bounds the client connections the server holds open, so a
// flood of idle or slow connections cannot use up file descriptors and
// memory. Websocket connections count: a hijacked connection stays a
// limitedConn until the hub closes it. Past the cap a small reserve
// (healthReserve) is still accepted, but a request on it is answered only
// for the health routes the orchestrator probes (/alive, /api/alive, /livez,
// /readyz, /api/version); every other route gets 503 with Retry-After, and
// the connection is closed after the answer either way. Past cap and
// reserve, a new connection gets a bare 503 and is closed at once instead
// of waiting in the kernel's queue, where it would hold up the health
// checks too. Behind a reverse proxy the cap counts the proxy's connections
// (see docs/configuration.md).

// healthReserve is how many connections beyond the cap are accepted for
// health checks only.
const healthReserve = 16

// refusedResponse is written to a connection beyond cap and reserve. The
// request is not read: the answer only tells a well-behaved client to come
// back later.
const refusedResponse = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"

// refusedWriteTimeout bounds the write of refusedResponse, so a client that
// does not read cannot hold the refusing goroutine.
const refusedWriteTimeout = time.Second

type limitListener struct {
	net.Listener
	max  int64
	open atomic.Int64
	log  *slog.Logger
	// lastWarn (unix seconds) limits the "connection cap reached" warning
	// to one a minute.
	lastWarn atomic.Int64
}

// LimitListener returns l with at most limit open connections plus the health
// reserve. limit <= 0 returns l unchanged.
func LimitListener(l net.Listener, limit int, log *slog.Logger) net.Listener {
	if limit <= 0 {
		return l
	}
	if log == nil {
		log = slog.Default()
	}
	return &limitListener{Listener: l, max: int64(limit), log: log}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		n := l.open.Add(1)
		if n <= l.max+healthReserve {
			if n > l.max {
				l.warn()
			}
			return &limitedConn{Conn: c, l: l, healthOnly: n > l.max}, nil
		}
		l.open.Add(-1)
		l.warn()
		go refuse(c)
	}
}

func (l *limitListener) warn() {
	now := time.Now().Unix()
	last := l.lastWarn.Load()
	if now-last >= 60 && l.lastWarn.CompareAndSwap(last, now) {
		l.log.Warn("connection cap reached: new connections are refused or answered for health checks only",
			"max_connections", l.max)
	}
}

func refuse(c net.Conn) {
	_ = c.SetWriteDeadline(time.Now().Add(refusedWriteTimeout))
	_, _ = c.Write([]byte(refusedResponse)) // best effort: the connection is closed either way
	_ = c.Close()
}

// limitedConn gives its slot back exactly once when closed.
type limitedConn struct {
	net.Conn
	l          *limitListener
	healthOnly bool
	once       sync.Once
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.l.open.Add(-1) })
	return err
}

type healthOnlyKey struct{}

// connContext marks the requests of a reserve connection (http.Server.ConnContext).
func connContext(ctx context.Context, c net.Conn) context.Context {
	if lc, ok := c.(*limitedConn); ok && lc.healthOnly {
		return context.WithValue(ctx, healthOnlyKey{}, true)
	}
	return ctx
}

// healthOnlyGate answers requests on a reserve connection: the health routes
// as usual, anything else 503. Both close the connection afterwards, so the
// reserve frees up again.
func healthOnlyGate(domainPath string, next http.Handler) http.Handler {
	health := map[string]bool{}
	for _, p := range []string{"/alive", "/api/alive", "/livez", "/readyz", "/api/version"} {
		health[domainPath+p] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if only, _ := r.Context().Value(healthOnlyKey{}).(bool); !only {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Connection", "close")
		if r.Method == http.MethodGet && health[r.URL.Path] {
			next.ServeHTTP(w, r)
			return
		}
		httpx.WriteError(w, r, nil, httpx.Busy())
	})
}
