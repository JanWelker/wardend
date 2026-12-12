package httpx

import (
	"bufio"
	"net"
	"net/http"
	"time"
)

// writeChunk is the most one Write hands to the connection under a single
// deadline, so a large body on a slow link keeps renewing it as long as the
// client takes data.
const writeChunk = 64 << 10

// WriteProgressTimeout is middleware that ends a response when the client
// stops taking data: before every write and flush the connection's write
// deadline is moved to now+d, so it is "no progress for d", not a cap on the
// whole response. Large downloads on slow links keep going; a client that
// advertises a zero window and never reads loses its connection after d.
// http.Server.WriteTimeout stays 0 because it is a total cap, which would cut
// downloads and websockets.
//
// The deadline is also set when the request starts, so one left over from a
// previous request on a kept-alive connection cannot fail this one. A
// websocket upgrade is unaffected: net/http clears the deadlines of a
// hijacked connection and the websocket library sets its own.
func WriteProgressTimeout(d time.Duration) Middleware {
	return func(next http.Handler) http.Handler {
		if d <= 0 {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pw := &progressWriter{ResponseWriter: w, d: d, rc: http.NewResponseController(w)}
			pw.arm()
			next.ServeHTTP(pw, r)
		})
	}
}

type progressWriter struct {
	http.ResponseWriter
	d  time.Duration
	rc *http.ResponseController
}

// arm renews the deadline. Not every ResponseWriter supports deadlines
// (recorders in tests); there is nothing to enforce then.
func (p *progressWriter) arm() { _ = p.rc.SetWriteDeadline(time.Now().Add(p.d)) }

func (p *progressWriter) Write(b []byte) (int, error) {
	total := 0
	for {
		n := min(len(b), writeChunk)
		p.arm()
		w, err := p.ResponseWriter.Write(b[:n])
		total += w
		if err != nil || n == len(b) {
			return total, err
		}
		b = b[n:]
	}
}

func (p *progressWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// Flush implements http.Flusher.
func (p *progressWriter) Flush() {
	p.arm()
	_ = p.rc.Flush()
}

// Hijack implements http.Hijacker for websocket upgrades.
func (p *progressWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) { return p.rc.Hijack() }
