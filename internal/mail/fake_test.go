package mail

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type captured struct {
	from, to string
	data     string
}

// fakeSMTP is a minimal in-process SMTP server.
type fakeSMTP struct {
	t        *testing.T
	ln       net.Listener
	tlsCfg   *tls.Config // non-nil: serves STARTTLS (or implicit TLS)
	implicit bool
	starttls bool // advertise STARTTLS
	mu       sync.Mutex
	msgs     []captured
	auths    []string
	sawAuth  bool
	delay    atomic.Int64 // time.Duration; set by tests while the server goroutine runs
	notify   chan struct{}
	// rcptReply, when set, decides the reply to the n-th RCPT TO (1-based)
	// over the server's lifetime: "" accepts, anything else is sent as is.
	rcptReply func(n int) string // guarded by mu: tests set it while the server runs
	// dropConn, when set, closes the n-th connection (1-based) right after accepting it.
	dropConn func(n int) bool // guarded by mu
	rcpts    atomic.Int32
	conns    atomic.Int32
}

func selfSigned(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pool
}

func newFake(t *testing.T, tlsCfg *tls.Config, implicit, starttls bool) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{t: t, ln: ln, tlsCfg: tlsCfg, implicit: implicit, starttls: starttls, notify: make(chan struct{}, 100)}
	t.Cleanup(func() { ln.Close() })
	go f.serve()
	return f
}

func (f *fakeSMTP) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeSMTP) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeSMTP) handle(c net.Conn) {
	defer c.Close()
	f.mu.Lock()
	drop := f.dropConn
	f.mu.Unlock()
	if n := int(f.conns.Add(1)); drop != nil && drop(n) {
		return
	}
	if f.implicit {
		tc := tls.Server(c, f.tlsCfg)
		if tc.Handshake() != nil {
			return
		}
		c = tc
	}
	if d := time.Duration(f.delay.Load()); d > 0 {
		time.Sleep(d)
	}
	r := bufio.NewReader(c)
	w := func(s string) { c.Write([]byte(s + "\r\n")) }
	w("220 fake ESMTP")
	isTLS := f.implicit
	var from, to string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			c.Write([]byte("250-fake\r\n"))
			if f.starttls && !isTLS {
				c.Write([]byte("250-STARTTLS\r\n"))
			}
			c.Write([]byte("250-8BITMIME\r\n250 AUTH PLAIN LOGIN\r\n"))
		case up == "STARTTLS":
			w("220 go ahead")
			tc := tls.Server(c, f.tlsCfg)
			if tc.Handshake() != nil {
				return
			}
			c, r, isTLS = tc, bufio.NewReader(tc), true
			w = func(s string) { tc.Write([]byte(s + "\r\n")) }
		case strings.HasPrefix(up, "AUTH"):
			f.mu.Lock()
			f.sawAuth = true
			f.auths = append(f.auths, line)
			f.mu.Unlock()
			if strings.HasPrefix(up, "AUTH LOGIN") {
				w("334 VXNlcm5hbWU6")
				r.ReadString('\n')
				w("334 UGFzc3dvcmQ6")
				r.ReadString('\n')
			}
			w("235 ok")
		case strings.HasPrefix(up, "MAIL FROM:"):
			from = line[10:]
			w("250 ok")
		case strings.HasPrefix(up, "RCPT TO:"):
			to = line[8:]
			f.mu.Lock()
			rcptReply := f.rcptReply
			f.mu.Unlock()
			if rcptReply != nil {
				if reply := rcptReply(int(f.rcpts.Add(1))); reply != "" {
					w(reply)
					continue
				}
			}
			w("250 ok")
		case up == "DATA":
			w("354 go")
			var sb strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				sb.WriteString(strings.TrimPrefix(l, "."))
			}
			f.mu.Lock()
			f.msgs = append(f.msgs, captured{from, to, sb.String()})
			f.mu.Unlock()
			f.notify <- struct{}{}
			w("250 queued")
		case up == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func (f *fakeSMTP) messages() []captured {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]captured(nil), f.msgs...)
}

func (f *fakeSMTP) wait(t *testing.T, n int) []captured {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for len(f.messages()) < n {
		select {
		case <-f.notify:
		case <-deadline:
			t.Fatalf("timeout waiting for %d messages, have %d", n, len(f.messages()))
		}
	}
	return f.messages()
}

func baseSettings(f *fakeSMTP, sec string) Settings {
	return Settings{
		Host: "127.0.0.1", Port: f.port(), Security: sec, From: "noreply@example.com", FromName: "wardend",
		Timeout: 3 * time.Second, Domain: "https://vault.example.com", QueueSize: 8, Workers: 1, DrainTimeout: 3 * time.Second,
	}
}

func (f *fakeSMTP) setRcptReply(fn func(n int) string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rcptReply = fn
}

func (f *fakeSMTP) setDropConn(fn func(n int) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropConn = fn
}
