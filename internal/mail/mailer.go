package mail

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	htmpl "html/template"
	"log/slog"
	"sync"
	ttmpl "text/template"
	"time"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

var (
	htmlTmpl = htmpl.Must(htmpl.ParseFS(templateFS, "templates/base.html.tmpl"))
	textTmpl = ttmpl.Must(ttmpl.ParseFS(templateFS, "templates/body.txt.tmpl"))
)

// product is the name shown in mails.
const product = "wardend"

// ErrQueueFull is returned when the mail queue has no room. It does not
// depend on the recipient, so it reveals nothing about accounts.
var ErrQueueFull = errors.New("mail: queue full")

// ErrClosed is returned after Close.
var ErrClosed = errors.New("mail: mailer closed")

type detail struct{ Label, Value string }

// content is the data every mail renders from. All fields reach the HTML
// part through html/template, which escapes them for their context; the text
// part gets control characters neutralised by the builders (cleanText).
type content struct {
	Subject     string
	Title       string
	Paras       []string
	Details     []detail
	Code        string
	ActionLabel string
	ActionURL   string
	Footer      string

	Product string
	SiteURL string
}

type queued struct {
	kind string
	to   string
	raw  []byte
}

// Mailer is the SMTP implementation of app.Mailer. Send* methods render the
// mail immediately and queue it; a bounded pool of workers delivers it, so
// request latency does not depend on the SMTP server or on whether the
// recipient exists. SendTest is synchronous.
type Mailer struct {
	s   Settings
	snd *sender
	log *slog.Logger
	now func() time.Time

	mu     sync.RWMutex
	closed bool
	q      chan queued // bulk mails
	// pq is the reserved lane for security-critical mails (priorityKinds):
	// its own capacity, so a flood of bulk mails cannot fill it, and
	// workers always take from it first, plus one worker that serves only
	// it, so slow bulk deliveries cannot starve it.
	pq chan queued
	wg sync.WaitGroup
	// baseCtx outlives requests; cancelled when the drain deadline passes.
	baseCtx context.Context
	cancel  context.CancelFunc
}

// New validates the settings and starts the workers.
func New(s Settings, log *slog.Logger, now func() time.Time) (*Mailer, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	if now == nil {
		now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Mailer{s: s, snd: &sender{s: s}, log: log, now: now, q: make(chan queued, s.QueueSize),
		pq: make(chan queued, s.PriorityQueueSize), baseCtx: ctx, cancel: cancel}
	for i := 0; i < s.Workers; i++ {
		m.wg.Add(1)
		go m.worker()
	}
	m.wg.Add(1)
	go m.priorityWorker()
	return m, nil
}

// priorityKinds are the mails a user waits for or must not miss: login and
// protected-action codes, send access codes and login/lockout alerts.
var priorityKinds = map[string]bool{
	"TwoFactorEmail": true, "ProtectedActionToken": true, "SendOTP": true,
	"NewDeviceLoggedIn": true, "AuthRequestLogin": true, "IncompleteTwoFactorLogin": true, "RecoverTwoFactor": true,
	"TwoFactorLockout": true,
}

// worker delivers priority mails first, bulk mails when none is waiting,
// until both queues are closed and drained.
func (m *Mailer) worker() {
	defer m.wg.Done()
	pq, q := m.pq, m.q
	for pq != nil || q != nil {
		select {
		case j, ok := <-pq:
			if !ok {
				pq = nil
				continue
			}
			m.deliver(j)
			continue
		default:
		}
		select {
		case j, ok := <-pq:
			if !ok {
				pq = nil
				continue
			}
			m.deliver(j)
		case j, ok := <-q:
			if !ok {
				q = nil
				continue
			}
			m.deliver(j)
		}
	}
}

func (m *Mailer) priorityWorker() {
	defer m.wg.Done()
	for j := range m.pq {
		m.deliver(j)
	}
}

func (m *Mailer) deliver(j queued) {
	defer func() {
		if v := recover(); v != nil {
			m.log.Error("mail worker panicked", "kind", j.kind)
		}
	}()
	// The error text may contain server replies; the recipient and body
	// are never logged.
	if err := m.snd.send(m.baseCtx, m.s.From, j.to, j.raw); err != nil {
		m.log.Warn("sending mail failed", "kind", j.kind, "err", err)
	}
}

// Close stops accepting mail and waits for queued mail to be delivered,
// bounded by ctx and the drain timeout; remaining sessions are aborted.
func (m *Mailer) Close(ctx context.Context) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	close(m.q)
	close(m.pq)
	m.mu.Unlock()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	t := time.NewTimer(m.s.DrainTimeout)
	defer t.Stop()
	select {
	case <-done:
		m.cancel()
		return nil
	case <-ctx.Done():
	case <-t.C:
	}
	m.cancel()
	return errors.New("mail: queue not drained before shutdown")
}

func (m *Mailer) render(c content, to string) ([]byte, error) {
	c.Product, c.SiteURL = product, m.s.baseURL()
	var hb, tb bytes.Buffer
	if err := htmlTmpl.ExecuteTemplate(&hb, "base.html.tmpl", c); err != nil {
		return nil, fmt.Errorf("render html: %w", err)
	}
	if err := textTmpl.ExecuteTemplate(&tb, "body.txt.tmpl", c); err != nil {
		return nil, fmt.Errorf("render text: %w", err)
	}
	msg := message{from: m.s.From, fromName: m.s.FromName, to: to, subject: c.Subject,
		text: tb.String(), html: hb.String(), date: m.now()}
	return msg.build()
}

func (m *Mailer) enqueue(kind, to string, c content) error {
	raw, err := m.render(c, to)
	if err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return ErrClosed
	}
	q := m.q
	if priorityKinds[kind] {
		q = m.pq
	}
	select {
	case q <- queued{kind: kind, to: to, raw: raw}:
		return nil
	default:
		m.log.Warn("mail queue full, dropping mail", "kind", kind)
		return ErrQueueFull
	}
}

// sendNow renders and delivers synchronously.
func (m *Mailer) sendNow(ctx context.Context, to string, c content) error {
	raw, err := m.render(c, to)
	if err != nil {
		return err
	}
	return m.snd.send(ctx, m.s.From, to, raw)
}
