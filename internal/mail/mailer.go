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

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/httpx"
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
	// at is when the mail was queued; no attempt starts after at+maxAge.
	at time.Time
	// attempts counts the deliveries tried so far.
	attempts int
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
	// retries are the timers of mails waiting for their next attempt; they
	// are stopped on Close (a mail not delivered by shutdown is dropped,
	// like the rest of a queue that does not drain in time).
	retries map[*time.Timer]struct{}
	wg      sync.WaitGroup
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
		pq: make(chan queued, s.PriorityQueueSize), retries: map[*time.Timer]struct{}{}, baseCtx: ctx, cancel: cancel}
	for i := 0; i < s.Workers; i++ {
		m.wg.Add(1)
		go m.worker()
	}
	m.wg.Add(1)
	go m.priorityWorker()
	return m, nil
}

// priorityKinds are the mails a user waits for or must not miss: login and
// protected-action codes, send access codes, login/lockout alerts and the
// grantor's emergency access notices.
var priorityKinds = map[string]bool{
	"TwoFactorEmail": true, "ProtectedActionToken": true, "SendOTP": true,
	"NewDeviceLoggedIn": true, "AuthRequestLogin": true, "IncompleteTwoFactorLogin": true, "RecoverTwoFactor": true,
	"TwoFactorLockout": true, "SecurityChange": true,
	// Emergency access steps toward access to the grantor's account: the
	// grantor must get them in time to reject or delete the contact.
	"EmergencyAccessNotice": true, "EmergencyInviteAccepted": true, "EmergencyRecoveryInitiated": true,
	"EmergencyRecoveryReminder": true, "EmergencyRecoveryTimedOut": true,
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

// deliver makes one attempt; a panic in it ends that attempt only (logged
// with the stack, the panic value masked), the worker keeps going.
func (m *Mailer) deliver(j queued) {
	app.Protect(m.log, "mail delivery "+j.kind, func() { m.attempt(j) })
}

func (m *Mailer) attempt(j queued) {
	// A security code delivered after it expired is useless and confusing:
	// the check also covers a mail that waited in the queue for long.
	age := m.now().Sub(j.at)
	if age > m.s.maxAge(j.kind) {
		m.log.Warn("dropping mail that is too old to deliver", "kind", j.kind, "attempts", j.attempts)
		return
	}
	j.attempts++
	// The error text may contain server replies that echo the recipient;
	// LogErr masks addresses. The recipient and body are never logged.
	err := m.snd.send(m.baseCtx, m.s.From, j.to, j.raw)
	if err == nil {
		return
	}
	if !transient(err) || j.attempts >= m.s.RetryAttempts {
		m.log.Warn("sending mail failed", "kind", j.kind, "attempts", j.attempts, "err", httpx.LogErr(err))
		return
	}
	delay := m.s.retryDelay(j.attempts)
	if age+delay > m.s.maxAge(j.kind) {
		m.log.Warn("sending mail failed, too old to retry", "kind", j.kind, "attempts", j.attempts, "err", httpx.LogErr(err))
		return
	}
	m.log.Info("sending mail failed, will retry", "kind", j.kind, "attempts", j.attempts, "in", delay, "err", httpx.LogErr(err))
	m.schedule(j, delay, delay)
}

// schedule queues j again after wait, in the lane of its kind. When the
// lane is full at that moment the mail waits another step (its age limit
// still applies), so a retry never blocks a worker and never exceeds the
// lane's capacity.
func (m *Mailer) schedule(j queued, wait, step time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	var t *time.Timer
	t = time.AfterFunc(wait, func() {
		m.mu.Lock()
		delete(m.retries, t)
		m.mu.Unlock()
		m.requeue(j, step)
	})
	m.retries[t] = struct{}{}
}

func (m *Mailer) requeue(j queued, step time.Duration) {
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return
	}
	q := m.q
	if priorityKinds[j.kind] {
		q = m.pq
	}
	select {
	case q <- j:
		m.mu.RUnlock()
		return
	default:
	}
	m.mu.RUnlock()
	if m.now().Sub(j.at)+step > m.s.maxAge(j.kind) {
		m.log.Warn("mail queue full, dropping retry", "kind", j.kind)
		return
	}
	m.schedule(j, step, step)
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
	for t := range m.retries {
		if t.Stop() {
			m.log.Warn("mail waiting for a retry dropped at shutdown")
		}
		delete(m.retries, t)
	}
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
	case q <- queued{kind: kind, to: to, raw: raw, at: m.now()}:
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
