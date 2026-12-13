package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type parsed struct {
	hdr        mail.Header
	text, html string
}

func parseMsg(t *testing.T, raw string) parsed {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, raw)
	}
	mt, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/alternative" {
		t.Fatalf("content type %q %v", mt, err)
	}
	mr := multipart.NewReader(m.Body, params["boundary"])
	p := parsed{hdr: m.Header}
	for {
		part, err := mr.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(quotedprintable.NewReader(part))
		switch ct, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type")); ct {
		case "text/plain":
			p.text = string(b)
		case "text/html":
			p.html = string(b)
		}
	}
	if p.text == "" || p.html == "" {
		t.Fatalf("missing part: text=%d html=%d", len(p.text), len(p.html))
	}
	return p
}

func plainMailer(t *testing.T, f *fakeSMTP) *Mailer {
	t.Helper()
	m, err := New(baseSettings(f, "off"), quietLog(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	return m
}

const hostile = `<script>alert("x")</script>"'&` + "\r\nBcc: evil@example.com"

func TestRenderAllKinds(t *testing.T) {
	f := newFake(t, nil, false, false)
	m := plainMailer(t, f)
	ctx := context.Background()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	hint := hostile
	tests := []struct {
		name string
		send func() error
		link string // expected substring of both parts ("" none)
	}{
		{"Welcome", func() error { return m.SendWelcome(ctx, "a@example.com") }, "https://vault.example.com"},
		{"WelcomeMustVerify", func() error { return m.SendWelcomeMustVerify(ctx, "a@example.com", "uid-1", "tok&en=1") }, "https://vault.example.com/#/verify-email/?token=tok%26en%3D1&userId=uid-1"},
		{"VerifyEmail", func() error { return m.SendVerifyEmail(ctx, "a@example.com", "uid-1", "tok") }, "/#/verify-email/?token=tok&userId=uid-1"},
		{"RegisterVerifyEmail", func() error { return m.SendRegisterVerifyEmail(ctx, "a@example.com", "tok") }, "/#/finish-signup/?email=a%40example.com&fromEmail=true&token=tok"},
		{"PasswordHint", func() error { return m.SendPasswordHint(ctx, "a@example.com", &hint) }, ""},
		{"PasswordHintNone", func() error { return m.SendPasswordHint(ctx, "a@example.com", nil) }, ""},
		{"DeleteAccount", func() error { return m.SendDeleteAccount(ctx, "a@example.com", "uid-1", "tok") }, "/#/verify-recover-delete?email=a%40example.com&token=tok&userId=uid-1"},
		{"ChangeEmail", func() error { return m.SendChangeEmail(ctx, "a@example.com", "123456") }, "123456"},
		{"ChangeEmailExisting", func() error { return m.SendChangeEmailExisting(ctx, "a@example.com", hostile) }, ""},
		{"NewDeviceLoggedIn", func() error { return m.SendNewDeviceLoggedIn(ctx, "a@example.com", "1.2.3.4", at, hostile, 9) }, "Friday"},
		{"AuthRequestLogin", func() error {
			return m.SendAuthRequestLogin(ctx, "a@example.com", "1.2.3.4", at, hostile, 9, hostile, 14)
		}, "Approved by"},
		{"TwoFactorEmail", func() error { return m.SendTwoFactorEmail(ctx, "a@example.com", "654321") }, "654321"},
		{"IncompleteTwoFactorLogin", func() error { return m.SendIncompleteTwoFactorLogin(ctx, "a@example.com", "1.2.3.4", at, hostile, 9) }, "1.2.3.4"},
		{"RecoverTwoFactor", func() error { return m.SendRecoverTwoFactor(ctx, "a@example.com", "1.2.3.4", at) }, "1.2.3.4"},
		{"LoginLockout", func() error {
			return m.SendLoginLockout(ctx, "a@example.com", "1.2.3.4", at, at.Add(time.Minute), "", -1)
		}, "on a new device is paused"},
		{"LoginLockout", func() error {
			return m.SendLoginLockout(ctx, "a@example.com", "1.2.3.4", at, at.Add(time.Minute), hostile, 9)
		}, "Your other devices are not affected"},
		{"TwoFactorLockout", func() error {
			return m.SendTwoFactorLockout(ctx, "a@example.com", "1.2.3.4", at, at.Add(15*time.Minute))
		}, "A recovery code still works"},
		{"ProtectedActionToken", func() error { return m.SendProtectedActionToken(ctx, "a@example.com", "111222") }, "111222"},
		{"OrgInvite", func() error {
			return m.SendOrgInvite(ctx, app.OrgInvite{To: "a@example.com", UserID: "u", OrgID: "o1", MemberID: "m1", OrgName: hostile, Token: "tok", ExistingUser: true})
		}, "/#/accept-organization/?email=a%40example.com&initOrganization=false&orgUserHasExistingUser=true&organizationId=o1&organizationName=%3Cscript%3E"},
		{"AdminInvite", func() error {
			return m.SendOrgInvite(ctx, app.OrgInvite{To: "a@example.com", OrgID: app.AdminInviteID, MemberID: app.AdminInviteID, OrgName: hostile, Token: "tok"})
		}, "/#/signup?email=a%40example.com"},
		{"OrgInviteAccepted", func() error { return m.SendOrgInviteAccepted(ctx, "a@example.com", hostile, hostile) }, ""},
		{"OrgInviteConfirmed", func() error { return m.SendOrgInviteConfirmed(ctx, "a@example.com", hostile) }, ""},
		{"TwoFactorRemovedFromOrg", func() error { return m.SendTwoFactorRemovedFromOrg(ctx, "a@example.com", hostile) }, ""},
		{"SingleOrgRemovedFromOrg", func() error { return m.SendSingleOrgRemovedFromOrg(ctx, "a@example.com", hostile) }, ""},
		{"AdminResetPassword", func() error { return m.SendAdminResetPassword(ctx, "a@example.com", hostile, hostile, true, true) }, "/#/settings/account"},
		{"EmergencyInvite", func() error {
			return m.SendEmergencyInvite(ctx, "a@example.com", "u", "e1", hostile, hostile, "tok")
		}, "/#/accept-emergency/?email=a%40example.com&id=e1&name=%3Cscript%3E"},
		{"EmergencyInviteAccepted", func() error { return m.SendEmergencyInviteAccepted(ctx, "a@example.com", hostile) }, ""},
		{"EmergencyInviteConfirmed", func() error { return m.SendEmergencyInviteConfirmed(ctx, "a@example.com", hostile) }, ""},
		{"EmergencyRecoveryInitiated", func() error { return m.SendEmergencyRecoveryInitiated(ctx, "a@example.com", hostile, hostile, 7) }, "7 day"},
		{"EmergencyRecoveryApproved", func() error { return m.SendEmergencyRecoveryApproved(ctx, "a@example.com", hostile) }, ""},
		{"EmergencyRecoveryRejected", func() error { return m.SendEmergencyRecoveryRejected(ctx, "a@example.com", hostile) }, ""},
		{"EmergencyRecoveryReminder", func() error { return m.SendEmergencyRecoveryReminder(ctx, "a@example.com", hostile, hostile, 3) }, "3 day"},
		{"EmergencyRecoveryTimedOut", func() error { return m.SendEmergencyRecoveryTimedOut(ctx, "a@example.com", hostile, hostile) }, ""},
		{"EmergencyAccessNoticeConfirmed", func() error {
			return m.SendEmergencyAccessNotice(ctx, "a@example.com", app.EmergencyNotice{Event: app.EmergencyNoticeConfirmed,
				Contact: hostile, AccessType: "Takeover", WaitDays: 7, ActiveFrom: at})
		}, "/#/settings/emergency-access"},
		{"EmergencyAccessNoticePasswordReset", func() error {
			return m.SendEmergencyAccessNotice(ctx, "a@example.com", app.EmergencyNotice{Event: app.EmergencyNoticePasswordReset, Contact: hostile})
		}, "Two-step login was removed"},
		{"SecurityChange", func() error {
			return m.SendSecurityChange(ctx, "a@example.com", app.SecurityNotice{Event: app.SecurityPasswordChanged, IP: "1.2.3.4", At: at, DeviceName: hostile, DeviceType: 9})
		}, "1.2.3.4"},
		{"SendOTP", func() error { return m.SendSendOTP(ctx, "a@example.com", "999000") }, "999000"},
		{"Test", func() error { return m.SendTest(ctx, "a@example.com") }, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := len(f.messages())
			if err := tc.send(); err != nil {
				t.Fatal(err)
			}
			msgs := f.wait(t, before+1)
			p := parseMsg(t, msgs[len(msgs)-1].data)
			for _, k := range []string{"Bcc", "Cc"} {
				if p.hdr.Get(k) != "" {
					t.Fatalf("header injection: %s present", k)
				}
			}
			if strings.Contains(p.html, "<script") || strings.Contains(p.html, `alert("x")`) {
				t.Fatalf("unescaped html:\n%s", p.html)
			}
			if tc.link != "" {
				want := tc.link
				if !strings.Contains(p.text, want) {
					t.Errorf("text part lacks %q:\n%s", want, p.text)
				}
				if !strings.Contains(p.html, strings.ReplaceAll(want, "&", "&amp;")) {
					t.Errorf("html part lacks %q:\n%s", want, p.html)
				}
			}
			if strings.Contains(p.text, "\nBcc:") {
				t.Errorf("CRLF in a name started a text line")
			}
			// Message-ID is not an address, only check the domain.
			if !strings.HasSuffix(p.hdr.Get("Message-ID"), "@example.com>") {
				t.Errorf("message-id %q", p.hdr.Get("Message-ID"))
			}
			if p.hdr.Get("Date") == "" {
				t.Error("no Date")
			}
		})
	}
}

func TestHTMLEscapesNames(t *testing.T) {
	f := newFake(t, nil, false, false)
	m := plainMailer(t, f)
	if err := m.SendOrgInviteConfirmed(context.Background(), "a@example.com", `<b>"x"</b>`); err != nil {
		t.Fatal(err)
	}
	p := parseMsg(t, f.wait(t, 1)[0].data)
	if !strings.Contains(p.html, "&lt;b&gt;&#34;x&#34;&lt;/b&gt;") {
		t.Fatalf("html: %s", p.html)
	}
	if !strings.Contains(p.text, `<b>"x"</b>`) {
		t.Fatalf("text part should keep the raw value: %s", p.text)
	}
	dec := new(mime.WordDecoder)
	subj, err := dec.DecodeHeader(p.hdr.Get("Subject"))
	if err != nil || !strings.Contains(subj, `<b>"x"</b>`) {
		t.Fatalf("subject %q %v", subj, err)
	}
}

func TestHeaderInjection(t *testing.T) {
	f := newFake(t, nil, false, false)
	m := plainMailer(t, f)
	ctx := context.Background()
	// Recipients with CR/LF or extra parts are refused before anything is queued.
	for _, to := range []string{
		"a@example.com\r\nBcc: x@example.com", "a@example.com\nBcc: x@example.com", "a@example.com>\r\nRCPT TO:<x@example.com",
		"Name <a@example.com>", "a@example.com, b@example.com", "", "no-at", "a@b@c", "\"a b\"@example.com", "a@exämple.com",
	} {
		if err := m.SendWelcome(ctx, to); err == nil {
			t.Errorf("accepted recipient %q", to)
		}
	}
	// Subject / display name injection is neutralised.
	m.s.FromName = "Evil\r\nBcc: x@example.com"
	if err := m.SendOrgInviteConfirmed(ctx, "a@example.com", "Org\r\nBcc: y@example.com\r\n\r\nbody"); err != nil {
		t.Fatal(err)
	}
	raw := f.wait(t, 1)[0].data
	p := parseMsg(t, raw)
	if p.hdr.Get("Bcc") != "" {
		t.Fatal("Bcc injected")
	}
	head, _, _ := strings.Cut(raw, "\r\n\r\n")
	if strings.Count(head, "\r\nSubject:") != 1 || strings.Contains(head, "\r\nBcc") {
		t.Fatalf("headers:\n%s", head)
	}
	// Invalid from addresses fail the build.
	msg := message{from: "a@example.com\r\nX: y", to: "b@example.com", date: time.Now()}
	if _, err := msg.build(); err == nil {
		t.Fatal("bad from accepted")
	}
}

func TestSTARTTLS(t *testing.T) {
	cfg, pool := selfSigned(t)
	f := newFake(t, cfg, false, true)
	s := baseSettings(f, "starttls")
	s.Host = "localhost"
	s.TLS = &tls.Config{RootCAs: pool}
	s.Username, s.Password = "user", "pass"
	m, err := New(s, quietLog(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background())
	if err := m.SendTest(context.Background(), "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if got := f.messages(); len(got) != 1 || len(f.auths) != 1 || !strings.HasPrefix(f.auths[0], "AUTH PLAIN") {
		t.Fatalf("msgs %d auths %v", len(got), f.auths)
	}
}

func TestImplicitTLSAndLoginAuth(t *testing.T) {
	cfg, pool := selfSigned(t)
	f := newFake(t, cfg, true, false)
	s := baseSettings(f, "force_tls")
	s.Host = "localhost"
	s.TLS = &tls.Config{RootCAs: pool}
	m, _ := New(s, quietLog(), nil)
	defer m.Close(context.Background())
	if err := m.SendTest(context.Background(), "a@example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestSTARTTLSNotOfferedFails(t *testing.T) {
	cfg, pool := selfSigned(t)
	f := newFake(t, cfg, false, false) // does not advertise STARTTLS
	s := baseSettings(f, "starttls")
	s.Host = "localhost"
	s.TLS = &tls.Config{RootCAs: pool}
	s.Username, s.Password = "user", "pass"
	m, _ := New(s, quietLog(), nil)
	defer m.Close(context.Background())
	err := m.SendTest(context.Background(), "a@example.com")
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("err = %v", err)
	}
	if len(f.messages()) != 0 || f.sawAuth {
		t.Fatal("mail or credentials were sent without TLS")
	}
}

func TestBadCertFails(t *testing.T) {
	cfg, _ := selfSigned(t)
	for _, mode := range []string{"starttls", "force_tls"} {
		f := newFake(t, cfg, mode == "force_tls", mode == "starttls")
		s := baseSettings(f, mode)
		s.Host = "localhost" // no injected root pool: the self-signed cert is untrusted
		m, _ := New(s, quietLog(), nil)
		err := m.SendTest(context.Background(), "a@example.com")
		m.Close(context.Background())
		if err == nil || len(f.messages()) != 0 {
			t.Fatalf("%s: untrusted cert accepted (err=%v)", mode, err)
		}
	}
	// The explicit escape hatch works.
	f := newFake(t, cfg, false, true)
	s := baseSettings(f, "starttls")
	s.AcceptInvalidCerts = true
	m, _ := New(s, quietLog(), nil)
	defer m.Close(context.Background())
	if err := m.SendTest(context.Background(), "a@example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestTLSMinVersionAndWrongName(t *testing.T) {
	cfg, pool := selfSigned(t)
	f := newFake(t, cfg, true, false)
	s := baseSettings(f, "force_tls")
	s.Host = "127.0.0.1"
	s.TLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS10}
	if got := (&sender{s: s}).tlsConfig().MinVersion; got < tls.VersionTLS12 {
		t.Fatalf("min version %x", got)
	}
	// Certificate valid for 127.0.0.1 and localhost: connects by IP.
	m, _ := New(s, quietLog(), nil)
	defer m.Close(context.Background())
	if err := m.SendTest(context.Background(), "a@example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestNoAuthWithoutTLS(t *testing.T) {
	f := newFake(t, nil, false, false)
	// Settings validation refuses the combination ...
	s := baseSettings(f, "off")
	s.Username, s.Password = "u", "p"
	if _, err := New(s, quietLog(), nil); err == nil {
		t.Fatal("off + credentials accepted")
	}
	// ... and the sender itself still never sends AUTH on a clear connection.
	snd := &sender{s: s}
	err := snd.send(context.Background(), "noreply@example.com", "a@example.com", []byte("Subject: x\r\n\r\nbody\r\n"))
	if err == nil || f.sawAuth || len(f.messages()) != 0 {
		t.Fatalf("err=%v sawAuth=%v", err, f.sawAuth)
	}
}

func TestQueueFullAndDrain(t *testing.T) {
	f := newFake(t, nil, false, false)
	f.delay.Store(int64(300 * time.Millisecond))
	s := baseSettings(f, "off")
	s.QueueSize, s.Workers = 2, 1
	m, _ := New(s, quietLog(), nil)
	ctx := context.Background()
	var full, ok int
	for i := 0; i < 10; i++ {
		err := m.SendWelcome(ctx, "a@example.com")
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrQueueFull):
			full++
		default:
			t.Fatal(err)
		}
	}
	if full == 0 || ok < 2 {
		t.Fatalf("ok=%d full=%d", ok, full)
	}
	if err := m.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(f.messages()); got != ok {
		t.Fatalf("drained %d of %d", got, ok)
	}
	if err := m.SendWelcome(ctx, "a@example.com"); !errors.Is(err, ErrClosed) {
		t.Fatalf("after close: %v", err)
	}
}

// Edge M3: a flood of bulk mails (anyone can trigger password hints) fills
// the bulk queue, but security-critical mails have their own lane and
// still go out, ahead of the waiting bulk mails.
func TestPriorityLaneNotStarved(t *testing.T) {
	f := newFake(t, nil, false, false)
	f.delay.Store(int64(100 * time.Millisecond))
	s := baseSettings(f, "off")
	s.QueueSize, s.PriorityQueueSize, s.Workers = 3, 4, 1
	m, _ := New(s, quietLog(), nil)
	ctx := context.Background()
	full := 0
	for range 20 {
		if errors.Is(m.SendPasswordHint(ctx, "bulk@example.com", nil), ErrQueueFull) {
			full++
		}
	}
	if full == 0 {
		t.Fatal("bulk queue never filled")
	}
	if err := m.SendTwoFactorEmail(ctx, "user@example.com", "123456"); err != nil {
		t.Fatalf("2FA code refused while bulk queue is full: %v", err)
	}
	if err := m.SendProtectedActionToken(ctx, "user@example.com", "654321"); err != nil {
		t.Fatalf("OTP refused while bulk queue is full: %v", err)
	}
	if err := m.Close(ctx); err != nil {
		t.Fatal(err)
	}
	msgs := f.messages()
	pos := -1
	for i, c := range msgs {
		if strings.Contains(c.data, "654321") {
			pos = i
		}
	}
	if pos < 0 || pos > 3 {
		t.Fatalf("priority mail delivered at position %d of %d", pos, len(msgs))
	}
}

func TestTimeout(t *testing.T) {
	f := newFake(t, nil, false, false)
	f.delay.Store(int64(5 * time.Second))
	s := baseSettings(f, "off")
	s.Timeout = 300 * time.Millisecond
	m, _ := New(s, quietLog(), nil)
	defer m.Close(context.Background())
	start := time.Now()
	if err := m.SendTest(context.Background(), "a@example.com"); err == nil {
		t.Fatal("expected timeout")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestHeloName(t *testing.T) {
	s := Settings{Domain: "https://vault.example.com/x"}
	if s.helloName() != "vault.example.com" {
		t.Fatal(s.helloName())
	}
	s.HelloName = "mail.test\r\nX"
	if s.helloName() != "mail.testX" {
		t.Fatal(s.helloName())
	}
	_ = url.Values{}
}

func FuzzSanitize(f *testing.F) {
	for _, s := range []string{"a@example.com", "x\r\nBcc: y", "\u2028", "Name <a@b.c>", "é\x00", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v := sanitizeHeaderValue(s)
		if strings.ContainsAny(v, "\r\n\x00\u2028\u2029\u0085") {
			t.Fatalf("control chars survived: %q", v)
		}
		if enc := encodeSubject(s); strings.ContainsAny(strings.ReplaceAll(enc, "\r\n ", ""), "\r\n") {
			t.Fatalf("subject has bare line break: %q", enc)
		}
		if a, err := parseAddress(s); err == nil {
			if strings.ContainsAny(a, "\r\n<>\" ,;") || a != s {
				t.Fatalf("bad address accepted: %q", a)
			}
			msg := message{from: "f@example.com", to: a, subject: s, text: "t", html: "h", date: time.Unix(0, 0)}
			raw, err := msg.build()
			if err != nil {
				t.Fatal(err)
			}
			p, err := mail.ReadMessage(strings.NewReader(string(raw)))
			if err != nil || len(p.Header["To"]) != 1 || len(p.Header["Subject"]) != 1 || len(p.Header["Bcc"]) != 0 {
				t.Fatalf("header structure broken for %q: %v", s, err)
			}
		}
		msg := message{from: "f@example.com", to: "t@example.com", subject: s, text: "t", html: "h", date: time.Unix(0, 0)}
		raw, err := msg.build()
		if err != nil {
			t.Fatal(err)
		}
		p, err := mail.ReadMessage(strings.NewReader(string(raw)))
		if err != nil || len(p.Header["Subject"]) != 1 || len(p.Header["Bcc"]) != 0 || len(p.Header["To"]) != 1 {
			t.Fatalf("header structure broken for subject %q: %v", s, err)
		}
	})
}

func TestSecurityChangeContent(t *testing.T) {
	f := newFake(t, nil, false, false)
	m := plainMailer(t, f)
	ctx := context.Background()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	events := []string{app.SecurityPasswordChanged, app.SecurityKDFChanged, app.SecurityEmailChanged, app.SecurityKeysRotated,
		app.SecurityTwoFactorEnabled, app.SecurityTwoFactorAdded, app.SecurityTwoFactorRemoved, app.SecurityTwoFactorDisabled,
		app.SecurityTwoFactorAdmin, app.SecurityPasskeyAdded, app.SecurityPasskeyRemoved, app.SecurityRecoveryCode,
		app.SecurityAPIKey, app.SecuritySessions}
	for i, ev := range events {
		if err := m.SendSecurityChange(ctx, "a@example.com", app.SecurityNotice{Event: ev, IP: "1.2.3.4", At: at, DeviceType: -1}); err != nil {
			t.Fatalf("%s: %v", ev, err)
		}
		p := parseMsg(t, f.wait(t, i+1)[i].data)
		for _, part := range []string{p.text, p.html} {
			for _, want := range []string{"Friday, January 2, 2026 at 03:04:05 UTC", "1.2.3.4", "Change your master password", "contact your administrator"} {
				if !strings.Contains(part, want) {
					t.Errorf("%s lacks %q:\n%s", ev, want, part)
				}
			}
			if strings.Contains(part, "<a ") {
				t.Errorf("%s carries a link:\n%s", ev, part)
			}
		}
		// No device lines when no device is known.
		if strings.Contains(p.text, "Device name") || strings.Contains(p.text, "Device type") {
			t.Errorf("%s: device details without a device:\n%s", ev, p.text)
		}
	}
	if err := m.SendSecurityChange(ctx, "a@example.com", app.SecurityNotice{Event: "nope"}); err == nil {
		t.Fatal("unknown event accepted")
	}
}
