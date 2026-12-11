package twofactor

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
)

// The signing example of the validation protocol 2.0 documentation.
func TestYubicoSignVector(t *testing.T) {
	key, _ := base64.StdEncoding.DecodeString("mG5be6ZJU1qBGz24yPh/ESM3UdU=")
	got := yubicoSign(key, map[string]string{"id": "1", "nonce": "jrFwbaYFhn0HoxZIsd9LQ6w2ceU",
		"otp": "vvungrrdhvtklknvrtvuvbbkeidikkvgglrvdgrfcdft", "h": "ignored"})
	if got != "+ja8S3IjbX593/LAgTBixwPNGX4=" {
		t.Fatalf("signature = %s", got)
	}
}

func TestOTPFormat(t *testing.T) {
	id := "cccccbdefghi"
	tail := strings.Repeat("v", 32)
	tests := []struct {
		otp    string
		valid  bool
		withID bool
	}{
		{id + tail, true, true},
		{tail, true, false},                        // no public id
		{"cccccc" + tail, true, false},             // public id shorter than 12
		{"cccccccccccccccc" + tail, true, true},    // 48 characters
		{"ccccccccccccccccc" + tail, false, false}, // 49
		{strings.Repeat("v", 31), false, false},
		{id + strings.Repeat("a", 32), false, false}, // not modhex
		{strings.ToUpper(id + tail), false, false},
		{id + tail[:31] + "\n", false, false},
		{"", false, false},
	}
	for _, tc := range tests {
		if got := validOTP(tc.otp); got != tc.valid {
			t.Errorf("validOTP(%q) = %v", tc.otp, got)
		}
		kid, ok := otpKeyID(tc.otp)
		if ok != tc.withID || (ok && kid != tc.otp[:12]) {
			t.Errorf("otpKeyID(%q) = %q %v", tc.otp, kid, ok)
		}
	}
	if !validKeyID(id) || validKeyID(id+"c") || validKeyID("cccccbdefgha") {
		t.Fatal("validKeyID")
	}
}

func signedResponse(key []byte, kv map[string]string) string {
	kv["h"] = yubicoSign(key, kv)
	var b strings.Builder
	for k, v := range kv {
		b.WriteString(k + "=" + v + "\r\n")
	}
	return b.String()
}

func TestCheckYubicoResponse(t *testing.T) {
	key := []byte("0123456789abcdefghij")
	otp := "cccccbdefghi" + strings.Repeat("v", 32)
	nonce := "abcdefghijklmnopqrstuvwxyz012345"
	base := func() map[string]string {
		return map[string]string{"t": "2026-06-01T12:00:00Z0123", "otp": otp, "nonce": nonce, "sl": "100", "status": "OK"}
	}
	parse := func(body string) map[string]string {
		m, err := parseYubicoResponse(body)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return m
	}
	if st, err := checkYubicoResponse(key, parse(signedResponse(key, base())), otp, nonce); err != nil || st != "OK" {
		t.Fatalf("valid: %q %v", st, err)
	}
	if _, err := checkYubicoResponse([]byte("another key of 20 by"), parse(signedResponse(key, base())), otp, nonce); err == nil {
		t.Fatal("wrong key accepted")
	}
	m := parse(signedResponse(key, base()))
	m["status"] = "OK"
	m["sl"] = "50" // tampered after signing
	if _, err := checkYubicoResponse(key, m, otp, nonce); err == nil {
		t.Fatal("tampered answer accepted")
	}
	if _, err := checkYubicoResponse(key, parse(signedResponse(key, base())), otp, "another-nonce"); err == nil {
		t.Fatal("nonce mismatch accepted")
	}
	if _, err := checkYubicoResponse(key, parse(signedResponse(key, base())), "cccccbdefghj"+strings.Repeat("v", 32), nonce); err == nil {
		t.Fatal("otp mismatch accepted")
	}
	unsigned := base()
	if _, err := checkYubicoResponse(key, unsigned, otp, nonce); err == nil {
		t.Fatal("unsigned answer accepted")
	}
	for _, bad := range []string{"status=OK\r\nstatus=OK\r\n", "noequals\r\n", "=v\r\n", "UPPER=1\r\n", strings.Repeat("a", yubicoMaxResponse+1)} {
		if _, err := parseYubicoResponse(bad); err == nil {
			t.Errorf("parse accepted %q", bad[:min(len(bad), 20)])
		}
	}
}

func TestYubicoConfig(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdefghij"))
	tests := []struct {
		name string
		env  map[string]string
		on   bool
		err  bool
	}{
		{"unset", nil, false, false},
		{"complete", map[string]string{"WARDEND_YUBICO_CLIENT_ID": "1", "WARDEND_YUBICO_SECRET_KEY": key}, true, false},
		{"own server", map[string]string{"WARDEND_YUBICO_CLIENT_ID": "1", "WARDEND_YUBICO_SECRET_KEY": key,
			"WARDEND_YUBICO_SERVER": "https://otp.example.com/wsapi/2.0/verify"}, true, false},
		{"id only", map[string]string{"WARDEND_YUBICO_CLIENT_ID": "1"}, false, true},
		{"secret only", map[string]string{"WARDEND_YUBICO_SECRET_KEY": key}, false, true},
		{"id not numeric", map[string]string{"WARDEND_YUBICO_CLIENT_ID": "x1", "WARDEND_YUBICO_SECRET_KEY": key}, false, true},
		{"secret not base64", map[string]string{"WARDEND_YUBICO_CLIENT_ID": "1", "WARDEND_YUBICO_SECRET_KEY": "%%%"}, false, true},
		{"secret short", map[string]string{"WARDEND_YUBICO_CLIENT_ID": "1", "WARDEND_YUBICO_SECRET_KEY": "YWJj"}, false, true},
		{"http server", map[string]string{"WARDEND_YUBICO_CLIENT_ID": "1", "WARDEND_YUBICO_SECRET_KEY": key,
			"WARDEND_YUBICO_SERVER": "http://otp.example.com/verify"}, false, true},
		{"server with query", map[string]string{"WARDEND_YUBICO_CLIENT_ID": "1", "WARDEND_YUBICO_SECRET_KEY": key,
			"WARDEND_YUBICO_SERVER": "https://otp.example.com/verify?x=1"}, false, true},
		{"server with userinfo", map[string]string{"WARDEND_YUBICO_CLIENT_ID": "1", "WARDEND_YUBICO_SECRET_KEY": key,
			"WARDEND_YUBICO_SERVER": "https://u:p@otp.example.com/verify"}, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Lookup = config.MapLookup(tc.env)
			y, err := newYubico(cfg)
			if (err != nil) != tc.err || (y != nil) != tc.on {
				t.Fatalf("newYubico = %v, %v", y, err)
			}
		})
	}
}

func FuzzYubicoResponse(f *testing.F) {
	key := []byte("0123456789abcdefghij")
	otp := "cccccbdefghi" + strings.Repeat("v", 32)
	f.Add(signedResponse(key, map[string]string{"otp": otp, "nonce": "n", "status": "OK"}))
	f.Add("h=\r\nstatus=OK\r\n")
	f.Add("status=REPLAYED_OTP\n\n\nh=abc=\n")
	f.Fuzz(func(t *testing.T, body string) {
		m, err := parseYubicoResponse(body)
		if err != nil {
			return
		}
		if len(m) > 32 {
			t.Fatalf("too many fields: %d", len(m))
		}
		st, err := checkYubicoResponse(key, m, otp, "n")
		if err == nil && (st == "" || m["otp"] != otp || m["nonce"] != "n") {
			t.Fatalf("accepted %q", body)
		}
	})
}

func FuzzYubiKeyOTP(f *testing.F) {
	f.Add("cccccbdefghi" + strings.Repeat("v", 32))
	f.Add(strings.Repeat("c", 48))
	f.Add("cccccbdefghi")
	f.Fuzz(func(t *testing.T, otp string) {
		id, ok := otpKeyID(otp)
		if !ok {
			return
		}
		if !validOTP(otp) || !validKeyID(id) || !strings.HasPrefix(otp, id) || len(otp) < 44 || len(otp) > 48 {
			t.Fatalf("otpKeyID(%q) = %q", otp, id)
		}
	})
}
