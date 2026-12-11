package notify

import (
	"bytes"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
)

func TestFrameVarInt(t *testing.T) {
	for _, tt := range []struct {
		n      int
		prefix []byte
	}{
		{0, []byte{0x00}},
		{1, []byte{0x01}},
		{127, []byte{0x7f}},
		{128, []byte{0x80, 0x01}},
		{300, []byte{0xac, 0x02}},
		{16383, []byte{0xff, 0x7f}},
		{16384, []byte{0x80, 0x80, 0x01}},
	} {
		payload := bytes.Repeat([]byte{0x90}, tt.n)
		f := AppendFrame(nil, payload)
		if !bytes.Equal(f[:len(tt.prefix)], tt.prefix) || len(f) != len(tt.prefix)+tt.n {
			t.Errorf("n=%d: prefix % x", tt.n, f[:len(tt.prefix)])
		}
		p, rest, err := SplitFrame(f, 1<<20)
		if err != nil || len(rest) != 0 || !bytes.Equal(p, payload) {
			t.Errorf("n=%d: split err=%v rest=%d", tt.n, err, len(rest))
		}
	}
}

func TestSplitFrameErrors(t *testing.T) {
	for name, in := range map[string][]byte{
		"empty":            {},
		"truncated prefix": {0x80},
		"six byte prefix":  {0x80, 0x80, 0x80, 0x80, 0x80, 0x01},
		"payload short":    {0x05, 1, 2},
		"huge":             {0xff, 0xff, 0xff, 0xff, 0x0f},
	} {
		if _, _, err := SplitFrame(in, 1024); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, _, err := SplitFrame(AppendFrame(nil, make([]byte, 20)), 10); err == nil {
		t.Error("over max accepted")
	}
}

func TestParseHandshake(t *testing.T) {
	ok := []string{
		`{"protocol":"messagepack","version":1}` + "\x1e",
		`{"protocol":"messagepack","version":1}`,
		`{"version":1,"protocol":"messagepack"}` + "\x1e",
	}
	for _, s := range ok {
		if err := ParseHandshake([]byte(s)); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	bad := []string{"", "\x1e", "{}", `{"protocol":"json","version":1}` + "\x1e", `{"protocol":"messagepack","version":2}`,
		`{"protocol":"messagepack","version":1}{"x":1}`, "not json", `[1]`}
	for _, s := range bad {
		if err := ParseHandshake([]byte(s)); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	if ParseHandshake(bytes.Repeat([]byte(" "), maxHandshake+1)) == nil {
		t.Error("oversized accepted")
	}
}

func TestCheckClientMessage(t *testing.T) {
	if err := CheckClientMessage(pingFrame); err != nil {
		t.Errorf("ping: %v", err)
	}
	if err := CheckClientMessage(append(append([]byte{}, pingFrame...), pingFrame...)); err != nil {
		t.Errorf("two pings: %v", err)
	}
	for name, in := range map[string][]byte{"empty": {}, "not array": {0x01, 0x01}, "trailing garbage": append(append([]byte{}, pingFrame...), 0x05)} {
		if CheckClientMessage(in) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPingFrameIsFramedArray(t *testing.T) {
	p, _, err := SplitFrame(pingFrame, 10)
	if err != nil || !bytes.Equal(p, []byte{0x91, 0x06}) {
		t.Fatalf("ping frame: %v % x", err, p)
	}
}

// The exact bytes for a user update, as vaultwarden builds them.
func TestInvocationBytes(t *testing.T) {
	d := time.Unix(1780315200, 0)
	got := invocation("dev", app.SyncVault, userDatePayload("u1", d))
	want := []byte{
		0x95, 0x01, 0x80, 0xc0, // [1, {}, nil,
		0xae, 'R', 'e', 'c', 'e', 'i', 'v', 'e', 'M', 'e', 's', 's', 'a', 'g', 'e',
		0x91, 0x83, // [ {3 entries}
		0xa9, 'C', 'o', 'n', 't', 'e', 'x', 't', 'I', 'd', 0xa3, 'd', 'e', 'v',
		0xa4, 'T', 'y', 'p', 'e', 0x05,
		0xa7, 'P', 'a', 'y', 'l', 'o', 'a', 'd', 0x82,
		0xa6, 'U', 's', 'e', 'r', 'I', 'd', 0xa2, 'u', '1',
		0xa4, 'D', 'a', 't', 'e', 0xd7, 0xff,
	}
	want = append(want, be64(1780315200)...)
	want = AppendFrame(nil, want)
	if !bytes.Equal(got, want) {
		t.Fatalf("got  % x\nwant % x", got, want)
	}
}

func FuzzClientMessage(f *testing.F) {
	f.Add(pingFrame)
	f.Add([]byte{0x80, 0x80, 0x80, 0x80, 0x10})
	f.Add([]byte("{\"protocol\":\"messagepack\",\"version\":1}\x1e"))
	f.Add(AppendFrame(nil, make([]byte, 200)))
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = ParseHandshake(b)
		err := CheckClientMessage(b)
		// Anything accepted must split cleanly into frames.
		if err == nil {
			rest := b
			for len(rest) > 0 {
				var p []byte
				var e error
				p, rest, e = SplitFrame(rest, maxClientFrame)
				if e != nil || len(p) == 0 {
					t.Fatalf("accepted message does not split: %v", e)
				}
			}
		}
		p, rest, err := SplitFrame(b, 1<<16)
		if err == nil && len(p)+len(rest) > len(b) {
			t.Fatal("split grew the input")
		}
	})
}
