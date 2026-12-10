package httpx

import "testing"

func TestLogSafe(t *testing.T) {
	if got := LogSafe("/a\r\nlevel=ERROR msg=forged\n"); got != "/alevel=ERROR msg=forged" {
		t.Fatalf("LogSafe = %q", got)
	}
	if got := LogSafe("plain"); got != "plain" {
		t.Fatalf("LogSafe = %q", got)
	}
}
