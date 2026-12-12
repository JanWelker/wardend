package db

import (
	"strings"
	"testing"
)

// Begin would take the writer lock with no deadline; it must refuse
// without touching the connection (a nil inner connection would panic).
func TestPgConnBeginRefused(t *testing.T) {
	if tx, err := (&pgConn{}).Begin(); err == nil || tx != nil {
		t.Fatalf("Begin = %v, %v; want an error", tx, err)
	}
}

func TestRebind(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"none", "SELECT 1", "SELECT 1"},
		{"simple", "SELECT a FROM t WHERE x=? AND y=?", "SELECT a FROM t WHERE x=$1 AND y=$2"},
		{"in list", "DELETE FROM t WHERE id IN (?,?,?)", "DELETE FROM t WHERE id IN ($1,$2,$3)"},
		{"string literal", "SELECT '?' , ? FROM t", "SELECT '?' , $1 FROM t"},
		{"escaped quote", "SELECT 'it''s ?', ?", "SELECT 'it''s ?', $1"},
		{"identifier", `SELECT "a?b" FROM t WHERE x=?`, `SELECT "a?b" FROM t WHERE x=$1`},
		{"line comment", "SELECT ? -- what?\nFROM t WHERE y=?", "SELECT $1 -- what?\nFROM t WHERE y=$2"},
		{"block comment", "SELECT /* ? */ ?", "SELECT /* ? */ $1"},
		{"dollar quoted", "SELECT $$ ? $$, $tag$ ? $tag$, ?", "SELECT $$ ? $$, $tag$ ? $tag$, $1"},
		{"numbered param untouched", "SELECT $1", "SELECT $1"},
		{"unterminated literal", "SELECT '?", "SELECT '?"},
		{"ten and more", "?,?,?,?,?,?,?,?,?,?,?", "$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Rebind(c.in); got != c.want {
				t.Fatalf("Rebind(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestIsWrite(t *testing.T) {
	cases := []struct {
		q    string
		want bool
	}{
		{"SELECT 1", false},
		{"  update t SET x=1 RETURNING x", true},
		{"\n\tINSERT INTO t VALUES (1) RETURNING *", true},
		{"DELETE FROM t WHERE x=1 RETURNING x", true},
		{"(SELECT 1)", false},
		{"show lock_timeout", false},
		{"VALUES (1)", false},
		{"/* c */ -- d\n select 1", false},
		// Fails closed: anything that is not plainly a read is a write.
		{"WITH a AS (SELECT 1) SELECT * FROM a", true},
		{"WITH a AS (DELETE FROM t RETURNING x) SELECT * FROM a", true},
		{"/* c */ DELETE FROM t RETURNING x", true},
		{"-- c\nUPDATE t SET x=1 RETURNING x", true},
		{"EXPLAIN ANALYZE DELETE FROM t", true},
		{"/* unterminated", true},
		{"-- only a comment", true},
		{"SELECTX 1", true},
		{"", true},
	}
	for _, c := range cases {
		if got := isWrite(c.q); got != c.want {
			t.Errorf("isWrite(%q) = %v, want %v", c.q, got, c.want)
		}
	}
}

func TestParsePostgresURL(t *testing.T) {
	const secret = "s3cr3t-pw"
	cases := []struct {
		name string
		url  string
		ok   bool
	}{
		{"postgresql", "postgresql://app:" + secret + "@db.example.com:5432/app", true},
		{"postgres", "postgres://app:" + secret + "@db.example.com/app?sslmode=verify-full", true},
		{"bad sslmode", "postgres://app:" + secret + "@db.example.com/app?sslmode=" + secret, false},
		{"no host", "postgres:///app?password=" + secret, false},
		{"other scheme", "mysql://app:" + secret + "@db.example.com/app", false},
		{"garbage", "postgres://app:" + secret + "@db.example.com:port/app", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := ParsePostgresURL(c.url)
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
			if err != nil {
				for _, leak := range []string{secret, "db.example.com"} {
					if strings.Contains(err.Error(), leak) {
						t.Fatalf("error %q leaks %q", err, leak)
					}
				}
				return
			}
			if cfg.RuntimeParams["application_name"] != "wardend" || cfg.RuntimeParams["lock_timeout"] == "" {
				t.Fatalf("runtime params = %v", cfg.RuntimeParams)
			}
		})
	}
}
