package store

import "github.com/JanWelker/wardend/internal/db"

// The store writes one query text per statement for both databases. What
// makes that work, and the few places where the SQL really differs:
//
//   - Placeholders are "?" everywhere; the PostgreSQL driver wrapper turns
//     them into $1, $2, ... (db.Rebind). Go bools go in as 0/1.
//   - Portable: ON CONFLICT (...) DO UPDATE/NOTHING, RETURNING, COALESCE,
//     CASE, EXISTS, LIMIT, subqueries. Not portable, never use: INSERT OR
//     IGNORE/REPLACE, julianday/strftime/datetime, json_* functions, rowid
//     (except auth_requests, which has a real rowid column on PostgreSQL),
//     GROUP_CONCAT, PRAGMA, "?" inside SQL comments is fine but jsonb's "?"
//     operators are not.
//   - Timestamps are RFC 3339 text in TimeFormat (fixed width, UTC), so
//     comparing and ordering them as text is comparing them as times on both
//     (text columns use byte order on PostgreSQL, COLLATE "C"). Arithmetic on
//     times goes through instant/instantPlusDays below.
//   - No quota, limit or access decision reads client-supplied JSON in SQL:
//     parsers differ between the databases (PostgreSQL's jsonb refuses
//     \u0000, SQLite's json_valid accepts it), and a value that does not
//     parse must not stop counting. Keep what a decision needs in a column
//     the server writes (sends.file_size, attachments.file_size).
//   - A failed statement aborts a PostgreSQL transaction: inside Tx, return
//     the error. Expected duplicates use ON CONFLICT instead of catching the
//     error and carrying on.

// instant is the timestamp text expression expr as a comparable point in
// time (julianday on SQLite).
func (s *Store) instant(expr string) string {
	if s.dialect == db.Postgres {
		return "CAST(CAST(" + expr + " AS TEXT) AS TIMESTAMPTZ)"
	}
	return "julianday(" + expr + ")"
}

// instantPlusDays is instant(expr) plus days (an integer expression) days.
func (s *Store) instantPlusDays(expr, days string) string {
	if s.dialect == db.Postgres {
		return s.instant(expr) + " + (" + days + ") * INTERVAL '1 day'"
	}
	return s.instant(expr) + " + " + days
}
