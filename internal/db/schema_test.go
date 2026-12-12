package db_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/db/dbtest"
)

// Both migration sets have the same versions and names: a migration added
// for one dialect needs its twin in the other.
func TestMigrationSetsMatch(t *testing.T) {
	lite, err := db.MigrationsFor(db.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.MigrationsFor(db.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	name := func(ms []db.Migration) []string {
		var out []string
		for _, m := range ms {
			out = append(out, fmt.Sprintf("%04d_%s", m.Version, m.Name))
		}
		return out
	}
	if a, b := name(lite), name(pg); !slices.Equal(a, b) {
		t.Fatalf("migrations differ:\n  sqlite:   %v\n  postgres: %v", a, b)
	}
}

// pgOnlyColumns exist only in the PostgreSQL schema, on purpose.
var pgOnlyColumns = map[string]bool{
	"auth_requests.rowid": true, // SQLite's implicit rowid, explicit on PostgreSQL
}

// column is a column as both schemas can describe it.
type column struct {
	Type    string // text, int or bytes
	NotNull bool
	NoCase  bool
}

type schema struct {
	Columns map[string]column // table.column
	Unique  []string          // table(col,col) [partial]
	Indexes []string          // non-unique: table name(col,col) [partial]
	FKs     []string          // table(cols) -> table(cols) on delete X
}

// The SQLite and PostgreSQL schemas after all migrations have the same
// tables, columns, types, nullability, case-insensitive columns, unique
// keys, indexes and foreign keys.
func TestSchemasEquivalent(t *testing.T) {
	if !dbtest.Postgres() {
		t.Skip("needs " + dbtest.EnvURL)
	}
	ctx := context.Background()
	lite, err := db.Open(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer lite.Close()
	ls := sqliteSchema(t, lite)
	ps := postgresSchema(t, dbtest.Open(t))
	for k := range pgOnlyColumns {
		delete(ps.Columns, k)
	}

	var diffs []string
	for k, c := range ls.Columns {
		if p, ok := ps.Columns[k]; !ok {
			diffs = append(diffs, "column only in SQLite: "+k)
		} else if p != c {
			diffs = append(diffs, fmt.Sprintf("column %s: sqlite %+v, postgres %+v", k, c, p))
		}
	}
	for k := range ps.Columns {
		if _, ok := ls.Columns[k]; !ok {
			diffs = append(diffs, "column only in PostgreSQL: "+k)
		}
	}
	diffs = append(diffs, diffSets("unique key", ls.Unique, ps.Unique)...)
	diffs = append(diffs, diffSets("index", ls.Indexes, ps.Indexes)...)
	diffs = append(diffs, diffSets("foreign key", ls.FKs, ps.FKs)...)
	if len(ls.Columns) < 100 || len(ls.FKs) < 20 {
		diffs = append(diffs, fmt.Sprintf("introspection found too little: %d columns, %d foreign keys", len(ls.Columns), len(ls.FKs)))
	}
	sort.Strings(diffs)
	for _, d := range diffs {
		t.Error(d)
	}
}

func diffSets(what string, a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, what+" only in SQLite: "+x)
		}
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			out = append(out, what+" only in PostgreSQL: "+x)
		}
	}
	return out
}

// each runs q and calls row for every result row with a scan function.
func each(t *testing.T, d *sql.DB, row func(scan func(dest ...any)), q string, args ...any) {
	t.Helper()
	rows, err := d.Query(q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		row(func(dest ...any) {
			if err := rows.Scan(dest...); err != nil {
				t.Fatal(err)
			}
		})
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func strs(t *testing.T, d *sql.DB, q string, args ...any) []string {
	t.Helper()
	var out []string
	each(t, d, func(scan func(...any)) {
		var s string
		scan(&s)
		out = append(out, s)
	}, q, args...)
	return out
}

func sqliteType(decl string) string {
	switch strings.ToUpper(decl) {
	case "TEXT":
		return "text"
	case "INTEGER":
		return "int"
	case "BLOB":
		return "bytes"
	}
	return "?" + decl
}

var nocaseColumn = regexp.MustCompile(`(?im)^\s*(\w+)\s+TEXT\b[^,\n]*COLLATE\s+NOCASE`)

func partialSuffix(partial bool) string {
	if partial {
		return " partial"
	}
	return ""
}

func sqliteSchema(t *testing.T, d *sql.DB) schema {
	t.Helper()
	s := schema{Columns: map[string]column{}}
	tables := strs(t, d, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	for _, tb := range tables {
		var ddl string
		if err := d.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, tb).Scan(&ddl); err != nil {
			t.Fatal(err)
		}
		nocase := map[string]bool{}
		for _, m := range nocaseColumn.FindAllStringSubmatch(ddl, -1) {
			nocase[m[1]] = true
		}
		var pk []string
		each(t, d, func(scan func(...any)) {
			var name, typ string
			var notNull, pkPos int
			scan(&name, &typ, &notNull, &pkPos)
			s.Columns[tb+"."+name] = column{Type: sqliteType(typ), NotNull: notNull == 1 || pkPos > 0, NoCase: nocase[name]}
			if pkPos > 0 {
				pk = append(pk, name)
			}
		}, `SELECT name, type, "notnull", pk FROM pragma_table_info(?) ORDER BY cid`, tb)
		uniq := map[string]bool{}
		if len(pk) > 0 {
			uniq[tb+"("+strings.Join(sortedCopy(pk), ",")+")"] = true
		}
		type idx struct {
			name            string
			unique, partial bool
		}
		var idxs []idx
		each(t, d, func(scan func(...any)) {
			var i idx
			scan(&i.name, &i.unique, &i.partial)
			idxs = append(idxs, i)
		}, `SELECT name, "unique", partial FROM pragma_index_list(?)`, tb)
		for _, i := range idxs {
			cols := strs(t, d, `SELECT name FROM pragma_index_info(?) ORDER BY seqno`, i.name)
			if i.unique {
				uniq[tb+"("+strings.Join(sortedCopy(cols), ",")+")"+partialSuffix(i.partial)] = true
			} else {
				s.Indexes = append(s.Indexes, i.name+" "+tb+"("+strings.Join(cols, ",")+")"+partialSuffix(i.partial))
			}
		}
		for k := range uniq {
			s.Unique = append(s.Unique, k)
		}
		type fk struct {
			ref, onDelete string
			from, to      []string
		}
		fks := map[int]*fk{}
		var order []int
		each(t, d, func(scan func(...any)) {
			var id int
			var ref, from, to, onDelete string
			scan(&id, &ref, &from, &to, &onDelete)
			f := fks[id]
			if f == nil {
				f = &fk{ref: ref, onDelete: onDelete}
				fks[id] = f
				order = append(order, id)
			}
			f.from = append(f.from, from)
			f.to = append(f.to, to)
		}, `SELECT id, "table", "from", "to", on_delete FROM pragma_foreign_key_list(?) ORDER BY id, seq`, tb)
		for _, id := range order {
			f := fks[id]
			s.FKs = append(s.FKs, fmt.Sprintf("%s(%s) -> %s(%s) on delete %s", tb, strings.Join(f.from, ","), f.ref,
				strings.Join(f.to, ","), strings.ToLower(f.onDelete)))
		}
	}
	return s
}

func sortedCopy(v []string) []string {
	c := slices.Clone(v)
	sort.Strings(c)
	return c
}

func postgresSchema(t *testing.T, d *sql.DB) schema {
	t.Helper()
	s := schema{Columns: map[string]column{}}
	each(t, d, func(scan func(...any)) {
		var tb, col, typ, nullable, coll string
		scan(&tb, &col, &typ, &nullable, &coll)
		c := column{NotNull: nullable == "NO", NoCase: coll == "nocase"}
		switch typ {
		case "text":
			c.Type = "text"
			if coll != "C" && coll != "nocase" && tb != "schema_migrations" { // the runner creates that one
				t.Errorf("%s.%s has collation %q, want C or nocase", tb, col, coll)
			}
		case "bigint", "integer":
			c.Type = "int"
		case "bytea":
			c.Type = "bytes"
		default:
			c.Type = "?" + typ
		}
		s.Columns[tb+"."+col] = c
	}, `SELECT table_name, column_name, data_type, is_nullable, COALESCE(collation_name, '')
		FROM information_schema.columns WHERE table_schema = current_schema()`)

	each(t, d, func(scan func(...any)) {
		var tb, name, cols string
		var unique, partial bool
		scan(&tb, &name, &unique, &partial, &cols)
		if unique {
			s.Unique = append(s.Unique, tb+"("+strings.Join(sortedCopy(strings.Split(cols, ",")), ",")+")"+partialSuffix(partial))
		} else {
			s.Indexes = append(s.Indexes, name+" "+tb+"("+cols+")"+partialSuffix(partial))
		}
	}, `SELECT c.relname, i.relname, x.indisunique, x.indpred IS NOT NULL,
			array_to_string(ARRAY(SELECT a.attname FROM unnest(x.indkey) WITH ORDINALITY k(attnum, n)
				JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum ORDER BY k.n), ',')
		FROM pg_index x JOIN pg_class c ON c.oid = x.indrelid JOIN pg_class i ON i.oid = x.indexrelid
		WHERE c.relnamespace = current_schema()::regnamespace`)

	actions := map[string]string{"a": "no action", "r": "restrict", "c": "cascade", "n": "set null", "d": "set default"}
	each(t, d, func(scan func(...any)) {
		var tb, ref, del, from, to string
		scan(&tb, &ref, &del, &from, &to)
		s.FKs = append(s.FKs, fmt.Sprintf("%s(%s) -> %s(%s) on delete %s", tb, from, ref, to, actions[del]))
	}, `SELECT c.relname, r.relname, con.confdeltype,
			array_to_string(ARRAY(SELECT a.attname FROM unnest(con.conkey) WITH ORDINALITY k(attnum, n)
				JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum ORDER BY k.n), ','),
			array_to_string(ARRAY(SELECT a.attname FROM unnest(con.confkey) WITH ORDINALITY k(attnum, n)
				JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.attnum ORDER BY k.n), ',')
		FROM pg_constraint con JOIN pg_class c ON c.oid = con.conrelid JOIN pg_class r ON r.oid = con.confrelid
		WHERE con.contype = 'f' AND c.relnamespace = current_schema()::regnamespace`)
	return s
}
