package server

import (
	"context"
	"log/slog"
	"strings"
	"sync"

	"github.com/JanWelker/wardend/internal/db"
)

// wardend runs as one instance: the rate limiters, the websocket hub, the
// admin sessions and the upload locks live in the process's memory, so a
// second instance on the same data would split them. Nothing refuses to
// start, because a restart can briefly overlap the old process (a session
// the database has not ended yet, a rolling update outside the chart, which
// uses Recreate) and a server that will not start is worse than a warning.
// Instead each instance checks whether it is alone and says so loudly:
//
//   - the data directory: an exclusive lock on its lock file (wardend.lock),
//     held while the process runs (SQLite and the files);
//   - PostgreSQL: a session-level advisory lock of the schema on a
//     connection of its own (db.InstanceLock), for instances with separate
//     data directories on one database.
//
// The checks repeat every minute, so a warning ends once the other instance
// is gone and appears when one starts later.

// lockFileName is the lock file in the data directory.
const lockFileName = "wardend.lock"

type instanceGuard struct {
	log     *slog.Logger
	dataDir string
	pg      *db.InstanceLock // nil on SQLite

	mu     sync.Mutex
	file   fileLock // nil until taken
	others []string // what found another instance, empty when alone
}

func newInstanceGuard(log *slog.Logger, dataDir, databaseURL string) (*instanceGuard, error) {
	g := &instanceGuard{log: log, dataDir: dataDir}
	if databaseURL != "" {
		l, err := db.NewInstanceLock(databaseURL)
		if err != nil {
			return nil, err
		}
		g.pg = l
	}
	return g, nil
}

// check runs both checks and logs when the result changes.
func (g *instanceGuard) check(ctx context.Context) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var others []string
	if g.file == nil {
		f, held, err := lockDataDir(g.dataDir, lockFileName)
		switch {
		case err != nil:
			g.log.Warn("cannot check for another instance on the data directory", "err", err)
		case held:
			g.file = f
		default:
			others = append(others, "data directory")
		}
	}
	if g.pg != nil {
		held, err := g.pg.Check(ctx)
		switch {
		case err != nil:
			g.log.Warn("cannot check for another instance on the database", "err", err)
		case !held:
			others = append(others, "database")
		}
	}
	switch {
	case len(others) > 0 && strings.Join(others, ",") != strings.Join(g.others, ","):
		g.log.Error("another wardend instance uses the same "+strings.Join(others, " and ")+
			": running more than one instance is not supported (rate limits, the websocket hub and admin sessions are per process); stop the other instance",
			"shared", strings.Join(others, ","))
	case len(others) == 0 && len(g.others) > 0:
		g.log.Info("no other wardend instance found any more")
	}
	g.others = others
}

// status is what the admin diagnostics show: "" when this process is alone.
func (g *instanceGuard) status() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.others) == 0 {
		return ""
	}
	return "another instance uses the same " + strings.Join(g.others, " and ")
}

func (g *instanceGuard) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.file != nil {
		_ = g.file.Close()
		g.file = nil
	}
	if g.pg != nil {
		_ = g.pg.Close()
	}
}

// CheckInstance runs the check for another instance now (it also runs every
// minute as the instance-check job).
func (s *Server) CheckInstance(ctx context.Context) { s.instance.check(ctx) }
