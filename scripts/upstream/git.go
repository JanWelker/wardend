package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// gitRunner runs git with a hardened environment: no prompts, no system or
// user config, no hooks, no external diff or textconv drivers.
type gitRunner struct {
	dir         string
	allowProtos string
	timeout     time.Duration
	extraEnv    []string
}

func (g gitRunner) cmd(ctx context.Context, args ...string) *exec.Cmd {
	base := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.attributesFile=/dev/null",
		"-c", "core.excludesFile=/dev/null",
		"-c", "core.quotepath=off",
		"-c", "diff.external=",
		"-c", "protocol.version=2",
	}
	// The subcommand and arguments are built by this program, never by a shell.
	c := exec.CommandContext(ctx, "git", append(base, args...)...) //nolint:gosec // G204: fixed binary, arguments are not shell-interpreted
	c.Dir = g.dir
	proto := g.allowProtos
	if proto == "" {
		proto = "https"
	}
	c.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ALLOW_PROTOCOL="+proto,
		"GIT_EXTERNAL_DIFF=",
		"LC_ALL=C",
	)
	c.Env = append(c.Env, g.extraEnv...)
	return c
}

func (g gitRunner) ctx() (context.Context, context.CancelFunc) {
	t := g.timeout
	if t == 0 {
		t = 10 * time.Minute
	}
	return context.WithTimeout(context.Background(), t)
}

// run returns stdout; on failure the error carries stderr.
func (g gitRunner) run(args ...string) (string, error) {
	ctx, cancel := g.ctx()
	defer cancel()
	c := g.cmd(ctx, args...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		return out.String(), fmt.Errorf("git %s: %w: %s", strings.Join(args[:min(len(args), 3)], " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// capped keeps at most max bytes and counts that more was written.
type capped struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.max - c.buf.Len()
	if room > 0 {
		if len(p) <= room {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:room])
			c.truncated = true
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

// runCapped is like run but keeps only the first limit bytes of stdout.
func (g gitRunner) runCapped(limit int, args ...string) (text string, truncated bool, err error) {
	ctx, cancel := g.ctx()
	defer cancel()
	c := g.cmd(ctx, args...)
	out := &capped{max: limit}
	var errb bytes.Buffer
	c.Stdout, c.Stderr = out, &errb
	if err := c.Run(); err != nil {
		return "", false, fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.buf.String(), out.truncated, nil
}

func (g gitRunner) ok(args ...string) bool {
	_, err := g.run(args...)
	return err == nil
}
