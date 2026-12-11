package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ProbeConfig describes what the sandbox must look like from inside.
type ProbeConfig struct {
	Workspace  string   // the only writable host directory (besides the Go build cache)
	ReadOnly   []string // directories that must not be writable (.git, module cache, /usr, ...)
	EmptyDirs  []string // host directories that must look empty inside ($RUNNER_TEMP)
	Canary     string   // value placed in the environment of the processes outside the sandbox
	AllowedEnv []string // environment variable names allowed inside
	HostWrites []string // files to create; the caller checks afterwards that none reached the host
}

var pidDirRe = regexp.MustCompile(`^\d+$`)

// SandboxProbe runs inside the sandbox before the agent starts and returns
// every property that does not hold. The workflow fails on any failure.
func SandboxProbe(c ProbeConfig) []string {
	var fail []string
	bad := func(format string, a ...any) { fail = append(fail, fmt.Sprintf(format, a...)) }

	// 1. No network: no route out and no DNS, only a loopback interface.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var d net.Dialer
	for _, addr := range []string{"1.1.1.1:443", "8.8.8.8:53", "140.82.112.3:443"} {
		if conn, err := d.DialContext(ctx, "tcp", addr); err == nil {
			_ = conn.Close()
			bad("network: connected to %s", addr)
		}
	}
	if _, err := net.DefaultResolver.LookupHost(ctx, "github.com"); err == nil {
		bad("network: DNS resolution works")
	}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if i.Flags&net.FlagLoopback == 0 {
				bad("network: interface %s present", i.Name)
			}
		}
	}

	// 2. Writes: the workspace is writable, .git and the read-only list are not.
	probe := filepath.Join(c.Workspace, ".sandbox-probe")
	if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
		bad("workspace not writable: %v", err)
	} else {
		_ = os.Remove(probe)
	}
	for _, dir := range c.ReadOnly {
		p := filepath.Join(dir, ".sandbox-probe")
		if err := os.WriteFile(p, []byte("x"), 0o600); err == nil {
			_ = os.Remove(p)
			bad("writable: %s", dir)
		}
	}
	if f, err := os.OpenFile(filepath.Join(c.Workspace, ".git", "config"), os.O_WRONLY|os.O_APPEND, 0); err == nil {
		_ = f.Close()
		bad("writable: .git/config")
	}
	for _, p := range c.HostWrites {
		// Expected to succeed on a tmpfs or fail; either way the host must not see it.
		_ = os.WriteFile(p, []byte("sandbox-probe"), 0o600)
	}

	// 3. Hidden host directories.
	for _, dir := range c.EmptyDirs {
		ents, err := os.ReadDir(dir)
		if err == nil && len(ents) > 0 {
			bad("not empty inside the sandbox: %s (%d entries)", dir, len(ents))
		}
	}
	for _, s := range []string{"/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock"} {
		if _, err := os.Lstat(s); err == nil {
			bad("socket visible: %s", s)
		}
	}

	// 4. Own PID namespace: only a handful of processes, none of them the
	// runner, and no process environment carries the host canary.
	ents, err := os.ReadDir("/proc")
	if err != nil {
		bad("cannot read /proc: %v", err)
	}
	n := 0
	for _, e := range ents {
		if !pidDirRe.MatchString(e.Name()) {
			continue
		}
		n++
		comm, _ := os.ReadFile("/proc/" + e.Name() + "/comm") //nolint:gosec // G304: /proc walk
		if s := strings.TrimSpace(string(comm)); s == "systemd" || strings.HasPrefix(s, "Runner.") || s == "claude" || s == "node" {
			bad("host process visible: pid %s (%s)", e.Name(), s)
		}
		if c.Canary != "" {
			env, _ := os.ReadFile("/proc/" + e.Name() + "/environ") //nolint:gosec // G304: /proc walk
			if strings.Contains(string(env), c.Canary) {
				bad("host canary found in the environment of pid %s", e.Name())
			}
		}
	}
	if n > 8 {
		bad("%d processes visible; expected a private PID namespace", n)
	}

	// 5. Environment: only the allowed names, and no new privileges (sudo and
	// other setuid programs cannot gain root).
	allowed := map[string]bool{}
	for _, k := range c.AllowedEnv {
		allowed[k] = true
	}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if !allowed[k] {
			bad("unexpected environment variable %s", k)
		}
		if c.Canary != "" && strings.Contains(v, c.Canary) {
			bad("host canary in environment variable %s", k)
		}
	}
	if st, err := os.ReadFile("/proc/self/status"); err != nil || !regexp.MustCompile(`(?m)^NoNewPrivs:\s+1$`).Match(st) {
		bad("no_new_privs is not set")
	}

	// 6. The Go toolchain works offline.
	gctx, gcancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer gcancel()
	cmd := exec.CommandContext(gctx, "go", "version")
	if out, err := cmd.CombinedOutput(); err != nil {
		bad("go does not run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return fail
}

// CheckHostWrites runs outside the sandbox after the probe: none of the files
// the probe tried to create may exist on the host.
func CheckHostWrites(paths []string) []string {
	var fail []string
	for _, p := range paths {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) { //nolint:gosec // G703: operator-supplied probe paths
			fail = append(fail, "sandbox write reached the host: "+p)
		}
	}
	return fail
}
