package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// runMainEnv makes the test binary behave as the wardend binary: the tests
// below start it as a child process to check exit codes and start-up, which
// cannot be observed in-process (main calls os.Exit).
const runMainEnv = "WARDEND_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// child builds the command; env holds only what the test sets, so the
// developer's own WARDEND_* variables cannot leak in.
func child(ctx context.Context, t *testing.T, env []string, args ...string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, args...) //nolint:gosec // G204: re-executes this test binary
	cmd.Env = append([]string{runMainEnv + "=1"}, env...)
	return cmd
}

func exitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("process did not run to an exit status: %v", err)
	}
	return ee.ExitCode()
}

// Subcommands answer with the documented exit codes: 0 for version and
// help, 2 for a command that does not exist (a typo must not start a server
// or look like success in an init script).
func TestSubcommandExitCodes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, tc := range []struct {
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{[]string{"version"}, 0, "wardend dev", ""},
		{[]string{"--version"}, 0, "wardend dev", ""},
		{[]string{"help"}, 0, "", "usage: wardend"},
		{[]string{"frobnicate"}, 2, "", "usage: wardend"},
	} {
		var out, errOut bytes.Buffer
		cmd := child(ctx, t, nil, tc.args...)
		cmd.Stdout, cmd.Stderr = &out, &errOut
		if got := exitCode(t, cmd.Run()); got != tc.code {
			t.Errorf("%v: exit %d, want %d", tc.args, got, tc.code)
		}
		if !strings.Contains(out.String(), tc.stdout) || !strings.Contains(errOut.String(), tc.stderr) {
			t.Errorf("%v: stdout %q stderr %q", tc.args, out.String(), errOut.String())
		}
	}
}

// The healthcheck subcommand exits 1 when nothing answers; it is the
// container HEALTHCHECK, so a dead server must read as unhealthy.
func TestHealthcheckSubcommandUnhealthy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// Port 1 on loopback is never served; connection refused is immediate.
	cmd := child(ctx, t, []string{"WARDEND_LISTEN_ADDR=127.0.0.1:1"}, "healthcheck")
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	if got := exitCode(t, cmd.Run()); got != 1 || !strings.Contains(errOut.String(), "healthcheck:") {
		t.Fatalf("exit %d, stderr %q", got, errOut.String())
	}
}

// Start-up with unusable configuration fails closed: exit 1, a message on
// stderr naming the problem, no server.
func TestStartupRefusesBadConfiguration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"no domain", []string{"WARDEND_DATA_DIR=" + t.TempDir()}, "WARDEND_DOMAIN"},
		{"data dir is a file", []string{"WARDEND_DOMAIN=http://localhost:8000", "WARDEND_DATA_DIR=" + notADir}, "data dir"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var errOut bytes.Buffer
			cmd := child(ctx, t, tc.env)
			cmd.Stderr = &errOut
			if got := exitCode(t, cmd.Run()); got != 1 {
				t.Fatalf("exit %d, want 1; stderr %q", got, errOut.String())
			}
			if !strings.Contains(errOut.String(), "wardend:") || !strings.Contains(errOut.String(), tc.want) {
				t.Fatalf("stderr %q does not name %q", errOut.String(), tc.want)
			}
		})
	}
}

// A started server stops cleanly on SIGTERM: it logs the shutdown, closes
// everything and exits 0 (a non-zero status would make the orchestrator
// treat every rollout as a crash).
func TestStartAndGracefulShutdownOnSIGTERM(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := child(ctx, t, []string{
		"WARDEND_DOMAIN=http://localhost:8000",
		"WARDEND_DATA_DIR=" + t.TempDir(),
		"WARDEND_LISTEN_ADDR=127.0.0.1:0", // the kernel picks a free port
	})
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	var log []string
	waitFor := func(substr string) {
		t.Helper()
		for l := range lines {
			log = append(log, l)
			if strings.Contains(l, substr) {
				return
			}
		}
		t.Fatalf("process ended before logging %q:\n%s", substr, strings.Join(log, "\n"))
	}
	waitFor(`"listening"`)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitFor(`"shutting down"`)
	for l := range lines { // drain until the process closes stderr
		log = append(log, l)
	}
	if got := exitCode(t, cmd.Wait()); got != 0 {
		t.Fatalf("exit %d after SIGTERM:\n%s", got, strings.Join(log, "\n"))
	}
	if !strings.Contains(strings.Join(log, "\n"), `"stopped"`) {
		t.Fatalf("no stop line:\n%s", strings.Join(log, "\n"))
	}
}
