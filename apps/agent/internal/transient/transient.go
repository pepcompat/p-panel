// Package transient runs this agent binary as a transient systemd unit (P11 watchdog, P12 adapter-exec).
//
// Under systemd the agent's own unit is sandboxed (ProtectSystem=strict, reduced capability set,
// NoNewPrivileges). Work that must change the host — package installs, service changes, the P11 firewall
// watchdog — runs as its own transient unit started by PID 1 (`systemd-run`), outside the agent unit's
// cgroup and sandbox. Exec argv only, never a shell. Outside systemd the same subcommand runs directly.
package transient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
)

// Execution modes reported in results.
const (
	ModeSystemd = "systemd" // transient unit via systemd-run --wait --pipe
	ModeDirect  = "direct"  // child process of the agent (no systemd)
)

// UnitNameRe bounds the transient unit names this package creates (prefix + id; valid systemd unit chars).
var UnitNameRe = regexp.MustCompile(`^ppanel-[a-z]+(-[a-z]+)?-[A-Za-z0-9][A-Za-z0-9_-]{0,80}$`)

// UnderSystemd reports whether the agent runs as a systemd service (INVOCATION_ID set) with systemd-run
// available, and returns the systemd-run path.
func UnderSystemd(getenv func(string) string, find func(string) (string, bool)) (string, bool) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if find == nil {
		find = func(n string) (string, bool) { return execx.Find(n, "") }
	}
	if getenv("INVOCATION_ID") == "" {
		return "", false
	}
	return find("systemd-run")
}

// WaitArgs builds the `systemd-run --wait --pipe` argv (without the binary) that runs self with args as
// the transient unit `unit`, and returns its exit status and output through the pipes.
func WaitArgs(unit, description string, maxRuntime time.Duration, self string, args []string) []string {
	out := []string{
		"--unit=" + unit,
		"--wait",
		"--pipe",
		"--collect",
		"--quiet",
		"--description=" + description,
		"--property=Type=exec",
		fmt.Sprintf("--property=RuntimeMaxSec=%d", int(maxRuntime/time.Second)),
		"--property=UMask=0077",
		"--",
		self,
	}
	return append(out, args...)
}

// Runner runs `<Self> <args>` as a transient unit (under systemd) or directly.
type Runner struct {
	Self string // absolute agent binary
	Exec execx.CmdRunner
	// Getenv / FindBin override the system (tests).
	Getenv  func(string) string
	FindBin func(name string) (string, bool)
}

// Outcome is one run.
type Outcome struct {
	Result execx.Result
	Mode   string
	Unit   string
}

// Run executes self with args. unit names the transient unit (ignored in direct mode).
func (r *Runner) Run(ctx context.Context, unit, description string, args []string, timeout time.Duration, maxOut int) (Outcome, error) {
	if r.Exec == nil || !filepath.IsAbs(r.Self) || filepath.Clean(r.Self) != r.Self {
		return Outcome{}, errors.New("transient: invalid runner (absolute agent binary required)")
	}
	if !UnitNameRe.MatchString(unit) {
		return Outcome{}, fmt.Errorf("transient: invalid unit name %q", unit)
	}
	if bin, ok := UnderSystemd(r.Getenv, r.FindBin); ok {
		// systemd-run itself is killed at timeout; RuntimeMaxSec makes PID 1 stop the unit too.
		res, err := r.Exec.RunCmd(ctx, execx.Cmd{Binary: bin, Args: WaitArgs(unit, description, timeout, r.Self, args),
			Timeout: timeout + 30*time.Second, MaxOut: maxOut, Long: timeout > 9*time.Minute})
		return Outcome{Result: res, Mode: ModeSystemd, Unit: unit + ".service"}, err
	}
	res, err := r.Exec.RunCmd(ctx, execx.Cmd{Binary: r.Self, Args: args, Timeout: timeout, MaxOut: maxOut,
		Long: timeout > 9*time.Minute})
	return Outcome{Result: res, Mode: ModeDirect}, err
}
