package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
	"github.com/ppanel/ppanel/apps/agent/internal/transient"
)

// Watchdog start modes (apply result `watchdogMode`).
const (
	WatchdogModeSystemd  = "systemd"  // own transient unit: outside the agent unit's cgroup (survives stop/restart/upgrade)
	WatchdogModeDetached = "detached" // setsid child: survives an agent crash/SIGKILL, not a systemd unit stop
)

// WatchdogStart describes a started watchdog. Pid may be 0 when systemd did not report it (the liveness
// check uses the watchdog lock, never the pid).
type WatchdogStart struct {
	Pid  int
	Mode string
	Unit string
}

// Spawner starts `<Self> firewall-watchdog --state-dir … --apply-id …`. Under systemd (INVOCATION_ID set
// and systemd-run found) it runs the watchdog as its own transient unit, so the agent unit's KillMode can
// never reach it; otherwise — or when systemd-run fails — it falls back to a setsid child. Exec args only,
// never a shell.
type Spawner struct {
	Self string // absolute agent binary
	Exec execx.Executor
	// Getenv / FindBin / Detached override the system (tests).
	Getenv   func(string) string
	FindBin  func(name string) (string, bool)
	Detached func(binary string, args []string, logPath string) (int, error)
	Log      *slog.Logger
}

// WatchdogUnit is the transient unit name of an apply (applyId charset is valid in unit names).
func WatchdogUnit(applyID string) string { return "ppanel-fw-watchdog-" + applyID }

// SystemdRunArgs builds the systemd-run argv (without the binary) for the watchdog of applyID.
func SystemdRunArgs(self, stateDir, applyID string) []string {
	logPath := filepath.Join(stateDir, "firewall", applyID, fileWDLog)
	return []string{
		"--unit=" + WatchdogUnit(applyID),
		"--collect",
		"--quiet",
		"--description=pPanel firewall watchdog " + applyID,
		"--property=Type=exec",
		"--property=KillMode=process",
		"--property=StandardOutput=append:" + logPath,
		"--property=StandardError=append:" + logPath,
		"--",
		self, "firewall-watchdog", "--state-dir", stateDir, "--apply-id", applyID,
	}
}

func (s *Spawner) getenv(k string) string {
	if s.Getenv != nil {
		return s.Getenv(k)
	}
	return os.Getenv(k)
}

func (s *Spawner) find(n string) (string, bool) {
	if s.FindBin != nil {
		return s.FindBin(n)
	}
	return execx.Find(n, "")
}

func (s *Spawner) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// UnderSystemd reports whether the agent runs as a systemd service with systemd-run available.
func (s *Spawner) UnderSystemd() (string, bool) {
	return transient.UnderSystemd(s.getenv, s.find)
}

// Spawn starts the watchdog (systemd transient unit first, setsid fallback).
func (s *Spawner) Spawn(stateDir, applyID string) (WatchdogStart, error) {
	if !ApplyIDRe.MatchString(applyID) || !filepath.IsAbs(stateDir) || !filepath.IsAbs(s.Self) {
		return WatchdogStart{}, fmt.Errorf("invalid watchdog arguments")
	}
	if bin, ok := s.UnderSystemd(); ok && s.Exec != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		res, err := s.Exec.Run(ctx, bin, SystemdRunArgs(s.Self, stateDir, applyID), 15*time.Second, 64<<10)
		cancel()
		if err == nil && res.ExitCode == 0 {
			st := WatchdogStart{Mode: WatchdogModeSystemd, Unit: WatchdogUnit(applyID), Pid: s.mainPID(applyID)}
			s.log().Info("firewall watchdog started as a transient systemd unit", "applyId", applyID, "unit", st.Unit, "pid", st.Pid)
			return st, nil
		}
		msg := ""
		if err != nil {
			msg = err.Error()
		} else {
			msg = fmt.Sprintf("exit %d: %s", res.ExitCode, truncate(strings.TrimSpace(string(res.Stderr)), 300))
		}
		s.log().Warn("systemd-run failed; falling back to a detached (setsid) watchdog", "applyId", applyID, "error", msg)
	}
	det := s.Detached
	if det == nil {
		det = startDetachedWithLog
	}
	pid, err := det(s.Self, []string{"firewall-watchdog", "--state-dir", stateDir, "--apply-id", applyID},
		filepath.Join(stateDir, "firewall", applyID, fileWDLog))
	if err != nil {
		return WatchdogStart{}, err
	}
	s.log().Info("firewall watchdog started detached (setsid)", "applyId", applyID, "pid", pid)
	return WatchdogStart{Pid: pid, Mode: WatchdogModeDetached}, nil
}

// mainPID asks systemd for the unit's MainPID (best effort; 0 when unknown).
func (s *Spawner) mainPID(applyID string) int {
	bin, ok := s.find("systemctl")
	if !ok {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := s.Exec.Run(ctx, bin, []string{"show", "--property=MainPID", "--value", WatchdogUnit(applyID) + ".service"}, 5*time.Second, 4<<10)
	if err != nil || res.ExitCode != 0 {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(res.Stdout)))
	return n
}

func startDetachedWithLog(binary string, args []string, logPath string) (int, error) {
	lf, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return 0, err
	}
	defer lf.Close()
	return execx.StartDetached(binary, args, lf)
}
