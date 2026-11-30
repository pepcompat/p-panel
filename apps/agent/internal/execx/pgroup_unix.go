//go:build unix

package execx

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func setProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// signalGroup sends sig to the process group led by cmd's process. It is a
// no-op before start; ESRCH (group already gone) is not an error.
func signalGroup(cmd *exec.Cmd, sig os.Signal) error {
	if cmd.Process == nil {
		return nil
	}
	s, ok := sig.(syscall.Signal)
	if !ok {
		s = syscall.SIGKILL
	}
	pid := cmd.Process.Pid
	if pid <= 1 {
		return nil
	}
	err := syscall.Kill(-pid, s)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	if err != nil {
		// fall back to the leader only
		return cmd.Process.Signal(sig)
	}
	return nil
}

// StartDetached starts binary (absolute) with args in its OWN session (setsid): it is not in the
// caller's process group, so it survives the caller being killed (P11 firewall watchdog). stdout and
// stderr go to logFile (may be nil = /dev/null); the environment is the fixed minimal one. The child
// is reaped in the background while the caller lives; afterwards init (tini in the lab) reaps it.
func StartDetached(binary string, args []string, logFile *os.File) (int, error) {
	if !filepath.IsAbs(binary) || filepath.Clean(binary) != binary {
		return 0, fmt.Errorf("execx: binary must be a clean absolute path: %q", binary)
	}
	if len(args) > MaxArgs {
		return 0, ErrUnsafeArg
	}
	for _, a := range args {
		if len(a) > MaxArgBytes || strings.ContainsAny(a, "\x00\n\r") {
			return 0, ErrUnsafeArg
		}
	}
	cmd := exec.Command(binary, args...)
	cmd.Env = append([]string(nil), fixedEnv...)
	cmd.Dir = "/"
	cmd.Stdin = nil
	if logFile != nil {
		cmd.Stdout, cmd.Stderr = logFile, logFile
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	go func() { _ = cmd.Wait() }()
	return pid, nil
}
