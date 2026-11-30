package firewall

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
)

type recExec struct {
	calls   [][]string
	runExit int
	runErr  error
}

func (r *recExec) Run(_ context.Context, bin string, args []string, _ time.Duration, _ int) (execx.Result, error) {
	r.calls = append(r.calls, append([]string{bin}, args...))
	if strings.HasSuffix(bin, "systemctl") {
		return execx.Result{Stdout: []byte("4242\n")}, nil
	}
	if r.runErr != nil {
		return execx.Result{}, r.runErr
	}
	return execx.Result{ExitCode: r.runExit, Stderr: []byte("Failed to start transient service unit")}, nil
}

const applyUUID = "0195f000-0000-7000-8000-00000000e2e1"

func TestSystemdRunArgs(t *testing.T) {
	got := SystemdRunArgs("/usr/local/bin/ppanel-agent", "/var/lib/ppanel-agent", applyUUID)
	want := []string{
		"--unit=ppanel-fw-watchdog-" + applyUUID, "--collect", "--quiet",
		"--description=pPanel firewall watchdog " + applyUUID,
		"--property=Type=exec", "--property=KillMode=process",
		"--property=StandardOutput=append:/var/lib/ppanel-agent/firewall/" + applyUUID + "/watchdog.log",
		"--property=StandardError=append:/var/lib/ppanel-agent/firewall/" + applyUUID + "/watchdog.log",
		"--", "/usr/local/bin/ppanel-agent", "firewall-watchdog", "--state-dir", "/var/lib/ppanel-agent", "--apply-id", applyUUID,
	}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("got %q", got)
	}
}

func newSpawner(env map[string]string, bins map[string]bool, ex *recExec, detachedCalls *[][]string) *Spawner {
	return &Spawner{Self: "/opt/ppanel-agent/ppanel-agent", Exec: ex,
		Log:    slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Getenv: func(k string) string { return env[k] },
		FindBin: func(n string) (string, bool) {
			if bins[n] {
				return "/usr/bin/" + n, true
			}
			return "", false
		},
		Detached: func(bin string, args []string, logPath string) (int, error) {
			*detachedCalls = append(*detachedCalls, append([]string{bin, logPath}, args...))
			return 777, nil
		}}
}

func TestSpawnerModes(t *testing.T) {
	sd := "/var/lib/ppanel-agent"
	all := map[string]bool{"systemd-run": true, "systemctl": true}
	under := map[string]string{"INVOCATION_ID": "abc"}
	cases := []struct {
		name     string
		env      map[string]string
		bins     map[string]bool
		ex       *recExec
		mode     string
		pid      int
		detached int
	}{
		{"systemd ok", under, all, &recExec{}, WatchdogModeSystemd, 4242, 0},
		{"systemd-run fails -> detached", under, all, &recExec{runExit: 1}, WatchdogModeDetached, 777, 1},
		{"systemd-run error -> detached", under, all, &recExec{runErr: errors.New("boom")}, WatchdogModeDetached, 777, 1},
		{"no INVOCATION_ID -> detached", map[string]string{}, all, &recExec{}, WatchdogModeDetached, 777, 1},
		{"no systemd-run -> detached", under, map[string]bool{}, &recExec{}, WatchdogModeDetached, 777, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var det [][]string
			st, err := newSpawner(c.env, c.bins, c.ex, &det).Spawn(sd, applyUUID)
			if err != nil || st.Mode != c.mode || st.Pid != c.pid || len(det) != c.detached {
				t.Fatalf("%+v %v det=%v", st, err, det)
			}
			if c.mode == WatchdogModeSystemd {
				if st.Unit != "ppanel-fw-watchdog-"+applyUUID || c.ex.calls[0][0] != "/usr/bin/systemd-run" ||
					c.ex.calls[1][len(c.ex.calls[1])-1] != "ppanel-fw-watchdog-"+applyUUID+".service" {
					t.Fatalf("%+v %v", st, c.ex.calls)
				}
			} else {
				d := det[0]
				if d[0] != "/opt/ppanel-agent/ppanel-agent" || d[1] != sd+"/firewall/"+applyUUID+"/watchdog.log" ||
					strings.Join(d[2:], " ") != "firewall-watchdog --state-dir "+sd+" --apply-id "+applyUUID {
					t.Fatalf("detached argv %q", d)
				}
			}
		})
	}
	var det [][]string
	if _, err := newSpawner(under, all, &recExec{}, &det).Spawn(sd, "../x"); err == nil {
		t.Fatal("bad applyId accepted")
	}
	if _, err := newSpawner(under, all, &recExec{}, &det).Spawn("relative", applyUUID); err == nil {
		t.Fatal("relative state dir accepted")
	}
}
