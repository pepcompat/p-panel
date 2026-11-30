package transient

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
)

type rec struct{ c []execx.Cmd }

func (r *rec) RunCmd(_ context.Context, c execx.Cmd) (execx.Result, error) {
	r.c = append(r.c, c)
	return execx.Result{}, nil
}

func TestWaitArgs(t *testing.T) {
	got := strings.Join(WaitArgs("ppanel-plugin-op1", "d", 30*time.Minute, "/usr/local/bin/ppanel-agent", []string{"adapter-exec", "--params", "/p"}), " ")
	want := "--unit=ppanel-plugin-op1 --wait --pipe --collect --quiet --description=d --property=Type=exec --property=RuntimeMaxSec=1800 --property=UMask=0077 -- /usr/local/bin/ppanel-agent adapter-exec --params /p"
	if got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
}

func TestRunnerModes(t *testing.T) {
	r := &rec{}
	run := &Runner{Self: "/usr/local/bin/ppanel-agent", Exec: r, Getenv: func(string) string { return "" }}
	out, err := run.Run(context.Background(), "ppanel-plugin-x1", "d", []string{"adapter-exec"}, time.Minute, 1024)
	if err != nil || out.Mode != ModeDirect || r.c[0].Binary != "/usr/local/bin/ppanel-agent" {
		t.Fatalf("direct: %v %+v", err, out)
	}
	run.Getenv = func(k string) string { return map[string]string{"INVOCATION_ID": "1"}[k] }
	run.FindBin = func(string) (string, bool) { return "", false }
	if out, _ := run.Run(context.Background(), "ppanel-plugin-x1", "d", nil, time.Minute, 1024); out.Mode != ModeDirect {
		t.Fatal("no systemd-run binary must fall back to direct")
	}
	run.FindBin = func(n string) (string, bool) { return "/usr/bin/" + n, true }
	if out, _ := run.Run(context.Background(), "ppanel-plugin-x1", "d", nil, time.Minute, 1024); out.Mode != ModeSystemd || r.c[2].Binary != "/usr/bin/systemd-run" {
		t.Fatalf("systemd: %+v", out)
	}
	for _, bad := range []string{"x", "ppanel-plugin-", "ppanel-plugin-a;b", "ppanel-plugin-../x", "ppanel-plugin-a b", "--unit=x"} {
		if _, err := run.Run(context.Background(), bad, "d", nil, time.Minute, 1024); err == nil {
			t.Errorf("unit %q accepted", bad)
		}
	}
	if _, err := (&Runner{Self: "ppanel-agent", Exec: r}).Run(context.Background(), "ppanel-plugin-x", "d", nil, time.Minute, 1); err == nil {
		t.Fatal("relative self accepted")
	}
}
