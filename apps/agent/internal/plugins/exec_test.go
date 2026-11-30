package plugins

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
	"github.com/ppanel/ppanel/apps/agent/internal/transient"
)

func writeParams(t *testing.T, dir string, mode os.FileMode, v any) string {
	t.Helper()
	b, _ := json.Marshal(v)
	p := filepath.Join(dir, "p.json")
	if err := os.WriteFile(p, b, mode); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(p, mode)
	return p
}

func TestReadParamsFile(t *testing.T) {
	dir := t.TempDir()
	req := ExecRequest{Kind: KindDBStatus, StateDir: "/var/lib/ppanel-agent", DB: &DBParams{}}
	p := writeParams(t, dir, 0o600, req)
	got, err := ReadParamsFile(p)
	if err != nil || got.Kind != KindDBStatus {
		t.Fatalf("read: %v", err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("params file not removed after reading")
	}
	p = writeParams(t, dir, 0o644, req)
	if _, err := ReadParamsFile(p); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("0644 accepted: %v", err)
	}
	target := writeParams(t, t.TempDir(), 0o600, req)
	link := filepath.Join(dir, "link.json")
	_ = os.Symlink(target, link)
	if _, err := ReadParamsFile(link); err == nil {
		t.Fatal("symlink followed")
	}
	if _, err := ReadParamsFile("relative.json"); err == nil {
		t.Fatal("relative path accepted")
	}
	bad := writeParams(t, dir, 0o600, map[string]any{"kind": KindDBStatus, "stateDir": "/x", "shell": "id"})
	if _, err := ReadParamsFile(bad); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestExecuteRevalidates(t *testing.T) {
	h := newFakeHost()
	st := t.TempDir()
	// a tampered params file with a hostile option is refused by adapter-exec itself
	env := Execute(t.Context(), h.env(), &ExecRequest{Kind: KindInstall, StateDir: st, Plugin: &Params{OperationID: opID,
		PluginID: "postgresql", Adapter: "postgresql", Options: map[string]json.RawMessage{"bind": json.RawMessage(`"0.0.0.0"`)}}})
	if env.OK || env.Error == nil || env.Error.Code != CodeInvalidOption || len(h.argvs()) != 0 {
		t.Fatalf("envelope: %+v (calls %v)", env, h.argvs())
	}
	env = Execute(t.Context(), h.env(), &ExecRequest{Kind: KindDBCreate, StateDir: st, DB: &DBParams{Database: "a;b", Role: "r1", Password: strings.Repeat("x", 40)}})
	if env.OK || env.Error.Code != CodeInvalidOption {
		t.Fatalf("db envelope: %+v", env)
	}
	env = Execute(t.Context(), h.env(), &ExecRequest{Kind: "shell.exec", StateDir: st})
	if env.OK {
		t.Fatal("unknown kind accepted")
	}
}

func TestExecuteIdempotentInstall(t *testing.T) {
	h := newFakeHost()
	st := t.TempDir()
	p := &Params{OperationID: opID, PluginID: "fail2ban", Adapter: "fail2ban", Options: map[string]json.RawMessage{}}
	e := h.env()
	e.Root = t.TempDir()
	first := Execute(t.Context(), e, &ExecRequest{Kind: KindInstall, StateDir: st, Plugin: p})
	if !first.OK {
		t.Fatalf("first: %+v", first)
	}
	n := len(h.argvs())
	second := Execute(t.Context(), e, &ExecRequest{Kind: KindInstall, StateDir: st, Plugin: p})
	if !second.OK || string(second.Result) != string(first.Result) || len(h.argvs()) != n {
		t.Fatal("a re-delivered operation must return the stored result without running anything")
	}
}

type recRunner struct {
	cmds []execx.Cmd
	out  string
}

func (r *recRunner) RunCmd(_ context.Context, c execx.Cmd) (execx.Result, error) {
	r.cmds = append(r.cmds, c)
	return execx.Result{Stdout: []byte("log line\n" + r.out + "\n")}, nil
}

func TestRunnerSystemdAndDirect(t *testing.T) {
	stateDir := t.TempDir()
	rec := &recRunner{out: `{"ok":true,"result":{"status":"installed"}}`}
	tr := &transient.Runner{Self: "/usr/local/bin/ppanel-agent", Exec: rec,
		Getenv:  func(k string) string { return map[string]string{"INVOCATION_ID": "abc"}[k] },
		FindBin: func(n string) (string, bool) { return "/usr/bin/" + n, true }}
	r := &Runner{StateDir: stateDir, Transient: tr, HooksFor: func(a string) Hooks { return Hooks{ForceVerifyFailure: a == "php-fpm"} }}
	res, out, err := r.Run(t.Context(), "ppanel-plugin-"+opID, ExecRequest{Kind: KindInstall, Plugin: &Params{OperationID: opID, PluginID: "php-fpm", Adapter: "php-fpm"}}, 30*time.Minute)
	if err != nil || out.Mode != transient.ModeSystemd || out.Unit != "ppanel-plugin-"+opID+".service" || !strings.Contains(string(res), "installed") {
		t.Fatalf("systemd run: %v %+v %s", err, out, res)
	}
	c := rec.cmds[0]
	argv := strings.Join(c.Args, " ")
	if c.Binary != "/usr/bin/systemd-run" || !strings.HasPrefix(argv, "--unit=ppanel-plugin-"+opID+" --wait --pipe --collect --quiet") ||
		!strings.Contains(argv, " -- /usr/local/bin/ppanel-agent adapter-exec --params "+stateDir+"/plugins/run/ppanel-plugin-"+opID+".json") {
		t.Fatalf("systemd-run argv: %s %s", c.Binary, argv)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "plugins/run/ppanel-plugin-"+opID+".json")); !os.IsNotExist(err) {
		t.Fatal("params file left behind")
	}
	// direct mode (no INVOCATION_ID)
	rec2 := &recRunner{out: `{"ok":false,"error":{"code":"INVALID_OPTION","message":"bad"}}`}
	tr2 := &transient.Runner{Self: "/usr/local/bin/ppanel-agent", Exec: rec2, Getenv: func(string) string { return "" }}
	r2 := &Runner{StateDir: stateDir, Transient: tr2}
	_, out, err = r2.Run(t.Context(), "ppanel-db-create-x1", ExecRequest{Kind: KindDBCreate, DB: &DBParams{Database: "a1", Role: "r1", Password: strings.Repeat("p", 40)}}, time.Minute)
	if codeOf(err) != CodeInvalidOption || out.Mode != transient.ModeDirect || rec2.cmds[0].Binary != "/usr/local/bin/ppanel-agent" {
		t.Fatalf("direct: %v %+v", err, out)
	}
	for _, c := range rec2.cmds {
		if strings.Contains(strings.Join(c.Args, " "), strings.Repeat("p", 40)) {
			t.Fatal("password in argv")
		}
	}
	if _, _, err := r2.Run(t.Context(), "evil;unit", ExecRequest{Kind: KindDBStatus, DB: &DBParams{}}, time.Minute); err == nil {
		t.Fatal("invalid unit name accepted")
	}
}

func TestParseEnvelope(t *testing.T) {
	if _, err := ParseEnvelope([]byte("garbage\n")); err == nil {
		t.Fatal("garbage parsed")
	}
	if e, err := ParseEnvelope([]byte("{\"level\":\"info\"}\n{\"ok\":true,\"result\":{}}\n")); err != nil || !e.OK {
		t.Fatalf("envelope: %v", err)
	}
}
