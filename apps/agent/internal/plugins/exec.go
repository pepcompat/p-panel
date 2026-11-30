package plugins

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
	"github.com/ppanel/ppanel/apps/agent/internal/transient"
)

// ExecRequest is the 0600 params file handed to `ppanel-agent adapter-exec --params <file>`. It is
// written by the agent (never by the Center) and removed as soon as adapter-exec has read it.
type ExecRequest struct {
	Kind     string    `json:"kind"`
	StateDir string    `json:"stateDir"`
	Plugin   *Params   `json:"plugin,omitempty"`
	DB       *DBParams `json:"db,omitempty"`
	Hooks    Hooks     `json:"hooks"`
}

// ExecEnvelope is adapter-exec's single JSON line on stdout.
type ExecEnvelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *ErrorInfo      `json:"error,omitempty"`
}

// MaxParamsFile bounds the params file.
const MaxParamsFile = 1 << 20

// ReadParamsFile opens the params file without following symlinks, requires a regular file owned by
// this uid with mode 0600, reads it and removes it.
func ReadParamsFile(path string) (*ExecRequest, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("params file must be a clean absolute path")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer os.Remove(path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("params file must be a regular file with mode 0600 (is %v)", fi.Mode())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, errors.New("params file is not owned by this user")
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxParamsFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxParamsFile {
		return nil, errors.New("params file too large")
	}
	var req ExecRequest
	if err := jobs.DecodeStrict(b, &req); err != nil {
		return nil, fmt.Errorf("params file: %v", sanitizeErr(err))
	}
	if !filepath.IsAbs(req.StateDir) || filepath.Clean(req.StateDir) != req.StateDir {
		return nil, errors.New("params file: stateDir must be a clean absolute path")
	}
	return &req, nil
}

// Execute is the body of adapter-exec: re-validates the request and runs it. The returned envelope is
// written to stdout by the caller.
func Execute(ctx context.Context, e *Env, req *ExecRequest) ExecEnvelope {
	st := NewStore(req.StateDir)
	errEnv := func(err error) ExecEnvelope {
		var je *jobs.Error
		if errors.As(err, &je) {
			return ExecEnvelope{Error: &ErrorInfo{Code: je.Code, Message: je.Message}}
		}
		return ExecEnvelope{Error: &ErrorInfo{Code: CodeAdapterExecFailed, Message: err.Error()}}
	}
	okEnv := func(v any) ExecEnvelope {
		b, err := json.Marshal(v)
		if err != nil {
			return errEnv(err)
		}
		return ExecEnvelope{OK: true, Result: b}
	}
	if strings.HasPrefix(req.Kind, "db.postgres.") {
		if req.DB == nil {
			return errEnv(errors.New("db params missing"))
		}
		if err := ValidateDBParams(req.Kind, *req.DB); err != nil {
			return errEnv(err)
		}
		return okEnv(RunDB(ctx, e, req.Kind, *req.DB))
	}
	if !contains(PluginKinds, req.Kind) || req.Plugin == nil {
		return errEnv(fmt.Errorf("unknown kind %q", req.Kind))
	}
	r, err := ValidateParams(req.Kind, *req.Plugin)
	if err != nil {
		return errEnv(err)
	}
	unlock, err := st.Lock(ctx, 5*time.Minute)
	if err != nil {
		return errEnv(jobs.Errorf(CodePluginBusy, "%v", err))
	}
	defer unlock()
	if req.Kind == KindPreflight {
		return okEnv(PreflightFor(ctx, e, st, r))
	}
	stored := req.Kind == KindInstall || req.Kind == KindUpdate || req.Kind == KindUninstall
	if stored {
		if b, ok := st.OpResult(req.Kind, r.OperationID); ok {
			return ExecEnvelope{OK: true, Result: b}
		}
	}
	f := &Flow{Env: e, Store: st, Hooks: req.Hooks}
	res := f.Run(ctx, req.Kind, r)
	if stored && res.Status != StatusFailed {
		if err := st.SaveOpResult(req.Kind, r.OperationID, res); err != nil {
			e.log().Error("adapter-exec: storing the operation result failed", "error", err.Error())
		}
	}
	return okEnv(res)
}

// Runner is the agent side: writes the params file and runs adapter-exec (transient unit or direct).
type Runner struct {
	StateDir  string
	Transient *transient.Runner
	// HooksFor returns the lab hooks for an adapter (from the LOCAL config).
	HooksFor func(adapter string) Hooks
	Log      *slog.Logger
}

// Run executes one request. unitID is the unit name suffix.
func (r *Runner) Run(ctx context.Context, unit string, req ExecRequest, timeout time.Duration) (json.RawMessage, transient.Outcome, error) {
	st := NewStore(r.StateDir)
	if err := st.ensure(); err != nil {
		return nil, transient.Outcome{}, jobs.Errorf(CodeAdapterExecFailed, "state dir: %v", err)
	}
	req.StateDir = r.StateDir
	if req.Plugin != nil && r.HooksFor != nil {
		req.Hooks = r.HooksFor(req.Plugin.Adapter)
	}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, transient.Outcome{}, err
	}
	pf := filepath.Join(st.Dir, "run", unit+".json")
	_ = os.Remove(pf)
	fh, err := os.OpenFile(pf, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, transient.Outcome{}, jobs.Errorf(CodeAdapterExecFailed, "params file: %v", err)
	}
	_, werr := fh.Write(b)
	cerr := fh.Close()
	defer os.Remove(pf) // adapter-exec removes it after reading; this covers a failed start
	if werr != nil || cerr != nil {
		return nil, transient.Outcome{}, jobs.Errorf(CodeAdapterExecFailed, "params file write failed")
	}
	out, err := r.Transient.Run(ctx, unit, "pPanel plugin operation "+req.Kind, []string{"adapter-exec", "--params", pf}, timeout, 4<<20)
	if err != nil {
		return nil, out, jobs.Errorf(CodeAdapterExecFailed, "adapter-exec (%s): %v", out.Mode, err)
	}
	env, perr := ParseEnvelope(out.Result.Stdout)
	if perr != nil {
		return nil, out, jobs.Errorf(CodeAdapterExecFailed, "adapter-exec (%s) exit %d: %s; stderr: %s", out.Mode,
			out.Result.ExitCode, perr.Error(), tail(string(out.Result.Stderr), 500))
	}
	if !env.OK {
		if env.Error == nil {
			env.Error = &ErrorInfo{Code: CodeAdapterExecFailed, Message: "adapter-exec failed"}
		}
		return nil, out, jobs.Errorf(env.Error.Code, "%s", env.Error.Message)
	}
	return env.Result, out, nil
}

// ParseEnvelope reads the last JSON line of adapter-exec's stdout.
func ParseEnvelope(stdout []byte) (ExecEnvelope, error) {
	lines := bytes.Split(bytes.TrimSpace(stdout), []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		l := bytes.TrimSpace(lines[i])
		if len(l) == 0 || l[0] != '{' {
			continue
		}
		var env ExecEnvelope
		if err := json.Unmarshal(l, &env); err == nil && (env.OK || env.Error != nil) {
			return env, nil
		}
	}
	return ExecEnvelope{}, errors.New("no result envelope on stdout")
}
