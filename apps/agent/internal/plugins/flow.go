package plugins

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// Install statuses (contract §2 result + agent statuses of the other actions).
const (
	StatusInstalled      = "installed"
	StatusRolledBack     = "rolled_back"
	StatusManualRecovery = "requires_manual_recovery"
	StatusFailed         = "failed" // refused before any change (preflight, lock, invalid state)
	StatusVerified       = "verified"
	StatusVerifyFailed   = "verify_failed"
	StatusRestarted      = "restarted"
	StatusUninstalled    = "uninstalled"
	StatusUpdated        = "updated"
)

// ServiceState is one managed unit's state.
type ServiceState struct {
	Unit    string `json:"unit"`
	Active  bool   `json:"active"`
	Enabled bool   `json:"enabled"`
}

// ErrorInfo is an error carried inside a result.
type ErrorInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Result is the output of plugin.install / verify / restart / uninstall / update.
type Result struct {
	OperationID       string         `json:"operationId,omitempty"`
	PluginID          string         `json:"pluginId"`
	Adapter           string         `json:"adapter"`
	Action            string         `json:"action"`
	Status            string         `json:"status"`
	Version           string         `json:"version,omitempty"`
	PackagesInstalled []string       `json:"packagesInstalled"`
	PackagesRemoved   []string       `json:"packagesRemoved,omitempty"`
	PackagesUpgraded  []string       `json:"packagesUpgraded,omitempty"`
	Services          []ServiceState `json:"services"`
	Verify            Verify         `json:"verify"`
	Recovery          []string       `json:"recovery,omitempty"`
	Findings          []Finding      `json:"findings,omitempty"`
	Error             *ErrorInfo     `json:"error,omitempty"`
	// DpkgRestored: after a rollback, the dpkg state equals the pre-install state (rolled-back packages gone,
	// everything installed before still installed).
	DpkgRestored *bool  `json:"dpkgRestored,omitempty"`
	Path         string `json:"path,omitempty"`
	Drift        *bool  `json:"drift,omitempty"`
	// Database is the PostgreSQL instance a postgresql install created (DatabaseInstance on the Center).
	Database   *DBInstanceInfo `json:"database,omitempty"`
	StartedAt  string          `json:"startedAt"`
	FinishedAt string          `json:"finishedAt"`
	// ExecMode / Unit are filled in by the agent: how adapter-exec ran (systemd transient unit or direct).
	ExecMode string `json:"execMode,omitempty"`
	Unit     string `json:"unit,omitempty"`
}

// DBInstanceInfo describes the instance the postgresql adapter installed.
type DBInstanceInfo struct {
	Engine  string   `json:"engine"`
	Version string   `json:"version"`
	Port    int      `json:"port"`
	Bind    string   `json:"bind"`
	Listen  []string `json:"listen"`
}

// Hooks are lab-only failure injections (from the LOCAL agent config, never from the Center).
type Hooks struct {
	ForceVerifyFailure bool `json:"forceVerifyFailure,omitempty"`
}

// Flow runs plugin operations on a host (inside adapter-exec).
type Flow struct {
	Env   *Env
	Store *Store
	Hooks Hooks
}

func (f *Flow) newResult(kind string, req Request) *Result {
	return &Result{OperationID: req.OperationID, PluginID: req.PluginID, Adapter: req.Adapter,
		Action: strings.TrimPrefix(kind, "plugin."), PackagesInstalled: []string{}, Services: []ServiceState{},
		Verify: Verify{Checks: []Check{}}, StartedAt: f.Env.now().UTC().Format(time.RFC3339)}
}

func (f *Flow) done(r *Result) *Result {
	r.FinishedAt = f.Env.now().UTC().Format(time.RFC3339)
	return r
}

func fail(r *Result, code, msg string) *Result {
	r.Status = StatusFailed
	r.Error = &ErrorInfo{Code: code, Message: msg}
	return r
}

// Run executes one plugin.* kind (not preflight).
func (f *Flow) Run(ctx context.Context, kind string, req Request) *Result {
	r := f.newResult(kind, req)
	if _, ok := Lookup(req.Adapter); !ok || !req.AdapterKnown {
		return f.done(fail(r, CodeAdapterMissing, fmt.Sprintf("adapter %q is not built into this agent", req.Adapter)))
	}
	switch kind {
	case KindInstall:
		return f.done(f.install(ctx, req, r, false))
	case KindUpdate:
		return f.done(f.install(ctx, req, r, true))
	case KindVerify:
		return f.done(f.verifyOnly(ctx, req, r, false))
	case KindRestart:
		return f.done(f.verifyOnly(ctx, req, r, true))
	case KindUninstall:
		return f.done(f.uninstall(ctx, req, r))
	}
	return f.done(fail(r, CodeOperationFailed, "unknown plugin operation "+kind))
}

// ---------------- install / update ----------------

type fileBackup struct {
	path    string
	content []byte // nil = did not exist
	mode    os.FileMode
}

func (f *Flow) install(ctx context.Context, req Request, r *Result, update bool) *Result {
	a, _ := Lookup(req.Adapter)
	if a.Scope == ScopeApp {
		return f.installNodeApp(ctx, req, r)
	}
	prev, managed := f.Store.Find(a.ID, "")
	if update {
		pre, err := f.Env.Dpkg(ctx)
		if err != nil {
			return fail(r, CodeOperationFailed, "dpkg: "+err.Error())
		}
		if !pre[a.MainPackage].Installed() {
			return fail(r, CodeNotInstalled, a.MainPackage+" is not installed; install it first")
		}
	}
	pf, pre := RunPreflight(ctx, f.Env, f.Store, req, !update, true)
	if update {
		// an update of an installed plugin is not blocked by its own package/port
		pf.Findings = dropCodes(pf.Findings, CodePortInUse, CodeAlreadyInstalled)
		finish(&pf)
	}
	r.Findings = pf.Findings
	if !pf.OK || pre == nil {
		return fail(r, CodePreflightFailed, "preflight failed: "+codes(pf.blocking()))
	}
	pkgs := a.Packages(req.Options)
	svcs := a.Services(req.Options)
	f.Env.log().Info("plugin install: apt-get install", "adapter", a.ID, "packages", pkgs, "operationId", req.OperationID)
	_, ierr := f.Env.aptGet(ctx, InstallArgs(pkgs))
	post, derr := f.Env.Dpkg(ctx)
	if derr != nil {
		post = pre
	}
	newly := NewlyInstalled(pre, post)
	r.PackagesInstalled = newly
	r.PackagesUpgraded = Upgraded(pre, post)
	if ierr != nil {
		r.Verify = Verify{OK: false, Checks: []Check{{Name: "apt_install", OK: false, Detail: truncate(ierr.Error(), 600)}}}
		return f.rollback(ctx, a, req, r, pre, newly, svcs, nil, "the package installation failed")
	}
	backups, ferr := f.writeFiles(a, req.Options)
	if ferr != nil {
		r.Verify = Verify{OK: false, Checks: []Check{{Name: "config_render", OK: false, Detail: truncate(ferr.Error(), 300)}}}
		return f.rollback(ctx, a, req, r, pre, newly, svcs, backups, "rendering the configuration failed")
	}
	for _, u := range svcs {
		if err := f.Env.systemctl(ctx, "enable", "--", u); err != nil {
			f.Env.log().Warn("plugin install: enable failed", "unit", u, "error", err.Error())
		}
		if err := f.Env.systemctl(ctx, "restart", "--", u); err != nil {
			f.Env.log().Warn("plugin install: restart failed", "unit", u, "error", err.Error())
		}
	}
	version := post[a.MainPackage].Version
	r.Version = version
	r.Verify = f.verify(ctx, a, req.Options, version, svcs)
	r.Services = f.serviceStates(ctx, svcs)
	if !r.Verify.OK {
		return f.rollback(ctx, a, req, r, pre, newly, svcs, backups, "verification failed")
	}
	in := Installation{PluginID: req.PluginID, Adapter: a.ID, VersionID: req.VersionID, Version: version, Options: req.Options,
		PackagesInstalled: newly, Services: svcs, OperationID: req.OperationID, InstalledAt: f.Env.now().UTC().Format(time.RFC3339)}
	if managed {
		in.PackagesInstalled = union(prev.PackagesInstalled, newly)
	}
	for _, b := range backups {
		in.Files = append(in.Files, b.path)
	}
	if err := f.Store.Put(in); err != nil {
		f.Env.log().Error("plugin install: state write failed", "error", err.Error())
	}
	r.Status = StatusInstalled
	if update {
		r.Status = StatusUpdated
	}
	if a.ID == "postgresql" {
		r.Database = f.dbInstance(ctx, req.Options)
	}
	return r
}

func (f *Flow) dbInstance(ctx context.Context, o Options) *DBInstanceInfo {
	d := &DBInstanceInfo{Engine: "postgresql", Version: PostgresMajor, Port: o.Port, Bind: o.Bind, Listen: []string{}}
	if ls, err := f.Env.listeners(ctx); err == nil {
		for _, l := range ls {
			if l.Port == o.Port {
				d.Listen = append(d.Listen, l.Addr)
			}
		}
	}
	return d
}

func dropCodes(fs []Finding, drop ...string) []Finding {
	out := []Finding{}
	for _, x := range fs {
		if !contains(drop, x.Code) {
			out = append(out, x)
		}
	}
	return out
}

func codes(fs []Finding) string {
	var c []string
	for _, x := range fs {
		c = append(c, x.Code)
	}
	return strings.Join(c, ",")
}

func union(a, b []string) []string {
	m := map[string]bool{}
	for _, x := range append(append([]string{}, a...), b...) {
		m[x] = true
	}
	out := make([]string, 0, len(m))
	for x := range m {
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

func (f *Flow) writeFiles(a *Adapter, o Options) ([]fileBackup, error) {
	if a.files == nil {
		return nil, nil
	}
	files, err := a.files(f.Env, o)
	if err != nil {
		return nil, err
	}
	var backups []fileBackup
	for _, mf := range files {
		b := fileBackup{path: mf.Path}
		if fi, err := os.Lstat(f.Env.path(mf.Path)); err == nil && fi.Mode().IsRegular() {
			c, rerr := os.ReadFile(f.Env.path(mf.Path))
			if rerr != nil {
				return backups, rerr
			}
			b.content, b.mode = c, fi.Mode().Perm()
		}
		backups = append(backups, b)
		if err := f.Env.writeFile(mf); err != nil {
			return backups, err
		}
	}
	return backups, nil
}

func (f *Flow) restoreFiles(backups []fileBackup) []string {
	var probs []string
	for _, b := range backups {
		var err error
		if b.content == nil {
			err = f.Env.removeFile(b.path)
		} else {
			err = f.Env.writeFile(ManagedFile{Path: b.path, Content: string(b.content), Mode: uint32(b.mode)})
		}
		if err != nil {
			probs = append(probs, "restore "+b.path+": "+err.Error())
		}
	}
	return probs
}

func (f *Flow) verify(ctx context.Context, a *Adapter, o Options, version string, svcs []string) Verify {
	var checks []Check
	for _, u := range svcs {
		active := false
		for i := 0; i < 10 && !active; i++ {
			if active = f.Env.unitActive(ctx, u); !active {
				f.Env.sleep(ctx, 1000)
			}
		}
		checks = append(checks, Check{Name: "service_active:" + u, OK: active, Detail: map[bool]string{true: "active", false: "not active"}[active]})
	}
	if a.verify != nil {
		checks = append(checks, a.verify(ctx, f.Env, o, version)...)
	}
	if f.Hooks.ForceVerifyFailure {
		checks = append(checks, Check{Name: "lab_forced_failure", OK: false,
			Detail: "LAB ONLY: plugins.labTestHooks.forceVerifyFailure is set for this adapter in the agent config"})
	}
	ok := len(checks) > 0
	for _, c := range checks {
		ok = ok && c.OK
	}
	if checks == nil {
		checks = []Check{}
	}
	return Verify{OK: ok, Checks: checks}
}

func (f *Flow) serviceStates(ctx context.Context, svcs []string) []ServiceState {
	out := []ServiceState{}
	for _, u := range svcs {
		out = append(out, ServiceState{Unit: u, Active: f.Env.unitActive(ctx, u), Enabled: f.Env.unitEnabled(ctx, u)})
	}
	return out
}

// rollback stops the services, restores the config files and purges ONLY the packages this operation
// newly installed, then checks the dpkg state against the pre-state.
func (f *Flow) rollback(ctx context.Context, a *Adapter, req Request, r *Result, pre map[string]PkgState, newly, svcs []string,
	backups []fileBackup, why string) *Result {
	f.Env.log().Warn("plugin install: rolling back", "adapter", a.ID, "reason", why, "purge", newly, "operationId", req.OperationID)
	var probs []string
	if len(newly) > 0 {
		// only stop units the purge will remove (a unit that existed before stays as it was)
		for _, u := range svcs {
			_ = f.Env.systemctl(ctx, "stop", "--", u)
		}
	}
	probs = append(probs, f.restoreFiles(backups)...)
	if len(newly) > 0 {
		if extra, err := f.purgeExtras(ctx, newly); err != nil || len(extra) > 0 {
			if err != nil {
				probs = append(probs, "apt-get -s purge failed: "+truncate(err.Error(), 300))
			} else {
				probs = append(probs, "purging the new packages would also remove "+strings.Join(extra, ", ")+"; not purged")
			}
		} else if _, err := f.Env.aptGet(ctx, PurgeArgs(newly)); err != nil {
			probs = append(probs, "apt-get purge failed: "+truncate(err.Error(), 400))
		}
	}
	_ = f.Env.systemctl(ctx, "daemon-reload")
	after, err := f.Env.Dpkg(ctx)
	if err != nil {
		probs = append(probs, "dpkg-query after rollback: "+err.Error())
	} else {
		probs = append(probs, RestoredProblems(pre, after, newly)...)
	}
	r.PackagesRemoved = newly
	r.Services = f.serviceStates(ctx, svcs)
	restored := len(probs) == 0
	r.DpkgRestored = &restored
	failed := failedChecks(r.Verify)
	if restored {
		r.Status = StatusRolledBack
		r.Error = &ErrorInfo{Code: CodeVerifyFailed, Message: why + " (" + failed + "); rolled back"}
		if why == "the package installation failed" {
			r.Error.Code = CodeInstallFailed
		}
		r.Recovery = []string{
			fmt.Sprintf("The %s install did not pass: %s (%s).", a.ID, why, failed),
			fmt.Sprintf("pPanel removed only the packages this operation installed (%s) and restored its configuration files; the package state equals the state before the install.", listOrNone(newly)),
			"Fix the cause shown in the verification checks, then run the install again.",
		}
		if len(r.PackagesUpgraded) > 0 {
			r.Recovery = append(r.Recovery, "Note: dependencies upgraded in place stay upgraded: "+strings.Join(r.PackagesUpgraded, "; "))
		}
		return r
	}
	r.Status = StatusManualRecovery
	r.Error = &ErrorInfo{Code: CodeManualRecovery, Message: "rollback incomplete: " + truncate(strings.Join(probs, "; "), 600)}
	r.Recovery = ManualRecoverySteps(a, newly, svcs, backups, probs)
	return r
}

func failedChecks(v Verify) string {
	var n []string
	for _, c := range v.Checks {
		if !c.OK {
			n = append(n, c.Name)
		}
	}
	if len(n) == 0 {
		return "no check passed"
	}
	return "failed checks: " + strings.Join(n, ", ")
}

func listOrNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}

// ManualRecoverySteps are the concrete commands an operator runs when a rollback did not complete.
func ManualRecoverySteps(a *Adapter, newly, svcs []string, backups []fileBackup, probs []string) []string {
	steps := []string{"Rollback did not complete: " + truncate(strings.Join(probs, "; "), 400),
		"On the server, as root: dpkg --configure -a",
		"apt-get -f install"}
	if len(newly) > 0 {
		steps = append(steps, "apt-get purge -y -- "+strings.Join(newly, " "))
	}
	for _, u := range svcs {
		steps = append(steps, "systemctl stop -- "+u+"   (if it still exists)")
	}
	for _, b := range backups {
		if b.content == nil {
			steps = append(steps, "rm -f -- "+b.path)
		}
	}
	steps = append(steps, "systemctl daemon-reload",
		"Then run plugin.verify (Verify in the Center) or uninstall to re-check the server's state.")
	return steps
}

// ---------------- verify / restart ----------------

func (f *Flow) verifyOnly(ctx context.Context, req Request, r *Result, restart bool) *Result {
	a, _ := Lookup(req.Adapter)
	if a.Scope == ScopeApp {
		return f.verifyNodeApp(ctx, req, r)
	}
	dpkg, err := f.Env.Dpkg(ctx)
	if err != nil {
		return fail(r, CodeOperationFailed, "dpkg: "+err.Error())
	}
	in, managed := f.Store.Find(a.ID, "")
	if !dpkg[a.MainPackage].Installed() && !managed {
		return fail(r, CodeNotInstalled, a.MainPackage+" is not installed")
	}
	opts := req.Options
	if managed && !restart {
		opts = in.Options // verify what was installed
	}
	svcs := a.Services(opts)
	if restart {
		for _, u := range svcs {
			if err := f.Env.systemctl(ctx, "restart", "--", u); err != nil {
				r.Verify.Checks = append(r.Verify.Checks, Check{Name: "restart:" + u, OK: false, Detail: truncate(err.Error(), 300)})
			}
		}
	}
	version := dpkg[a.MainPackage].Version
	r.Version = version
	v := f.verify(ctx, a, opts, version, svcs)
	if len(r.Verify.Checks) > 0 {
		v.Checks = append(r.Verify.Checks, v.Checks...)
		v.OK = false
	}
	// the lab hook only applies to installs (the rollback proof), never to verify/restart
	if f.Hooks.ForceVerifyFailure {
		v = withoutHook(v)
	}
	r.Verify = v
	r.Services = f.serviceStates(ctx, svcs)
	var pkgs []string
	if managed {
		pkgs = in.PackagesInstalled
		r.PackagesInstalled = append([]string{}, in.PackagesInstalled...)
	}
	drift := false
	for _, p := range append([]string{a.MainPackage}, pkgs...) {
		if !dpkg[p].Installed() {
			drift = true
			r.Verify.Checks = append(r.Verify.Checks, Check{Name: "package_installed:" + p, OK: false, Detail: "missing"})
			r.Verify.OK = false
		}
	}
	for _, s := range r.Services {
		drift = drift || !s.Active
	}
	r.Drift = &drift
	switch {
	case !r.Verify.OK:
		r.Status = StatusVerifyFailed
		r.Error = &ErrorInfo{Code: CodeVerifyFailed, Message: failedChecks(r.Verify)}
	case restart:
		r.Status = StatusRestarted
	default:
		r.Status = StatusVerified
	}
	return r
}

func withoutHook(v Verify) Verify {
	out := Verify{OK: true, Checks: []Check{}}
	for _, c := range v.Checks {
		if c.Name == "lab_forced_failure" {
			continue
		}
		out.Checks = append(out.Checks, c)
		out.OK = out.OK && c.OK
	}
	if len(out.Checks) == 0 {
		out.OK = false
	}
	return out
}

// ---------------- uninstall ----------------

func (f *Flow) uninstall(ctx context.Context, req Request, r *Result) *Result {
	a, _ := Lookup(req.Adapter)
	if a.Scope == ScopeApp {
		return f.uninstallNodeApp(ctx, req, r)
	}
	in, managed := f.Store.Find(a.ID, "")
	if !managed {
		return fail(r, CodeNotManaged, "this plugin was not installed by pPanel on this server; refusing to remove packages pPanel does not own")
	}
	if a.ID == "postgresql" {
		if n, err := userDatabases(ctx, f.Env, in.Options.Port); err == nil && len(n) > 0 {
			return fail(r, "DB_NOT_EMPTY", "PostgreSQL still holds databases ("+strings.Join(n, ", ")+"); drop them first")
		}
	}
	pre, err := f.Env.Dpkg(ctx)
	if err != nil {
		return fail(r, CodeOperationFailed, "dpkg: "+err.Error())
	}
	// every package recorded in PackagesInstalled was installed by pPanel's install operation (its
	// dependencies included); nothing else is ever purged
	var purge []string
	for _, p := range in.PackagesInstalled {
		if pre[p].Installed() {
			purge = append(purge, p)
		}
	}
	if extra, err := f.purgeExtras(ctx, purge); err != nil {
		return fail(r, CodeOperationFailed, "apt-get -s purge: "+truncate(err.Error(), 300))
	} else if len(extra) > 0 {
		return fail(r, CodePackageConflict, "removing this plugin would also remove packages pPanel did not install: "+strings.Join(extra, ", "))
	}
	for _, u := range in.Services {
		_ = f.Env.systemctl(ctx, "disable", "--now", "--", u)
	}
	var probs []string
	for _, p := range in.Files {
		if err := f.Env.removeFile(p); err != nil {
			probs = append(probs, err.Error())
		}
	}
	if len(purge) > 0 {
		if _, err := f.Env.aptGet(ctx, PurgeArgs(purge)); err != nil {
			probs = append(probs, "apt-get purge failed: "+truncate(err.Error(), 400))
		}
	}
	_ = f.Env.systemctl(ctx, "daemon-reload")
	after, err := f.Env.Dpkg(ctx)
	if err == nil {
		for _, p := range purge {
			if after[p].Installed() {
				probs = append(probs, p+" is still installed")
			}
		}
	}
	r.PackagesRemoved = purge
	r.Services = f.serviceStates(ctx, in.Services)
	r.Version = in.Version
	if len(probs) > 0 {
		r.Status = StatusManualRecovery
		r.Error = &ErrorInfo{Code: CodeManualRecovery, Message: truncate(strings.Join(probs, "; "), 600)}
		r.Recovery = ManualRecoverySteps(a, purge, in.Services, nil, probs)
		return r
	}
	_ = f.Store.Remove(a.ID, "")
	r.Status = StatusUninstalled
	r.Verify = Verify{OK: true, Checks: []Check{{Name: "packages_removed", OK: true, Detail: listOrNone(purge)}}}
	return r
}

// purgeExtras simulates `apt-get purge` and returns packages it would remove beyond pkgs (reverse
// dependencies installed later by someone else).
func (f *Flow) purgeExtras(ctx context.Context, pkgs []string) ([]string, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	args := PurgeArgs(pkgs)
	args = append([]string{args[0], "-s"}, args[1:]...)
	res, err := f.Env.exec(ctx, runOpts{env: AptEnv, maxOut: 2 << 20}, "apt-get", args...)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, p := range pkgs {
		want[p] = true
	}
	var extra []string
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		for _, pfx := range []string{"Remv ", "Purg "} {
			if strings.HasPrefix(line, pfx) {
				name, _, _ := strings.Cut(strings.TrimPrefix(line, pfx), " ")
				if !want[name] {
					extra = append(extra, name)
				}
			}
		}
	}
	sort.Strings(extra)
	return extra, nil
}
