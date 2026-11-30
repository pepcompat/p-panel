package plugins

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ppanel/ppanel/apps/agent/internal/facts"
)

// Finding is one preflight finding (contract §2).
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Detail   any    `json:"detail,omitempty"`
}

// Check is one verification check.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Verify is a verification result.
type Verify struct {
	OK     bool    `json:"ok"`
	Checks []Check `json:"checks"`
}

// PackagePlan is one package the install would add.
type PackagePlan struct {
	Name      string   `json:"name"`
	Installed string   `json:"installed,omitempty"`
	Candidate string   `json:"candidate,omitempty"`
	Origins   []string `json:"origins,omitempty"`
	Trusted   bool     `json:"trusted"`
}

// PreflightResult is the plugin.preflight output.
type PreflightResult struct {
	OK       bool          `json:"ok"`
	Findings []Finding     `json:"findings"`
	OS       facts.OS      `json:"os"`
	Adapter  string        `json:"adapter"`
	Scope    string        `json:"scope,omitempty"`
	Packages []PackagePlan `json:"packages"`
	// Simulated lists every package apt would install (dependencies included) with its origin.
	Simulated  []string `json:"simulated,omitempty"`
	Ports      []Port   `json:"ports"`
	Services   []string `json:"services"`
	AptUpdated bool     `json:"aptUpdated"`
	// TargetPath is the runtime directory of an app-scoped runtime.
	TargetPath string `json:"targetPath,omitempty"`
}

// MinFreeBytes is the DISK_LOW threshold (contract: < 1 GiB free on / or /var).
const MinFreeBytes = 1 << 30

func (r *PreflightResult) add(code, sev, msg string, detail any) {
	r.Findings = append(r.Findings, Finding{Code: code, Severity: sev, Message: msg, Detail: detail})
}

func (r *PreflightResult) blocking() []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Severity == SevBlocking {
			out = append(out, f)
		}
	}
	return out
}

// installedAdapter reports whether an adapter is present on the host (recorded or detected).
func installedAdapter(st *Store, id string, dpkg map[string]PkgState, e *Env) bool {
	if _, ok := st.Find(id, ""); ok {
		return true
	}
	a, ok := Lookup(id)
	if !ok {
		return false
	}
	if a.MainPackage != "" {
		return dpkg[a.MainPackage].Installed()
	}
	if a.Scope == ScopeApp {
		ents, _ := os.ReadDir(e.path(NodeRuntimesDir))
		for _, d := range ents {
			if d.IsDir() && !strings.HasPrefix(d.Name(), ".") {
				return true
			}
		}
	}
	return false
}

// RunPreflight is the read-only preflight (adapter-exec; also re-run by install). forInstall adds
// ALREADY_INSTALLED; refreshApt allows an `apt-get update` when the lists are stale.
func RunPreflight(ctx context.Context, e *Env, st *Store, req Request, forInstall, refreshApt bool) (PreflightResult, map[string]PkgState) {
	r := PreflightResult{Findings: []Finding{}, Adapter: req.Adapter, Packages: []PackagePlan{}, Ports: []Port{}, Services: []string{}}
	osf := e.os()
	r.OS = osf
	a, known := Lookup(req.Adapter)
	if !known || !req.AdapterKnown {
		r.add(CodeAdapterMissing, SevBlocking, fmt.Sprintf("adapter %q is not built into this agent", req.Adapter),
			map[string]any{"adapter": req.Adapter, "available": AdapterIDs()})
		return r, nil
	}
	r.Scope = a.Scope
	if ps := a.Ports(req.Options); ps != nil {
		r.Ports = ps
	}
	if ss := a.Services(req.Options); ss != nil {
		r.Services = ss
	}
	if !a.SupportsOS(osf.ID, osf.Version, osf.Arch) {
		r.add(CodeUnsupportedOS, SevBlocking, fmt.Sprintf("%s %s/%s is not supported by adapter %s (supported: %s %s, %s)",
			osf.ID, osf.Version, osf.Arch, a.ID, a.OSID, strings.Join(a.OSVersions, ","), strings.Join(a.Arch, ",")),
			map[string]any{"os": osf.ID, "version": osf.Version, "arch": osf.Arch,
				"supported": map[string]any{"id": a.OSID, "versions": a.OSVersions, "arch": a.Arch}})
		return r, nil // nothing else is meaningful (and apt may not even exist)
	}
	floor := uint64(MinFreeBytes)
	if req.MinFreeBytes > int64(floor) {
		floor = uint64(req.MinFreeBytes)
	}
	for _, p := range []string{"/", "/var"} {
		free, err := e.freeBytes(p)
		if err == nil && free < floor {
			r.add(CodeDiskLow, SevBlocking, fmt.Sprintf("only %d MiB free on %s (need %d MiB)", free>>20, p, floor>>20),
				map[string]any{"path": p, "freeBytes": free, "minFreeBytes": floor})
		}
	}
	dpkg, derr := e.Dpkg(ctx)
	if derr != nil {
		r.add(CodeUnsupportedOS, SevBlocking, "cannot read the dpkg database: "+truncate(derr.Error(), 200), nil)
		return r, nil
	}
	for _, dep := range req.DependsOn {
		if !installedAdapter(st, dep, dpkg, e) {
			r.add(CodeDependencyMissing, SevBlocking, fmt.Sprintf("required plugin (adapter %s) is not installed", dep),
				map[string]any{"adapter": dep})
		}
	}
	if a.Scope == ScopeApp {
		preflightNodeApp(e, req, osf, forInstall, &r)
		finish(&r)
		return r, dpkg
	}
	// apt adapters
	if forInstall && dpkg[a.MainPackage].Installed() {
		r.add(CodeAlreadyInstalled, SevBlocking, fmt.Sprintf("%s %s is already installed", a.MainPackage, dpkg[a.MainPackage].Version),
			map[string]any{"package": a.MainPackage, "version": dpkg[a.MainPackage].Version})
	}
	var conflicts []string
	for _, c := range union(a.Conflicts, req.ExtraConflicts) {
		if dpkg[c].Installed() {
			conflicts = append(conflicts, c)
		}
	}
	if len(conflicts) > 0 {
		r.add(CodePackageConflict, SevBlocking, "conflicting packages are installed: "+strings.Join(conflicts, ", "),
			map[string]any{"packages": conflicts})
	}
	preflightPorts(ctx, e, a, req, &r)
	for _, u := range union(r.Services, req.ExtraServices) {
		load, frag := e.unitFragment(ctx, u)
		if load == "loaded" && !dpkg[a.MainPackage].Installed() {
			r.add(CodeServiceExists, SevWarning, fmt.Sprintf("a unit %s exists that is not from %s", u, a.MainPackage),
				map[string]any{"unit": u, "fragmentPath": frag})
		}
	}
	if req.Options.Bind == "any" {
		r.add(CodePublicBind, SevWarning, "the service would listen on every address", nil)
	}
	pkgs := a.Packages(req.Options)
	if refreshApt {
		updated, err := e.AptUpdate(ctx, false)
		r.AptUpdated = updated
		if err != nil {
			r.add(CodeUntrustedSource, SevBlocking, "apt-get update failed: "+truncate(err.Error(), 300), nil)
			finish(&r)
			return r, dpkg
		}
	}
	pol, rel, perr := e.AptPolicy(ctx, pkgs)
	if perr != nil {
		r.add(CodeUntrustedSource, SevBlocking, "apt-cache policy failed: "+truncate(perr.Error(), 300), nil)
		finish(&r)
		return r, dpkg
	}
	for _, name := range pkgs {
		p := pol[name]
		pp := PackagePlan{Name: name, Installed: p.Installed, Candidate: p.Candidate, Origins: p.Origins}
		switch {
		case dpkg[name].Installed() && (p.Candidate == "" || p.Candidate == "(none)" || p.Candidate == dpkg[name].Version):
			pp.Trusted = true // already installed; nothing to fetch
		case p.Candidate == "" || p.Candidate == "(none)":
			r.add(CodeUntrustedSource, SevBlocking, fmt.Sprintf("%s has no installation candidate from the Ubuntu archive", name),
				map[string]any{"package": name})
		default:
			for _, o := range p.Origins {
				if TrustedOrigin(o, rel) {
					pp.Trusted = true
				}
			}
			if !pp.Trusted {
				r.add(CodeUntrustedSource, SevBlocking, fmt.Sprintf("the candidate %s %s does not come from the Ubuntu archive", name, p.Candidate),
					map[string]any{"package": name, "candidate": p.Candidate, "origins": p.Origins})
			}
		}
		r.Packages = append(r.Packages, pp)
	}
	if len(r.blocking()) == 0 {
		simulate(ctx, e, pkgs, &r)
	}
	finish(&r)
	return r, dpkg
}

func finish(r *PreflightResult) {
	r.OK = len(r.blocking()) == 0
	sort.SliceStable(r.Findings, func(i, j int) bool {
		return r.Findings[i].Severity == SevBlocking && r.Findings[j].Severity != SevBlocking
	})
}

func preflightPorts(ctx context.Context, e *Env, a *Adapter, req Request, r *PreflightResult) {
	ports := a.Ports(req.Options)
	seen := map[int]bool{}
	for _, p := range ports {
		seen[p.Port] = true
	}
	// the manifest's ports (option overrides applied by the Center) are checked too (read-only)
	for _, p := range req.ExtraPorts {
		if !seen[p.Port] {
			seen[p.Port] = true
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return
	}
	ls, err := e.listeners(ctx)
	if err != nil {
		r.add(CodePortInUse, SevBlocking, "cannot list listening sockets (ss): "+truncate(err.Error(), 200), nil)
		return
	}
	for _, p := range ports {
		var by []Listener
		for _, l := range ls {
			if l.Port == p.Port {
				by = append(by, l)
			}
		}
		if len(by) > 0 {
			r.add(CodePortInUse, SevBlocking, fmt.Sprintf("port %d/%s is already bound (%s %s:%d)", p.Port, p.Proto, by[0].Process, by[0].Addr, p.Port),
				map[string]any{"port": p.Port, "listeners": by})
		}
	}
}

// ParseSimulation parses `apt-get install -s` output: "Inst <pkg> [old] (<ver> <origins> [arch])" and
// "Remv <pkg> [ver]" lines.
func ParseSimulation(out string) (inst [][2]string, remv []string) {
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "Inst "):
			rest := strings.TrimPrefix(line, "Inst ")
			name, _, _ := strings.Cut(rest, " ")
			origin := ""
			if i := strings.Index(rest, "("); i >= 0 {
				inner := strings.TrimSuffix(strings.TrimSpace(rest[i+1:]), ")")
				if j := strings.LastIndex(inner, " ["); j >= 0 {
					inner = inner[:j]
				}
				if _, o, ok := strings.Cut(inner, " "); ok {
					origin = strings.TrimSpace(o)
				}
			}
			inst = append(inst, [2]string{name, origin})
		case strings.HasPrefix(line, "Remv "):
			name, _, _ := strings.Cut(strings.TrimPrefix(line, "Remv "), " ")
			remv = append(remv, name)
		}
	}
	return inst, remv
}

// SimOriginTrusted: every origin of a simulated install line must be the Ubuntu archive ("Ubuntu:24.04/noble-updates").
func SimOriginTrusted(origins string) bool {
	if origins == "" {
		return false
	}
	for _, o := range strings.Split(origins, ",") {
		if !strings.HasPrefix(strings.TrimSpace(o), "Ubuntu:") {
			return false
		}
	}
	return true
}

func simulate(ctx context.Context, e *Env, pkgs []string, r *PreflightResult) {
	args := InstallArgs(pkgs)
	args = append([]string{args[0], "-s"}, args[1:]...)
	res, err := e.exec(ctx, runOpts{env: AptEnv, maxOut: 2 << 20}, "apt-get", args...)
	if err != nil {
		r.add(CodePackageConflict, SevBlocking, "apt cannot resolve the install: "+truncate(err.Error(), 400), nil)
		return
	}
	inst, remv := ParseSimulation(string(res.Stdout))
	var untrusted []string
	for _, x := range inst {
		r.Simulated = append(r.Simulated, x[0]+" ("+x[1]+")")
		if !SimOriginTrusted(x[1]) {
			untrusted = append(untrusted, x[0]+" from "+x[1])
		}
	}
	if len(untrusted) > 0 {
		r.add(CodeUntrustedSource, SevBlocking, "dependencies would come from outside the Ubuntu archive: "+strings.Join(untrusted, "; "),
			map[string]any{"packages": untrusted})
	}
	if len(remv) > 0 {
		r.add(CodePackageConflict, SevBlocking, "the install would remove installed packages: "+strings.Join(remv, ", "),
			map[string]any{"packages": remv})
	}
}

func preflightNodeApp(e *Env, req Request, osf facts.OS, forInstall bool, r *PreflightResult) {
	art, ok := req.Artifacts[osf.Arch]
	if !ok {
		r.add(CodeUnsupportedOS, SevBlocking, fmt.Sprintf("no Node.js artifact for %s in the manifest version", osf.Arch),
			map[string]any{"arch": osf.Arch})
		return
	}
	v := ArtifactVersion(art.URL)
	dir := filepath.Join(NodeRuntimesDir, v)
	r.TargetPath = dir
	if strings.HasSuffix(art.URL, ".tar.xz") {
		if _, err := e.bin("xz"); err != nil {
			r.add(CodeDependencyMissing, SevBlocking, "unpacking a .tar.xz Node.js tarball needs xz (package xz-utils from the Ubuntu archive)",
				map[string]any{"package": "xz-utils"})
		}
	}
	if forInstall {
		if _, err := os.Lstat(e.path(dir)); err == nil {
			r.add(CodeAlreadyInstalled, SevBlocking, "Node.js "+v+" is already installed at "+dir, map[string]any{"path": dir})
		}
	}
	if free, err := e.freeBytes("/opt"); err == nil && free < MinFreeBytes {
		r.add(CodeDiskLow, SevBlocking, fmt.Sprintf("only %d MiB free on /opt (need 1 GiB)", free>>20), map[string]any{"path": "/opt"})
	}
}

// PreflightFor runs the preflight for the plan's action: install = the full install preflight; update = the
// install checks without ALREADY_INSTALLED / the plugin's own port; verify / restart / uninstall = OS + adapter +
// "is it installed" only (nothing to fetch, so no apt or port checks).
func PreflightFor(ctx context.Context, e *Env, st *Store, req Request) PreflightResult {
	switch req.Action {
	case "", "install":
		pf, _ := RunPreflight(ctx, e, st, req, true, true)
		return pf
	case "update":
		pf, _ := RunPreflight(ctx, e, st, req, false, true)
		pf.Findings = dropCodes(pf.Findings, CodePortInUse)
		finish(&pf)
		return pf
	}
	r := PreflightResult{Findings: []Finding{}, Adapter: req.Adapter, Packages: []PackagePlan{}, Ports: []Port{},
		Services: []string{}, OS: e.os()}
	a, known := Lookup(req.Adapter)
	if !known || !req.AdapterKnown {
		r.add(CodeAdapterMissing, SevBlocking, fmt.Sprintf("adapter %q is not built into this agent", req.Adapter), nil)
		finish(&r)
		return r
	}
	r.Scope = a.Scope
	if !a.SupportsOS(r.OS.ID, r.OS.Version, r.OS.Arch) {
		r.add(CodeUnsupportedOS, SevBlocking, fmt.Sprintf("%s %s/%s is not supported by adapter %s", r.OS.ID, r.OS.Version, r.OS.Arch, a.ID), nil)
		finish(&r)
		return r
	}
	if ss := a.Services(req.Options); ss != nil {
		r.Services = ss
	}
	installed := false
	if a.Scope == ScopeApp {
		if dir, err := nodeAppDir(req, r.OS.Arch); err == nil {
			_, installed = readMarker(e, dir)
			r.TargetPath = dir
		}
	} else if dpkg, err := e.Dpkg(ctx); err == nil {
		installed = installedAdapter(st, a.ID, dpkg, e)
	}
	if !installed {
		r.add(CodeNotInstalled, SevBlocking, fmt.Sprintf("%s is not installed on this server", a.ID), nil)
	}
	finish(&r)
	return r
}
