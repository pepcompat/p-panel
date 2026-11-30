package plugins

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
	"github.com/ppanel/ppanel/apps/agent/internal/facts"
	"github.com/ppanel/ppanel/apps/agent/internal/netaddr"
)

// AptEnv is the environment every apt/dpkg invocation gets (on top of execx's fixed minimal env).
var AptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_MODE=l", "NEEDRESTART_SUSPEND=1"}

// AptLockTimeoutSec is how long apt waits for the dpkg frontend lock (another apt run, unattended-upgrades).
const AptLockTimeoutSec = 300

// Env is the host an adapter acts on. Every field has a production default; tests fake them.
type Env struct {
	Run  execx.CmdRunner
	Find func(name string) (string, bool)
	// Root prefixes every file path the adapters read/write (tests); "" = the real filesystem.
	Root string
	// OS returns the host OS fact.
	OS func() facts.OS
	// FreeBytes returns the free bytes of the filesystem holding path.
	FreeBytes func(path string) (uint64, error)
	// Addresses returns the host's interface addresses.
	Addresses func() []netaddr.Address
	// HTTP downloads nodejs-app tarballs (no redirects).
	HTTP *http.Client
	// SleepFn waits (tests: no-op).
	SleepFn func(ctx context.Context, d time.Duration)
	Log     *slog.Logger
	Now     func() time.Time
}

// SystemEnv returns the production Env.
func SystemEnv(log *slog.Logger) *Env {
	return &Env{Run: execx.System{}, Log: log}
}

func (e *Env) log() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.Default()
}

func (e *Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Env) os() facts.OS {
	if e.OS != nil {
		return e.OS()
	}
	return facts.Collect()
}

func (e *Env) path(p string) string {
	if e.Root == "" {
		return p
	}
	return filepath.Join(e.Root, p)
}

func (e *Env) sleep(ctx context.Context, ms int) {
	d := time.Duration(ms) * time.Millisecond
	if e.SleepFn != nil {
		e.SleepFn(ctx, d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// ErrToolMissing is returned when a binary is not installed.
var ErrToolMissing = errors.New("binary not found")

func (e *Env) bin(name string) (string, error) {
	find := e.Find
	if find == nil {
		find = func(n string) (string, bool) { return execx.Find(n, "") }
	}
	if p, ok := find(name); ok {
		return p, nil
	}
	return "", fmt.Errorf("%s: %w", name, ErrToolMissing)
}

// ExitError is a non-zero exit (stderr tail kept, bounded).
type ExitError struct {
	Name   string
	Code   int
	Stderr string
}

func (x *ExitError) Error() string {
	s := fmt.Sprintf("%s exited %d", x.Name, x.Code)
	if x.Stderr != "" {
		s += ": " + x.Stderr
	}
	return s
}

type runOpts struct {
	timeout time.Duration
	env     []string
	stdin   []byte
	long    bool
	maxOut  int
}

// exec runs name with args (argv only). A non-zero exit is an *ExitError (output still returned).
func (e *Env) exec(ctx context.Context, o runOpts, name string, args ...string) (execx.Result, error) {
	bin, err := e.bin(name)
	if err != nil {
		return execx.Result{}, err
	}
	if o.timeout <= 0 {
		o.timeout = 2 * time.Minute
	}
	if o.maxOut <= 0 {
		o.maxOut = 1 << 20
	}
	res, err := e.Run.RunCmd(ctx, execx.Cmd{Binary: bin, Args: args, Env: o.env, Stdin: o.stdin, Timeout: o.timeout,
		MaxOut: o.maxOut, Long: o.long})
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		return res, &ExitError{Name: name, Code: res.ExitCode, Stderr: tail(string(res.Stderr), 600)}
	}
	return res, nil
}

func (e *Env) out(ctx context.Context, name string, args ...string) (string, error) {
	res, err := e.exec(ctx, runOpts{timeout: 60 * time.Second}, name, args...)
	return string(res.Stdout), err
}

// retryOut retries a check command once a second (services need a moment after start).
func (e *Env) retryOut(ctx context.Context, tries int, name string, args ...string) (string, error) {
	var out string
	var err error
	for i := 0; i < tries; i++ {
		out, err = e.out(ctx, name, args...)
		if err == nil || errors.Is(err, ErrToolMissing) || ctx.Err() != nil {
			return out, err
		}
		e.sleep(ctx, 1000)
	}
	return out, err
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

// ---------------- dpkg ----------------

// PkgState is one dpkg package.
type PkgState struct {
	Version string `json:"version"`
	Status  string `json:"status"` // dpkg db:Status-Abbrev, e.g. "ii", "rc"
}

// Installed reports a fully installed package.
func (p PkgState) Installed() bool { return strings.HasPrefix(p.Status, "ii") }

// DpkgQueryArgs lists every package with version and status.
// (dpkg-query expands the \t / \n escapes itself: argv never carries a raw newline.)
var DpkgQueryArgs = []string{"-W", `-f=${Package}\t${Version}\t${db:Status-Abbrev}\n`}

// ParseDpkg parses `dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Abbrev}\n'`.
func ParseDpkg(out string) map[string]PkgState {
	m := map[string]PkgState{}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 3 || f[0] == "" {
			continue
		}
		st := strings.TrimSpace(f[2])
		if prev, ok := m[f[0]]; ok && prev.Installed() && !strings.HasPrefix(st, "ii") {
			continue // a foreign-arch duplicate must not hide the installed one
		}
		m[f[0]] = PkgState{Version: f[1], Status: st}
	}
	return m
}

// Dpkg returns the dpkg state of every package.
func (e *Env) Dpkg(ctx context.Context) (map[string]PkgState, error) {
	res, err := e.exec(ctx, runOpts{timeout: 60 * time.Second, maxOut: 16 << 20}, "dpkg-query", DpkgQueryArgs...)
	if err != nil {
		// dpkg-query exits 1 when the database is empty of matches; output is still authoritative
		var xe *ExitError
		if !errors.As(err, &xe) || len(res.Stdout) == 0 {
			return nil, err
		}
	}
	return ParseDpkg(string(res.Stdout)), nil
}

// NewlyInstalled is the rollback set: packages installed in post that were not installed in pre
// (absent, config-files only, or half-installed before). Sorted.
func NewlyInstalled(pre, post map[string]PkgState) []string {
	var out []string
	for name, st := range post {
		if !st.Installed() {
			continue
		}
		if p, ok := pre[name]; ok && p.Installed() {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Upgraded lists packages installed in both with a different version ("name old -> new").
func Upgraded(pre, post map[string]PkgState) []string {
	var out []string
	for name, st := range post {
		if p, ok := pre[name]; ok && p.Installed() && st.Installed() && p.Version != st.Version {
			out = append(out, fmt.Sprintf("%s %s -> %s", name, p.Version, st.Version))
		}
	}
	sort.Strings(out)
	return out
}

// RestoredProblems compares the dpkg state after a rollback with the pre-state: every package installed
// before must still be installed, and none of the rolled-back packages may remain.
func RestoredProblems(pre, after map[string]PkgState, rolledBack []string) []string {
	var probs []string
	for name, st := range pre {
		if st.Installed() && !after[name].Installed() {
			probs = append(probs, "package "+name+" was installed before and is not any more")
		}
	}
	for _, name := range rolledBack {
		if after[name].Installed() {
			probs = append(probs, "package "+name+" is still installed")
		} else if s := after[name].Status; s != "" && !strings.HasPrefix(s, "un") && !strings.HasPrefix(s, "rc") &&
			!strings.HasPrefix(s, "pn") {
			probs = append(probs, "package "+name+" is in dpkg state "+s)
		}
	}
	sort.Strings(probs)
	return probs
}

// ---------------- apt ----------------

// AptBaseArgs are the options of every apt-get call.
func AptBaseArgs() []string {
	return []string{"-q", "-y", "-o", "DPkg::Lock::Timeout=" + strconv.Itoa(AptLockTimeoutSec)}
}

// InstallArgs builds the apt-get install argv (no recommends, keep existing conffiles).
func InstallArgs(pkgs []string) []string {
	a := append([]string{"install"}, AptBaseArgs()...)
	a = append(a, "--no-install-recommends", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "--")
	return append(a, pkgs...)
}

// UpgradeArgs builds the apt-get argv that upgrades only already-installed packages.
func UpgradeArgs(pkgs []string) []string {
	a := append([]string{"install"}, AptBaseArgs()...)
	a = append(a, "--only-upgrade", "--no-install-recommends", "-o", "Dpkg::Options::=--force-confdef", "-o",
		"Dpkg::Options::=--force-confold", "--")
	return append(a, pkgs...)
}

// PurgeArgs builds the apt-get purge argv.
func PurgeArgs(pkgs []string) []string {
	a := append([]string{"purge"}, AptBaseArgs()...)
	a = append(a, "--")
	return append(a, pkgs...)
}

func (e *Env) aptGet(ctx context.Context, args []string) (execx.Result, error) {
	return e.exec(ctx, runOpts{timeout: 25 * time.Minute, long: true, env: AptEnv, maxOut: 4 << 20}, "apt-get", args...)
}

// aptListsFresh reports whether apt lists exist and are younger than maxAge.
func (e *Env) aptListsFresh(maxAge time.Duration) bool {
	dir := e.path("/var/lib/apt/lists")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	var newest time.Time
	n := 0
	for _, d := range ents {
		if !strings.HasSuffix(d.Name(), "_Packages") && !strings.HasSuffix(d.Name(), "_InRelease") {
			continue
		}
		n++
		if fi, err := d.Info(); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	return n > 0 && e.now().Sub(newest) < maxAge
}

// AptUpdate refreshes the package lists when missing or older than 6 h.
func (e *Env) AptUpdate(ctx context.Context, force bool) (bool, error) {
	if !force && e.aptListsFresh(6*time.Hour) {
		return false, nil
	}
	args := append([]string{"update"}, AptBaseArgs()...)
	_, err := e.exec(ctx, runOpts{timeout: 5 * time.Minute, env: AptEnv, maxOut: 1 << 20}, "apt-get", args...)
	return true, err
}

// Policy is one package's `apt-cache policy`.
type Policy struct {
	Installed string `json:"installed"`
	Candidate string `json:"candidate"`
	// Origins are the "<uri> <suite/component> <arch>" sources of the candidate version.
	Origins []string `json:"origins"`
}

// ParsePolicy parses `apt-cache policy -- pkg...`.
func ParsePolicy(out string) map[string]Policy {
	m := map[string]Policy{}
	var cur string
	var p Policy
	var inCand bool
	flush := func() {
		if cur != "" {
			m[cur] = p
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && strings.HasSuffix(line, ":") {
			flush()
			cur, p, inCand = strings.TrimSuffix(line, ":"), Policy{}, false
			continue
		}
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "Installed:"):
			p.Installed = strings.TrimSpace(strings.TrimPrefix(t, "Installed:"))
		case strings.HasPrefix(t, "Candidate:"):
			p.Candidate = strings.TrimSpace(strings.TrimPrefix(t, "Candidate:"))
		case strings.HasPrefix(t, "Version table:"):
		default:
			f := strings.Fields(strings.TrimPrefix(t, "*** "))
			// version line: "<version> <prio>"; origin line: "<prio> <uri> <suite/comp> <arch> Packages"
			switch {
			case len(f) == 2 && f[1] == "/var/lib/dpkg/status":
				if inCand {
					p.Origins = append(p.Origins, "dpkg-status")
				}
			case len(f) == 2:
				inCand = f[0] == p.Candidate
			case inCand && len(f) >= 5 && f[len(f)-1] == "Packages":
				p.Origins = append(p.Origins, strings.Join(f[1:4], " "))
			}
		}
	}
	flush()
	return m
}

// ParseReleases parses the "Package files" table of `apt-cache policy` (no args) into
// "<uri> <suite/comp> <arch>" -> release fields (o=, l=, a=, n=, c=).
func ParseReleases(out string) map[string]map[string]string {
	m := map[string]map[string]string{}
	var key string
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		f := strings.Fields(t)
		switch {
		case len(f) >= 5 && f[len(f)-1] == "Packages":
			key = strings.Join(f[1:4], " ")
		case strings.HasPrefix(t, "release ") && key != "":
			kv := map[string]string{}
			for _, part := range strings.Split(strings.TrimPrefix(t, "release "), ",") {
				if k, v, ok := strings.Cut(part, "="); ok {
					kv[k] = v
				}
			}
			m[key] = kv
		case len(f) == 0:
		default:
			if !strings.HasPrefix(t, "origin ") {
				key = ""
			}
		}
	}
	return m
}

// TrustedOrigin reports whether a candidate source is the Ubuntu archive: its Release file says
// o=Ubuntu, l=Ubuntu (apt has verified its signature) and it is not a Launchpad PPA.
func TrustedOrigin(origin string, releases map[string]map[string]string) bool {
	rel, ok := releases[origin]
	if !ok || rel["o"] != "Ubuntu" || rel["l"] != "Ubuntu" {
		return false
	}
	uri := strings.Fields(origin)[0]
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return !strings.Contains(h, "launchpad") && !strings.Contains(h, "ppa.")
}

// AptPolicy returns the policy of pkgs and the release table.
func (e *Env) AptPolicy(ctx context.Context, pkgs []string) (map[string]Policy, map[string]map[string]string, error) {
	if len(pkgs) == 0 {
		return map[string]Policy{}, nil, nil
	}
	args := append([]string{"policy", "--"}, pkgs...)
	out, err := e.out(ctx, "apt-cache", args...)
	if err != nil {
		return nil, nil, err
	}
	rel, err := e.out(ctx, "apt-cache", "policy")
	if err != nil {
		return nil, nil, err
	}
	return ParsePolicy(out), ParseReleases(rel), nil
}

// ---------------- listeners (ss) ----------------

// Listener is one listening TCP socket.
type Listener struct {
	Addr    string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
}

// SSArgs lists listening TCP sockets with their processes, no header, numeric.
var SSArgs = []string{"-H", "-t", "-l", "-n", "-p"}

// ParseSS parses `ss -Htlnp`.
func ParseSS(out string) []Listener {
	var ls []Listener
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		local := f[3]
		i := strings.LastIndexByte(local, ':')
		if i <= 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil {
			continue
		}
		addr := strings.Trim(local[:i], "[]")
		if j := strings.IndexByte(addr, '%'); j >= 0 {
			addr = addr[:j]
		}
		if addr == "*" {
			addr = "0.0.0.0"
		}
		l := Listener{Addr: addr, Port: port}
		if len(f) >= 6 {
			if _, after, ok := strings.Cut(f[5], `(("`); ok {
				if name, _, ok := strings.Cut(after, `"`); ok {
					l.Process = name
				}
			}
		}
		ls = append(ls, l)
	}
	return ls
}

func (e *Env) listeners(ctx context.Context) ([]Listener, error) {
	out, err := e.out(ctx, "ss", SSArgs...)
	if err != nil {
		return nil, err
	}
	return ParseSS(out), nil
}

// IsPublicAddr reports a wildcard or globally routable listen address.
func IsPublicAddr(a string) bool {
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return true
	}
	if ip.IsUnspecified() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return false
	}
	// CGNAT 100.64/10 counts as private (provider VPCs)
	if ip.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return false
	}
	return true
}

// ---------------- systemd ----------------

func (e *Env) unitActive(ctx context.Context, unit string) bool {
	out, _ := e.out(ctx, "systemctl", "is-active", "--", unit)
	return strings.TrimSpace(out) == "active"
}

func (e *Env) unitEnabled(ctx context.Context, unit string) bool {
	out, _ := e.out(ctx, "systemctl", "is-enabled", "--", unit)
	s := strings.TrimSpace(out)
	return s == "enabled" || s == "static" || s == "indirect" || s == "generated" || s == "alias"
}

// unitFragment returns LoadState and FragmentPath of a unit.
func (e *Env) unitFragment(ctx context.Context, unit string) (string, string) {
	out, err := e.out(ctx, "systemctl", "show", "--property=LoadState", "--property=FragmentPath", "--", unit)
	if err != nil {
		return "", ""
	}
	var load, frag string
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "LoadState="); ok {
			load = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(l, "FragmentPath="); ok {
			frag = strings.TrimSpace(v)
		}
	}
	return load, frag
}

func (e *Env) systemctl(ctx context.Context, args ...string) error {
	_, err := e.exec(ctx, runOpts{timeout: 3 * time.Minute}, "systemctl", args...)
	return err
}

// ---------------- files ----------------

// writeFile atomically writes a managed file (parents created 0755, never following a symlink at path).
func (e *Env) writeFile(f ManagedFile) error {
	p := e.path(f.Path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to write", f.Path)
	}
	tmp := p + ".ppanel-tmp"
	_ = os.Remove(tmp)
	fd, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, os.FileMode(f.Mode))
	if err != nil {
		return err
	}
	if _, err := fd.WriteString(f.Content); err != nil {
		fd.Close()
		os.Remove(tmp)
		return err
	}
	if err := fd.Sync(); err != nil {
		fd.Close()
		os.Remove(tmp)
		return err
	}
	fd.Close()
	if err := os.Chmod(tmp, os.FileMode(f.Mode)); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

func (e *Env) removeFile(path string) error {
	err := os.Remove(e.path(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (e *Env) isSocket(path string) bool {
	fi, err := os.Stat(e.path(path))
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

func (e *Env) freeBytes(path string) (uint64, error) {
	if e.FreeBytes != nil {
		return e.FreeBytes(path)
	}
	var st unix.Statfs_t
	if err := unix.Statfs(e.path(path), &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// ---------------- addresses ----------------

var bridgePrefixes = []string{"docker", "br-", "veth", "virbr", "lxcbr", "cni", "flannel", "cali", "tun", "wg"}

// privateIPv4 returns the host's private IPv4 (first private address of a non-bridge interface).
func (e *Env) privateIPv4() (string, error) {
	addrs := netaddr.Detect
	if e.Addresses != nil {
		addrs = e.Addresses
	}
	var cands []string
	for _, a := range addrs() {
		if a.Family != "ipv4" || a.Scope != "private" {
			continue
		}
		bridge := false
		for _, p := range bridgePrefixes {
			if strings.HasPrefix(a.Interface, p) {
				bridge = true
			}
		}
		ip, err := netip.ParseAddr(a.Address)
		if bridge || err != nil || ip.IsLoopback() || IsPublicAddr(a.Address) {
			continue
		}
		cands = append(cands, a.Address)
	}
	if len(cands) == 0 {
		return "", invalidOption("bind: private requested but this server has no private IPv4 address")
	}
	return cands[0], nil
}
