package plugins

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Scopes (contract §1).
const (
	ScopeHost = "host"
	ScopeApp  = "app"
)

// Port is one TCP port an adapter's service binds.
type Port struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
}

// ManagedFile is a config file an adapter renders from a fixed template.
type ManagedFile struct {
	Path    string
	Content string
	Mode    uint32
}

// Adapter is one built-in adapter: package allowlist, typed options, config templates and checks.
type Adapter struct {
	ID          string
	Scope       string
	Summary     string
	MainPackage string // apt adapters: the package that means "installed"
	// Allowlist is every package this adapter may ever install or purge.
	Allowlist map[string]bool
	// Conflicts are packages whose presence blocks the install (PACKAGE_CONFLICT).
	Conflicts []string
	// OS support compiled into the adapter (contract: Ubuntu 24.04 amd64/arm64).
	OSID       string
	OSVersions []string
	Arch       []string

	packages     func(o Options) []string
	services     func(o Options) []string
	ports        func(o Options) []Port
	optionSpecs  map[string]optSpec
	buildOptions func(m map[string]any) (Options, error)
	versionCheck func(v string) error
	// files renders the managed config files (nil = none).
	files func(e *Env, o Options) ([]ManagedFile, error)
	// verify runs the adapter's own checks (services are checked by the flow).
	verify func(ctx context.Context, e *Env, o Options, version string) []Check
}

// Packages returns the packages to install for o (sorted, all in the allowlist).
func (a *Adapter) Packages(o Options) []string {
	if a.packages == nil {
		return nil
	}
	p := a.packages(o)
	sort.Strings(p)
	return p
}

// Services returns the systemd units the adapter manages for o.
func (a *Adapter) Services(o Options) []string {
	if a.services == nil {
		return nil
	}
	return a.services(o)
}

// Ports returns the ports the adapter's services bind for o.
func (a *Adapter) Ports(o Options) []Port {
	if a.ports == nil {
		return nil
	}
	return a.ports(o)
}

func (a *Adapter) decodeOptions(raw map[string]json.RawMessage) (Options, error) {
	m, err := decodeOptionMap(raw, a.optionSpecs)
	if err != nil {
		return Options{}, err
	}
	return a.buildOptions(m)
}

func (a *Adapter) checkVersion(v string) error {
	if a.versionCheck == nil || v == "" {
		return nil
	}
	return a.versionCheck(v)
}

// SupportsOS reports whether the adapter supports the host OS.
func (a *Adapter) SupportsOS(id, version, arch string) bool {
	return id == a.OSID && contains(a.OSVersions, version) && contains(a.Arch, arch)
}

var registry = map[string]*Adapter{}

func register(a *Adapter) {
	if a.OSID == "" {
		a.OSID, a.OSVersions, a.Arch = "ubuntu", []string{"24.04"}, []string{"amd64", "arm64"}
	}
	for _, p := range a.Packages(Options{}) {
		if !a.Allowlist[p] {
			panic("adapter " + a.ID + ": default package outside its allowlist: " + p)
		}
	}
	registry[a.ID] = a
}

// Lookup returns a built-in adapter.
func Lookup(id string) (*Adapter, bool) {
	a, ok := registry[id]
	return a, ok
}

// AdapterIDs returns the built-in adapter ids (the `adapters` fact).
func AdapterIDs() []string {
	out := make([]string, 0, len(registry))
	for id := range registry {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// majorCheck accepts informational version ids ("archive", "default") and, when the id starts with a
// digit, requires the given major ("16", "16.x", "16.4").
func majorCheck(major string) func(string) error {
	return func(v string) error {
		if v == "" || v[0] < '0' || v[0] > '9' {
			return nil
		}
		if v == major || strings.HasPrefix(v, major+".") {
			return nil
		}
		return invalidOption("this adapter installs version %s from the Ubuntu archive (versionId %q refused)", major, v)
	}
}

// ---------------- fail2ban ----------------

const fail2banJailFile = "/etc/fail2ban/jail.d/ppanel.local"

func init() {
	register(&Adapter{
		ID: "fail2ban", Scope: ScopeHost, Summary: "Fail2ban intrusion prevention (sshd jail)",
		MainPackage: "fail2ban",
		Allowlist:   set("fail2ban", "python3-systemd"),
		Conflicts:   []string{"sshguard", "denyhosts"},
		packages:    func(Options) []string { return []string{"fail2ban", "python3-systemd"} },
		services:    func(Options) []string { return []string{"fail2ban.service"} },
		optionSpecs: map[string]optSpec{
			"sshJail":     {kind: optBool}, // catalog/plugins/fail2ban.json key
			"sshdJail":    {kind: optBool},
			"banTime":     {kind: optDuration, min: 60, max: 30 * 86400},
			"banTimeSec":  {kind: optDuration, min: 60, max: 30 * 86400},
			"findTime":    {kind: optDuration, min: 60, max: 7 * 86400},
			"findTimeSec": {kind: optDuration, min: 60, max: 7 * 86400},
			"maxRetry":    {kind: optInt, min: 1, max: 50},
		},
		buildOptions: func(m map[string]any) (Options, error) {
			o := Options{SSHDJail: boolPtr(true), BanTimeSec: 600, FindTimeSec: 600, MaxRetry: 5}
			for _, k := range []string{"sshJail", "sshdJail"} {
				if v, ok := m[k]; ok {
					o.SSHDJail = boolPtr(v.(bool))
				}
			}
			for _, k := range []string{"banTime", "banTimeSec"} {
				if v, ok := m[k]; ok {
					o.BanTimeSec = v.(int)
				}
			}
			for _, k := range []string{"findTime", "findTimeSec"} {
				if v, ok := m[k]; ok {
					o.FindTimeSec = v.(int)
				}
			}
			if v, ok := m["maxRetry"]; ok {
				o.MaxRetry = v.(int)
			}
			return o, nil
		},
		files: func(_ *Env, o Options) ([]ManagedFile, error) {
			enabled := "true"
			if o.SSHDJail != nil && !*o.SSHDJail {
				enabled = "false"
			}
			c := "# Managed by pPanel (adapter fail2ban). Rendered from typed options; manual changes are overwritten.\n" +
				"[DEFAULT]\n" +
				fmt.Sprintf("bantime = %d\nfindtime = %d\nmaxretry = %d\n", o.BanTimeSec, o.FindTimeSec, o.MaxRetry) +
				"\n[sshd]\n" +
				"enabled = " + enabled + "\n" +
				"backend = systemd\n"
			return []ManagedFile{{Path: fail2banJailFile, Content: c, Mode: 0o644}}, nil
		},
		verify: func(ctx context.Context, e *Env, o Options, _ string) []Check {
			var checks []Check
			var pong bool
			out, err := e.retryOut(ctx, 10, "fail2ban-client", "ping")
			pong = err == nil && strings.Contains(out, "pong")
			checks = append(checks, Check{Name: "fail2ban_ping", OK: pong, Detail: firstLine(out, err)})
			if o.SSHDJail == nil || *o.SSHDJail {
				out, err := e.out(ctx, "fail2ban-client", "status")
				ok := err == nil && jailListed(out, "sshd")
				checks = append(checks, Check{Name: "sshd_jail", OK: ok, Detail: firstLine(jailLine(out), err)})
			}
			return checks
		},
	})
}

func jailLine(status string) string {
	for _, l := range strings.Split(status, "\n") {
		if strings.Contains(l, "Jail list:") {
			return strings.TrimSpace(l)
		}
	}
	return strings.TrimSpace(status)
}

// jailListed parses `fail2ban-client status` ("`- Jail list:	sshd, recidive").
func jailListed(status, jail string) bool {
	l := jailLine(status)
	_, list, ok := strings.Cut(l, "Jail list:")
	if !ok {
		return false
	}
	for _, j := range strings.Split(list, ",") {
		if strings.TrimSpace(j) == jail {
			return true
		}
	}
	return false
}

// ---------------- docker-engine ----------------

func init() {
	register(&Adapter{
		ID: "docker-engine", Scope: ScopeHost, Summary: "Docker Engine + Compose v2 (Ubuntu archive)",
		MainPackage: "docker.io",
		Allowlist:   set("docker.io", "docker-compose-v2"),
		Conflicts: []string{"docker-ce", "docker-ce-cli", "containerd.io", "podman-docker", "moby-engine", "moby-cli",
			"docker-compose-plugin"},
		packages: func(o Options) []string {
			p := []string{"docker.io"}
			if o.Compose == nil || *o.Compose {
				p = append(p, "docker-compose-v2")
			}
			return p
		},
		services:    func(Options) []string { return []string{"docker.service"} },
		optionSpecs: map[string]optSpec{"compose": {kind: optBool}},
		buildOptions: func(m map[string]any) (Options, error) {
			o := Options{Compose: boolPtr(true)}
			if v, ok := m["compose"]; ok {
				o.Compose = boolPtr(v.(bool))
			}
			return o, nil
		},
		verify: func(ctx context.Context, e *Env, o Options, _ string) []Check {
			out, err := e.retryOut(ctx, 15, "docker", "info", "--format", "{{.ServerVersion}}")
			checks := []Check{{Name: "docker_info", OK: err == nil && strings.TrimSpace(out) != "", Detail: firstLine(out, err)}}
			if o.Compose == nil || *o.Compose {
				out, err := e.out(ctx, "docker", "compose", "version", "--short")
				checks = append(checks, Check{Name: "docker_compose", OK: err == nil && strings.TrimSpace(out) != "", Detail: firstLine(out, err)})
			}
			return checks
		},
	})
}

// ---------------- nodejs-system ----------------

func init() {
	register(&Adapter{
		ID: "nodejs-system", Scope: ScopeHost, Summary: "Node.js from the Ubuntu archive (host-wide /usr/bin/node)",
		MainPackage:  "nodejs",
		Allowlist:    set("nodejs"),
		packages:     func(Options) []string { return []string{"nodejs"} },
		optionSpecs:  map[string]optSpec{},
		buildOptions: func(map[string]any) (Options, error) { return Options{}, nil },
		verify: func(ctx context.Context, e *Env, _ Options, version string) []Check {
			out, err := e.out(ctx, "node", "-v")
			got := strings.TrimPrefix(strings.TrimSpace(out), "v")
			want := UpstreamVersion(version)
			ok := err == nil && got != "" && (want == "" || got == want)
			return []Check{{Name: "node_version", OK: ok, Detail: fmt.Sprintf("node -v = %s, package %s", strings.TrimSpace(out), version)}}
		},
	})
}

// UpstreamVersion strips the Debian epoch and revision: "1:18.19.1+dfsg-6ubuntu5" -> "18.19.1".
func UpstreamVersion(v string) string {
	if _, after, ok := strings.Cut(v, ":"); ok {
		v = after
	}
	if i := strings.LastIndex(v, "-"); i > 0 {
		v = v[:i]
	}
	if i := strings.IndexAny(v, "+~"); i > 0 {
		v = v[:i]
	}
	return v
}

// ---------------- nodejs-app (app-scoped tarball runtime) ----------------

// NodeRuntimesDir is where app-scoped Node.js runtimes live (contract §3).
const NodeRuntimesDir = "/opt/ppanel/runtimes/node"

var nodeVersionIDRe = regexp.MustCompile(`^v?[0-9]{1,3}(\.[0-9]{1,4}){0,2}(\.x)?$`)

func init() {
	register(&Adapter{
		ID: "nodejs-app", Scope: ScopeApp, Summary: "App-scoped Node.js runtime (nodejs.org tarball, sha256-pinned)",
		Allowlist:    set(),
		optionSpecs:  map[string]optSpec{},
		buildOptions: func(map[string]any) (Options, error) { return Options{}, nil },
		versionCheck: func(v string) error {
			if !nodeVersionIDRe.MatchString(v) {
				return invalidOption("nodejs-app versionId must be a Node.js version (22, 22.x or 22.11.0)")
			}
			return nil
		},
	})
}

// ---------------- php-fpm ----------------

// PHPVersion is the archive PHP of Ubuntu 24.04.
const PHPVersion = "8.3"

// phpExtensions maps the allowlisted extension option values to their package and `php -m` module.
var phpExtensions = map[string]struct{ pkg, module string }{
	"bcmath":   {"php8.3-bcmath", "bcmath"},
	"curl":     {"php8.3-curl", "curl"},
	"gd":       {"php8.3-gd", "gd"},
	"intl":     {"php8.3-intl", "intl"},
	"mbstring": {"php8.3-mbstring", "mbstring"},
	"mysql":    {"php8.3-mysql", "mysqli"},
	"pgsql":    {"php8.3-pgsql", "pgsql"},
	"sqlite3":  {"php8.3-sqlite3", "sqlite3"},
	"xml":      {"php8.3-xml", "xml"},
	"zip":      {"php8.3-zip", "zip"},
	"opcache":  {"php8.3-opcache", "Zend OPcache"},
	"redis":    {"php8.3-redis", "redis"},
}

// phpExtKey is the per-extension boolean option key ("mbstring" -> "extMbstring").
func phpExtKey(x string) string { return "ext" + strings.ToUpper(x[:1]) + x[1:] }

func phpOptionSpecs() map[string]optSpec {
	m := map[string]optSpec{"extensions": {kind: optList, values: PHPExtensionNames(), maxItems: len(phpExtensions)}}
	for _, x := range PHPExtensionNames() {
		m[phpExtKey(x)] = optSpec{kind: optBool}
	}
	return m
}

// PHPExtensionNames is the extension allowlist.
func PHPExtensionNames() []string {
	out := make([]string, 0, len(phpExtensions))
	for k := range phpExtensions {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func init() {
	allow := set("php8.3-fpm")
	for _, x := range phpExtensions {
		allow[x.pkg] = true
	}
	register(&Adapter{
		ID: "php-fpm", Scope: ScopeHost, Summary: "PHP 8.3 FPM + allowlisted extensions",
		MainPackage: "php8.3-fpm",
		Allowlist:   allow,
		Conflicts:   []string{"libapache2-mod-php8.3"},
		packages: func(o Options) []string {
			p := []string{"php8.3-fpm"}
			for _, x := range o.Extensions {
				p = append(p, phpExtensions[x].pkg)
			}
			return p
		},
		services:    func(Options) []string { return []string{"php8.3-fpm.service"} },
		optionSpecs: phpOptionSpecs(),
		buildOptions: func(m map[string]any) (Options, error) {
			o := Options{}
			set := map[string]bool{}
			if v, ok := m["extensions"]; ok {
				for _, x := range v.([]string) {
					set[x] = true
				}
			}
			// catalog/plugins/php-fpm.json: one boolean per extension (extMbstring, extXml, …)
			for _, x := range PHPExtensionNames() {
				if v, ok := m[phpExtKey(x)]; ok {
					set[x] = v.(bool)
				}
			}
			for _, x := range PHPExtensionNames() {
				if set[x] {
					o.Extensions = append(o.Extensions, x)
				}
			}
			return o, nil
		},
		versionCheck: majorCheck(PHPVersion),
		verify: func(ctx context.Context, e *Env, o Options, _ string) []Check {
			sock := "/run/php/php8.3-fpm.sock"
			var sockOK bool
			for i := 0; i < 10 && !sockOK; i++ {
				sockOK = e.isSocket(sock)
				if !sockOK {
					e.sleep(ctx, 500)
				}
			}
			checks := []Check{{Name: "fpm_socket", OK: sockOK, Detail: sock}}
			out, err := e.out(ctx, "php-fpm8.3", "-m")
			mods := map[string]bool{}
			for _, l := range strings.Split(out, "\n") {
				mods[strings.ToLower(strings.TrimSpace(l))] = true
			}
			for _, x := range o.Extensions {
				m := phpExtensions[x].module
				checks = append(checks, Check{Name: "extension_" + x, OK: err == nil && mods[strings.ToLower(m)], Detail: m})
			}
			return checks
		},
	})
}

// ---------------- postgresql ----------------

// PostgresMajor is the archive PostgreSQL of Ubuntu 24.04.
const PostgresMajor = "16"

// PostgresUnit is the cluster unit the adapter manages (postgresql.service is a oneshot umbrella).
const PostgresUnit = "postgresql@16-main.service"

const postgresConfFile = "/etc/postgresql/16/main/conf.d/ppanel.conf"

func init() {
	register(&Adapter{
		ID: "postgresql", Scope: ScopeHost, Summary: "PostgreSQL 16 bound to localhost or the private IPv4 only",
		MainPackage: "postgresql-16",
		Allowlist:   set("postgresql-16"),
		Conflicts:   []string{"postgresql-14", "postgresql-15", "postgresql-17"},
		packages:    func(Options) []string { return []string{"postgresql-16"} },
		services:    func(Options) []string { return []string{PostgresUnit} },
		ports:       func(o Options) []Port { return []Port{{Port: o.Port, Proto: "tcp"}} },
		optionSpecs: map[string]optSpec{
			// `any` is deliberately not offered (contract §4: no public DB port)
			"bind": {kind: optEnum, values: []string{"localhost", "private"}},
			"port": {kind: optInt, min: 1024, max: 65535},
		},
		buildOptions: func(m map[string]any) (Options, error) {
			o := Options{Bind: "localhost", Port: 5432}
			if v, ok := m["bind"]; ok {
				o.Bind = v.(string)
			}
			if v, ok := m["port"]; ok {
				o.Port = v.(int)
			}
			return o, nil
		},
		versionCheck: majorCheck(PostgresMajor),
		files: func(e *Env, o Options) ([]ManagedFile, error) {
			listen, err := postgresListen(e, o)
			if err != nil {
				return nil, err
			}
			c := "# Managed by pPanel (adapter postgresql). Rendered from typed options; manual changes are overwritten.\n" +
				"# Never bound to 0.0.0.0, :: or a public address (docs/P12_PLUGINS_CONTRACT.md §4).\n" +
				"listen_addresses = '" + listen + "'\n" +
				"port = " + strconv.Itoa(o.Port) + "\n"
			return []ManagedFile{{Path: postgresConfFile, Content: c, Mode: 0o644}}, nil
		},
		verify: func(ctx context.Context, e *Env, o Options, _ string) []Check {
			var out string
			var err error
			for i := 0; i < 20; i++ {
				out, err = e.out(ctx, "pg_isready", "-q", "-p", strconv.Itoa(o.Port))
				if err == nil {
					break
				}
				e.sleep(ctx, 500)
			}
			checks := []Check{{Name: "pg_isready", OK: err == nil, Detail: firstLine(out, err)}}
			allowed := map[string]bool{"127.0.0.1": true, "::1": true}
			if o.Bind == "private" {
				if ip, perr := e.privateIPv4(); perr == nil {
					allowed[ip] = true
				}
			}
			ls, lerr := e.listeners(ctx)
			var bad, seen []string
			for _, l := range ls {
				if l.Port != o.Port {
					continue
				}
				seen = append(seen, l.Addr)
				if !allowed[l.Addr] {
					bad = append(bad, l.Addr)
				}
			}
			ok := lerr == nil && len(seen) > 0 && len(bad) == 0
			detail := fmt.Sprintf("listeners on %d: %s", o.Port, strings.Join(seen, ","))
			if len(bad) > 0 {
				detail += "; NOT allowed: " + strings.Join(bad, ",")
			}
			if lerr != nil {
				detail = lerr.Error()
			}
			checks = append(checks, Check{Name: "no_public_listener", OK: ok, Detail: detail})
			return checks
		},
	})
}

func postgresListen(e *Env, o Options) (string, error) {
	if o.Bind == "private" {
		ip, err := e.privateIPv4()
		if err != nil {
			return "", err
		}
		return ip, nil
	}
	return "localhost", nil
}

func firstLine(out string, err error) string {
	s := strings.TrimSpace(out)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if err != nil {
		if s != "" {
			return truncate(err.Error()+": "+s, 300)
		}
		return truncate(err.Error(), 300)
	}
	return truncate(s, 300)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
