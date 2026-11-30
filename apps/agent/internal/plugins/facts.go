package plugins

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/facts"
)

// Facts are the P12 host facts sent in enrollment, every heartbeat (cached) and inventory.collect.
type Facts struct {
	OS          facts.OS     `json:"os"`
	Adapters    []string     `json:"adapters"`
	Plugins     []PluginFact `json:"plugins"`
	Runtimes    Runtimes     `json:"runtimes"`
	Databases   []DBFact     `json:"databases"`
	CollectedAt string       `json:"collectedAt"`
}

// PkgFact is one package of a plugin.
type PkgFact struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Installed bool   `json:"installed"`
}

// PluginFact is one installed adapter (managed by pPanel or found on the host).
type PluginFact struct {
	// ID is the plugin id (manifest id from the install; the adapter id for packages found on the host).
	ID string `json:"id"`
	// Slot is the app-scoped runtime version (nodejs-app); empty for host plugins.
	Slot         string         `json:"slot,omitempty"`
	Adapter      string         `json:"adapter"`
	PluginID     string         `json:"pluginId,omitempty"`
	Managed      bool           `json:"managed"`
	Installed    bool           `json:"installed"`
	Version      string         `json:"version,omitempty"`
	Path         string         `json:"path,omitempty"`
	Packages     []PkgFact      `json:"packages"`
	Services     []ServiceState `json:"services"`
	Drift        bool           `json:"drift"`
	DriftReasons []string       `json:"driftReasons,omitempty"`
	InstalledAt  string         `json:"installedAt,omitempty"`
}

// Runtimes is the `runtimes` fact (contract §3).
type Runtimes struct {
	PHP    []PHPRuntime    `json:"php"`
	Node   []NodeRuntime   `json:"node"`
	Python []PythonRuntime `json:"python"`
	Docker *DockerRuntime  `json:"docker"`
}

type PHPRuntime struct {
	Version    string   `json:"version"`
	FPM        *PHPFPM  `json:"fpm"`
	Extensions []string `json:"extensions"`
}

type PHPFPM struct {
	Unit   string   `json:"unit"`
	Active bool     `json:"active"`
	Pools  []string `json:"pools"`
}

type NodeRuntime struct {
	Version string `json:"version"`
	Path    string `json:"path"`
	Scope   string `json:"scope"` // system | app
}

type PythonRuntime struct {
	Version string `json:"version"`
	Path    string `json:"path"`
}

type DockerRuntime struct {
	Engine  string `json:"engine,omitempty"`
	Compose string `json:"compose,omitempty"`
	Active  bool   `json:"active"`
}

// DBFact is one `databases` entry (a PostgreSQL cluster; apps/api agentDatabaseFactSchema).
type DBFact struct {
	Engine         string   `json:"engine"` // postgresql
	Version        string   `json:"version"`
	Cluster        string   `json:"cluster"`
	Port           int      `json:"port"`
	Status         string   `json:"status"`
	Unit           string   `json:"unit"`
	Active         bool     `json:"active"`
	Listen         []string `json:"listen"`
	PublicListener bool     `json:"publicListener"`
	Managed        bool     `json:"managed"`
}

// Collect gathers the P12 facts (read-only; safe inside the sandboxed agent unit).
func Collect(ctx context.Context, e *Env, st *Store) Facts {
	f := Facts{OS: e.os(), Adapters: AdapterIDs(), Plugins: []PluginFact{},
		Runtimes:    Runtimes{PHP: []PHPRuntime{}, Node: []NodeRuntime{}, Python: []PythonRuntime{}},
		Databases:   []DBFact{},
		CollectedAt: e.now().UTC().Format(time.RFC3339)}
	dpkg, _ := e.Dpkg(ctx)
	recorded := map[string]Installation{}
	if st != nil {
		for _, in := range st.Installations() {
			recorded[in.Adapter+"|"+in.Path] = in
		}
	}
	for _, id := range AdapterIDs() {
		a, _ := Lookup(id)
		if a.Scope == ScopeApp {
			continue
		}
		in, managed := recorded[id+"|"]
		main := dpkg[a.MainPackage]
		if !main.Installed() && !managed {
			continue
		}
		pf := PluginFact{ID: id, Adapter: id, Managed: managed, Installed: main.Installed(), Version: main.Version,
			Packages: []PkgFact{}, Services: []ServiceState{}}
		opts := Options{}
		pkgs := []string{a.MainPackage}
		if managed {
			pf.PluginID, pf.InstalledAt, opts = in.PluginID, in.InstalledAt, in.Options
			if PluginIDRe.MatchString(in.PluginID) {
				pf.ID = in.PluginID
			}
			pkgs = union(pkgs, in.PackagesInstalled)
		}
		for _, p := range pkgs {
			s := dpkg[p]
			pf.Packages = append(pf.Packages, PkgFact{Name: p, Version: s.Version, Installed: s.Installed()})
			if managed && !s.Installed() {
				pf.Drift = true
				pf.DriftReasons = append(pf.DriftReasons, "package "+p+" missing")
			}
		}
		for _, u := range a.Services(opts) {
			ss := ServiceState{Unit: u, Active: e.unitActive(ctx, u), Enabled: e.unitEnabled(ctx, u)}
			pf.Services = append(pf.Services, ss)
			if managed && !ss.Active {
				pf.Drift = true
				pf.DriftReasons = append(pf.DriftReasons, "service "+u+" inactive")
			}
		}
		f.Plugins = append(f.Plugins, pf)
	}
	// app-scoped runtimes (nodejs-app)
	for _, nr := range appNodeRuntimes(e) {
		in, managed := recorded["nodejs-app|"+nr.Path]
		pf := PluginFact{ID: "nodejs-app", Slot: nr.Version, Adapter: "nodejs-app", Managed: managed, Installed: true,
			Version: nr.Version, Path: nr.Path, Packages: []PkgFact{}, Services: []ServiceState{}}
		if managed {
			pf.PluginID, pf.InstalledAt = in.PluginID, in.InstalledAt
			if PluginIDRe.MatchString(in.PluginID) {
				pf.ID = in.PluginID
			}
		}
		if fi, err := os.Stat(filepath.Join(e.path(nr.Path), "bin", "node")); err != nil || !fi.Mode().IsRegular() {
			pf.Drift = true
			pf.DriftReasons = append(pf.DriftReasons, "bin/node missing")
		}
		f.Plugins = append(f.Plugins, pf)
	}
	f.Runtimes = collectRuntimes(ctx, e)
	f.Databases = collectDatabases(ctx, e, recorded)
	return f
}

func appNodeRuntimes(e *Env) []NodeRuntime {
	var out []NodeRuntime
	ents, _ := os.ReadDir(e.path(NodeRuntimesDir))
	for _, d := range ents {
		if !d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		dir := filepath.Join(NodeRuntimesDir, d.Name())
		if m, ok := readMarker(e, dir); ok {
			out = append(out, NodeRuntime{Version: m.Version, Path: dir, Scope: "app"})
		}
	}
	return out
}

var phpVersionRe = regexp.MustCompile(`^[0-9]\.[0-9]{1,2}$`)
var pythonBinRe = regexp.MustCompile(`^python3\.[0-9]{1,2}$`)

func collectRuntimes(ctx context.Context, e *Env) Runtimes {
	r := Runtimes{PHP: []PHPRuntime{}, Node: []NodeRuntime{}, Python: []PythonRuntime{}}
	// PHP: /etc/php/<ver>/fpm
	ents, _ := os.ReadDir(e.path("/etc/php"))
	for _, d := range ents {
		if !d.IsDir() || !phpVersionRe.MatchString(d.Name()) {
			continue
		}
		v := d.Name()
		pr := PHPRuntime{Version: v, Extensions: []string{}}
		if fi, err := os.Stat(e.path("/etc/php/" + v + "/fpm")); err == nil && fi.IsDir() {
			unit := "php" + v + "-fpm.service"
			pr.FPM = &PHPFPM{Unit: unit, Active: e.unitActive(ctx, unit), Pools: phpPools(e, v)}
			if out, err := e.out(ctx, "php-fpm"+v, "-m"); err == nil {
				pr.Extensions = phpModules(out)
			}
		} else if out, err := e.out(ctx, "php"+v, "-m"); err == nil {
			pr.Extensions = phpModules(out)
		}
		r.PHP = append(r.PHP, pr)
	}
	// Node: system binaries + app-scoped runtimes
	for _, p := range []string{"/usr/bin/node", "/usr/local/bin/node"} {
		if fi, err := os.Stat(e.path(p)); err == nil && fi.Mode().IsRegular() {
			if v, err := e.nodeVersionOf(ctx, e.path(p)); err == nil {
				r.Node = append(r.Node, NodeRuntime{Version: strings.TrimPrefix(v, "v"), Path: p, Scope: "system"})
			}
		}
	}
	r.Node = append(r.Node, appNodeRuntimes(e)...)
	// Python (inventory only)
	seen := map[string]bool{}
	pents, _ := os.ReadDir(e.path("/usr/bin"))
	for _, d := range pents {
		if !pythonBinRe.MatchString(d.Name()) || seen[d.Name()] {
			continue
		}
		seen[d.Name()] = true
		p := "/usr/bin/" + d.Name()
		r.Python = append(r.Python, PythonRuntime{Version: strings.TrimPrefix(d.Name(), "python"), Path: p})
	}
	// Docker
	if _, err := e.bin("docker"); err == nil {
		dr := &DockerRuntime{Active: e.unitActive(ctx, "docker.service")}
		if out, err := e.out(ctx, "docker", "version", "--format", "{{.Server.Version}}"); err == nil {
			dr.Engine = strings.TrimSpace(out)
		}
		if out, err := e.out(ctx, "docker", "compose", "version", "--short"); err == nil {
			dr.Compose = strings.TrimSpace(out)
		}
		r.Docker = dr
	}
	return r
}

var poolHeaderRe = regexp.MustCompile(`^\[([A-Za-z0-9_.-]{1,64})\]\s*$`)

func phpPools(e *Env, v string) []string {
	pools := []string{}
	files, _ := filepath.Glob(e.path("/etc/php/" + v + "/fpm/pool.d/*.conf"))
	for _, fp := range files {
		fh, err := os.Open(fp)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			if m := poolHeaderRe.FindStringSubmatch(strings.TrimSpace(sc.Text())); m != nil && m[1] != "global" {
				pools = append(pools, m[1])
			}
		}
		fh.Close()
	}
	sort.Strings(pools)
	return pools
}

func phpModules(out string) []string {
	mods := []string{}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "[") {
			continue
		}
		mods = append(mods, l)
	}
	sort.Strings(mods)
	if len(mods) > 200 {
		mods = mods[:200]
	}
	return mods
}

func collectDatabases(ctx context.Context, e *Env, recorded map[string]Installation) []DBFact {
	d := []DBFact{}
	out, err := e.out(ctx, "pg_lsclusters", "-h")
	if err != nil {
		return d
	}
	ls, _ := e.listeners(ctx)
	_, managed := recorded["postgresql|"]
	for _, c := range ParseLsClusters(out) {
		unit := "postgresql@" + c.Version + "-" + c.Cluster + ".service"
		pi := DBFact{Engine: "postgresql", Version: c.Version, Cluster: c.Cluster, Port: c.Port, Status: c.Status, Unit: unit,
			Active: e.unitActive(ctx, unit), Listen: []string{}, Managed: managed && c.Version == PostgresMajor && c.Cluster == "main"}
		for _, l := range ls {
			if l.Port == c.Port {
				pi.Listen = append(pi.Listen, l.Addr)
				pi.PublicListener = pi.PublicListener || IsPublicAddr(l.Addr)
			}
		}
		d = append(d, pi)
	}
	return d
}

// Cache refreshes the facts in the background; Get never blocks a heartbeat on a slow command.
type Cache struct {
	Env   *Env
	Store *Store
	TTL   time.Duration

	mu      sync.Mutex
	last    *Facts
	at      time.Time
	running bool
}

// Get returns the cached facts (nil until the first collection finished) and starts a refresh when stale.
func (c *Cache) Get() *Facts {
	c.mu.Lock()
	defer c.mu.Unlock()
	ttl := c.TTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	if (c.last == nil || time.Since(c.at) > ttl) && !c.running {
		c.running = true
		go c.refresh()
	}
	return c.last
}

// Invalidate forces a refresh on the next Get (after a plugin job).
func (c *Cache) Invalidate() {
	c.mu.Lock()
	c.at = time.Time{}
	c.mu.Unlock()
}

// Now collects synchronously (enrollment, inventory.collect) and updates the cache.
func (c *Cache) Now(ctx context.Context) Facts {
	f := Collect(ctx, c.Env, c.Store)
	c.mu.Lock()
	c.last, c.at = &f, time.Now()
	c.mu.Unlock()
	return f
}

func (c *Cache) refresh() {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := Collect(ctx, c.Env, c.Store)
	c.mu.Lock()
	c.last, c.at, c.running = &f, time.Now(), false
	c.mu.Unlock()
}
