package plugins

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
	"github.com/ppanel/ppanel/apps/agent/internal/facts"
	"github.com/ppanel/ppanel/apps/agent/internal/netaddr"
)

// fakeHost simulates dpkg/apt/systemctl/ss/fail2ban/psql well enough to drive the flows. Every call is
// recorded (argv, env, stdin) so tests can assert what was executed.
type fakeHost struct {
	mu            sync.Mutex
	calls         []execx.Cmd
	pkgs          map[string]PkgState // installed packages
	candidate     map[string]string   // package -> candidate version
	origin        map[string]string   // package -> "<uri> <suite/comp> <arch>" of the candidate
	releases      string              // `apt-cache policy` package files section
	deps          map[string][]string // package -> extra packages apt pulls in
	active        map[string]bool
	units         map[string]bool // units that exist (systemctl show LoadState=loaded)
	listeners     string          // ss output
	failVerifyCmd map[string]bool
	failInstall   bool
	failPurge     bool
	purgeExtra    []string // apt-get -s purge would also remove these
	simOrigin     map[string]string
	psqlOut       []string // successive psql stdout answers
	psqlIdx       int
	lsclusters    string
}

const ubuntuRel = ` 500 http://ports.ubuntu.com/ubuntu-ports noble-updates/universe arm64 Packages
     release v=24.04,o=Ubuntu,a=noble-updates,n=noble,l=Ubuntu,c=universe,b=arm64
     origin ports.ubuntu.com
 500 http://ports.ubuntu.com/ubuntu-ports noble/main arm64 Packages
     release v=24.04,o=Ubuntu,a=noble,n=noble,l=Ubuntu,c=main,b=arm64
     origin ports.ubuntu.com
 500 https://ppa.launchpadcontent.net/evil/ppa/ubuntu noble/main arm64 Packages
     release v=24.04,o=LP-PPA-evil,a=noble,n=noble,l=Evil PPA,c=main,b=arm64
     origin ppa.launchpadcontent.net
`

func newFakeHost() *fakeHost {
	return &fakeHost{
		pkgs: map[string]PkgState{"libc6": {Version: "2.39-0ubuntu8", Status: "ii"}, "systemd": {Version: "255.4", Status: "ii"}},
		candidate: map[string]string{"fail2ban": "1.0.2-3ubuntu0.1", "python3-systemd": "235-1build4", "docker.io": "26.1.3-0ubuntu1",
			"docker-compose-v2": "2.27.1", "nodejs": "18.19.1+dfsg-6ubuntu5", "php8.3-fpm": "8.3.6-0ubuntu0.24.04.5",
			"php8.3-mbstring": "8.3.6", "postgresql-16": "16.10-0ubuntu0.24.04.1"},
		origin:        map[string]string{},
		releases:      ubuntuRel,
		deps:          map[string][]string{"fail2ban": {"python3-pyinotify", "whois"}, "postgresql-16": {"postgresql-common", "postgresql-client-16", "libpq5"}},
		active:        map[string]bool{},
		units:         map[string]bool{},
		simOrigin:     map[string]string{},
		failVerifyCmd: map[string]bool{},
	}
}

func (h *fakeHost) env() *Env {
	return &Env{Run: h, Find: func(n string) (string, bool) { return "/usr/bin/" + n, true },
		OS:        func() facts.OS { return facts.OS{ID: "ubuntu", Version: "24.04", Arch: "arm64"} },
		FreeBytes: func(string) (uint64, error) { return 50 << 30, nil },
		Addresses: func() []netaddr.Address {
			return []netaddr.Address{{Family: "ipv4", Scope: "private", Address: "10.110.0.5", Interface: "eth1"},
				{Family: "ipv4", Scope: "private", Address: "172.17.0.1", Interface: "docker0"}}
		},
		SleepFn: func(context.Context, time.Duration) {},
		Now:     func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }}
}

func (h *fakeHost) argvs() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, c := range h.calls {
		out = append(out, c.Binary+" "+strings.Join(c.Args, " "))
	}
	return out
}

func (h *fakeHost) ran(prefix string) bool {
	for _, a := range h.argvs() {
		if strings.HasPrefix(a, prefix) {
			return true
		}
	}
	return false
}

func ok(out string) (execx.Result, error) { return execx.Result{Stdout: []byte(out)}, nil }
func exit(code int, stderr string) (execx.Result, error) {
	return execx.Result{ExitCode: code, Stderr: []byte(stderr)}, nil
}

func afterDashDash(args []string) []string {
	for i, a := range args {
		if a == "--" {
			return args[i+1:]
		}
	}
	return nil
}

func (h *fakeHost) RunCmd(_ context.Context, c execx.Cmd) (execx.Result, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, c)
	name := strings.TrimPrefix(c.Binary, "/usr/bin/")
	a := c.Args
	switch name {
	case "dpkg-query":
		var b strings.Builder
		names := make([]string, 0, len(h.pkgs))
		for n := range h.pkgs {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Fprintf(&b, "%s\t%s\t%s\n", n, h.pkgs[n].Version, h.pkgs[n].Status)
		}
		return ok(b.String())
	case "apt-cache":
		if len(a) == 1 && a[0] == "policy" {
			return ok(h.releases)
		}
		var b strings.Builder
		for _, p := range afterDashDash(a) {
			inst := "(none)"
			if s, ok := h.pkgs[p]; ok && s.Installed() {
				inst = s.Version
			}
			cand, ok := h.candidate[p]
			if !ok {
				cand = "(none)"
			}
			fmt.Fprintf(&b, "%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n", p, inst, cand)
			if ok {
				o := h.origin[p]
				if o == "" {
					o = "http://ports.ubuntu.com/ubuntu-ports noble-updates/universe arm64"
				}
				fmt.Fprintf(&b, "     %s 500\n        500 %s Packages\n", cand, o)
			}
		}
		return ok(b.String())
	case "apt-get":
		pk := afterDashDash(a)
		sim := len(a) > 1 && a[1] == "-s"
		switch a[0] {
		case "update":
			return ok("")
		case "install":
			if sim {
				var b strings.Builder
				for _, p := range h.expand(pk) {
					if h.pkgs[p].Installed() {
						continue
					}
					o := h.simOrigin[p]
					if o == "" {
						o = "Ubuntu:24.04/noble-updates"
					}
					v := h.candidate[p]
					if v == "" {
						v = "1.0"
					}
					fmt.Fprintf(&b, "Inst %s (%s %s [arm64])\n", p, v, o)
				}
				return ok(b.String())
			}
			if h.failInstall {
				return exit(100, "E: Unable to fetch some archives")
			}
			for _, p := range h.expand(pk) {
				if !h.pkgs[p].Installed() {
					v := h.candidate[p]
					if v == "" {
						v = "1.0"
					}
					h.pkgs[p] = PkgState{Version: v, Status: "ii"}
				}
			}
			for _, p := range pk {
				switch p {
				case "fail2ban":
					h.units["fail2ban.service"] = true
				case "postgresql-16":
					h.units[PostgresUnit] = true
				case "docker.io":
					h.units["docker.service"] = true
				case "php8.3-fpm":
					h.units["php8.3-fpm.service"] = true
				}
			}
			return ok("")
		case "purge":
			if sim {
				var b strings.Builder
				for _, p := range append(append([]string{}, pk...), h.purgeExtra...) {
					fmt.Fprintf(&b, "Purg %s [1.0]\n", p)
				}
				return ok(b.String())
			}
			if h.failPurge {
				return exit(100, "E: Sub-process /usr/bin/dpkg returned an error code (1)")
			}
			for _, p := range pk {
				delete(h.pkgs, p)
			}
			return ok("")
		}
	case "systemctl":
		switch a[0] {
		case "is-active":
			if h.active[a[len(a)-1]] {
				return ok("active\n")
			}
			return execx.Result{ExitCode: 3, Stdout: []byte("inactive\n")}, nil
		case "is-enabled":
			if h.units[a[len(a)-1]] {
				return ok("enabled\n")
			}
			return execx.Result{ExitCode: 1, Stdout: []byte("disabled\n")}, nil
		case "show":
			u := a[len(a)-1]
			if h.units[u] {
				return ok("LoadState=loaded\nFragmentPath=/usr/lib/systemd/system/" + u + "\n")
			}
			return ok("LoadState=not-found\nFragmentPath=\n")
		case "restart", "start":
			u := a[len(a)-1]
			if h.units[u] {
				h.active[u] = true
			}
			return ok("")
		case "stop":
			h.active[a[len(a)-1]] = false
			return ok("")
		case "disable":
			h.active[a[len(a)-1]] = false
			return ok("")
		default:
			return ok("")
		}
	case "ss":
		return ok(h.listeners)
	case "fail2ban-client":
		if h.failVerifyCmd["fail2ban-client"] {
			return exit(255, "ERROR Failed to access socket path")
		}
		if a[0] == "ping" {
			return ok("Server replied: pong\n")
		}
		return ok("Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n")
	case "pg_isready":
		return ok("")
	case "pg_lsclusters":
		return ok(h.lsclusters)
	case "runuser":
		out := ""
		if h.psqlIdx < len(h.psqlOut) {
			out = h.psqlOut[h.psqlIdx]
		}
		h.psqlIdx++
		return ok(out)
	}
	return exit(127, name+": not faked")
}

func (h *fakeHost) expand(pk []string) []string {
	var out []string
	for _, p := range pk {
		out = append(out, p)
		out = append(out, h.deps[p]...)
	}
	return out
}

func mustReq(t *testing.T, kind, raw string) Request {
	t.Helper()
	r, err := DecodeParams(kind, []byte(raw))
	if err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return r
}
