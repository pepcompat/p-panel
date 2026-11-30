package plugins

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ppanel/ppanel/apps/agent/internal/facts"
	"github.com/ppanel/ppanel/apps/agent/internal/netaddr"
)

func preflightFor(t *testing.T, h *fakeHost, raw string) PreflightResult {
	t.Helper()
	r := mustReq(t, KindPreflight, raw)
	pf, _ := RunPreflight(t.Context(), h.env(), NewStore(t.TempDir()), r, true, true)
	return pf
}

func findingCodes(fs []Finding) string {
	var c []string
	for _, f := range fs {
		c = append(c, f.Code+"/"+f.Severity)
	}
	return strings.Join(c, ",")
}

func TestPreflightOK(t *testing.T) {
	h := newFakeHost()
	pf := preflightFor(t, h, `{"pluginId":"fail2ban","adapter":"fail2ban","options":{"sshJail":true,"banTime":"1h","maxRetry":"5"}}`)
	if !pf.OK || len(pf.Findings) != 0 || len(pf.Packages) != 2 || !pf.Packages[0].Trusted {
		t.Fatalf("preflight: %+v", pf)
	}
	for _, a := range h.argvs() {
		if strings.HasPrefix(a, "/usr/bin/apt-get install -q") || strings.HasPrefix(a, "/usr/bin/apt-get purge") {
			t.Fatalf("preflight must not install/purge: %s", a)
		}
	}
	if !h.ran("/usr/bin/apt-get install -s") {
		t.Fatal("preflight did not simulate the install")
	}
}

func TestPreflightUnsupportedOS(t *testing.T) {
	h := newFakeHost()
	e := h.env()
	e.OS = func() facts.OS { return facts.OS{ID: "debian", Version: "12", Arch: "arm64"} }
	r := mustReq(t, KindPreflight, `{"pluginId":"fail2ban","adapter":"fail2ban"}`)
	pf, _ := RunPreflight(t.Context(), e, NewStore(t.TempDir()), r, true, true)
	if pf.OK || findingCodes(pf.Findings) != "UNSUPPORTED_OS/blocking" {
		t.Fatalf("findings: %s", findingCodes(pf.Findings))
	}
	if len(h.argvs()) != 0 {
		t.Fatalf("nothing may run on an unsupported OS: %v", h.argvs())
	}
}

func TestPreflightBlockers(t *testing.T) {
	h := newFakeHost()
	h.listeners = "LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:((\"systemd-socket-\",pid=7,fd=3))\n"
	pf := preflightFor(t, h, `{"pluginId":"postgresql","adapter":"postgresql","versionId":"16","options":{"bind":"localhost","port":5432}}`)
	if pf.OK || !strings.Contains(findingCodes(pf.Findings), "PORT_IN_USE/blocking") {
		t.Fatalf("port: %s", findingCodes(pf.Findings))
	}
	h = newFakeHost()
	h.pkgs["podman-docker"] = PkgState{Version: "4.9.3", Status: "ii"}
	pf = preflightFor(t, h, `{"pluginId":"docker-engine","adapter":"docker-engine","versionId":"archive","options":{}}`)
	if pf.OK || !strings.Contains(findingCodes(pf.Findings), "PACKAGE_CONFLICT/blocking") {
		t.Fatalf("conflict: %s", findingCodes(pf.Findings))
	}
	// conflicts sent by the Center (manifest) are checked too (read-only)
	h = newFakeHost()
	h.pkgs["moby-tini"] = PkgState{Version: "1", Status: "ii"}
	pf = preflightFor(t, h, `{"planId":"0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b","targetId":"0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c","action":"install","pluginId":"docker-engine","adapter":"docker-engine","versionId":"archive","options":{},"ports":[],"conflicts":{"packages":["moby-tini"]},"services":["docker.service"],"minFreeBytes":1073741824}`)
	if !strings.Contains(findingCodes(pf.Findings), "PACKAGE_CONFLICT") {
		t.Fatalf("manifest conflict: %s", findingCodes(pf.Findings))
	}
	h = newFakeHost()
	h.origin["fail2ban"] = "https://ppa.launchpadcontent.net/evil/ppa/ubuntu noble/main arm64"
	pf = preflightFor(t, h, `{"pluginId":"fail2ban","adapter":"fail2ban"}`)
	if pf.OK || !strings.Contains(findingCodes(pf.Findings), "UNTRUSTED_SOURCE/blocking") {
		t.Fatalf("ppa: %s", findingCodes(pf.Findings))
	}
	h = newFakeHost()
	h.simOrigin["python3-pyinotify"] = "LP-PPA-evil:24.04/noble"
	pf = preflightFor(t, h, `{"pluginId":"fail2ban","adapter":"fail2ban"}`)
	if pf.OK || !strings.Contains(findingCodes(pf.Findings), "UNTRUSTED_SOURCE/blocking") {
		t.Fatalf("dependency from ppa: %s", findingCodes(pf.Findings))
	}
	h = newFakeHost()
	delete(h.candidate, "fail2ban")
	pf = preflightFor(t, h, `{"pluginId":"fail2ban","adapter":"fail2ban"}`)
	if pf.OK || !strings.Contains(findingCodes(pf.Findings), "UNTRUSTED_SOURCE") {
		t.Fatalf("no candidate: %s", findingCodes(pf.Findings))
	}
	h = newFakeHost()
	h.pkgs["fail2ban"] = PkgState{Version: "1.0.2-3ubuntu0.1", Status: "ii"}
	pf = preflightFor(t, h, `{"pluginId":"fail2ban","adapter":"fail2ban"}`)
	if pf.OK || !strings.Contains(findingCodes(pf.Findings), "ALREADY_INSTALLED/blocking") {
		t.Fatalf("already: %s", findingCodes(pf.Findings))
	}
	h = newFakeHost()
	e := h.env()
	e.FreeBytes = func(p string) (uint64, error) {
		if p == "/var" {
			return 200 << 20, nil
		}
		return 50 << 30, nil
	}
	r := mustReq(t, KindPreflight, `{"pluginId":"fail2ban","adapter":"fail2ban"}`)
	pf, _ = RunPreflight(t.Context(), e, NewStore(t.TempDir()), r, true, true)
	if pf.OK || !strings.Contains(findingCodes(pf.Findings), "DISK_LOW/blocking") {
		t.Fatalf("disk: %s", findingCodes(pf.Findings))
	}
	h = newFakeHost()
	h.units["fail2ban.service"] = true // a unit exists that no package owns
	pf = preflightFor(t, h, `{"pluginId":"fail2ban","adapter":"fail2ban"}`)
	if !pf.OK || findingCodes(pf.Findings) != "SERVICE_EXISTS/warning" {
		t.Fatalf("service exists is a warning: %s", findingCodes(pf.Findings))
	}
	h = newFakeHost()
	pf = preflightFor(t, h, `{"pluginId":"fail2ban","adapter":"fail2ban","dependsOn":["docker-engine"]}`)
	if pf.OK || !strings.Contains(findingCodes(pf.Findings), "DEPENDENCY_MISSING/blocking") {
		t.Fatalf("dependency: %s", findingCodes(pf.Findings))
	}
	h = newFakeHost()
	h.simOrigin["fail2ban"] = "Ubuntu:24.04/noble-updates"
	pf = preflightFor(t, h, `{"pluginId":"fail2ban","adapter":"fail2ban"}`)
	if !pf.OK {
		t.Fatalf("baseline after blockers: %s", findingCodes(pf.Findings))
	}
}

func installFlow(t *testing.T, h *fakeHost, hooks Hooks, raw string) (*Result, *Store) {
	t.Helper()
	st := NewStore(t.TempDir())
	e := h.env()
	e.Root = t.TempDir()
	f := &Flow{Env: e, Store: st, Hooks: hooks}
	return f.Run(t.Context(), KindInstall, mustReq(t, KindInstall, raw)), st
}

const f2bInstall = `{"operationId":"` + opID + `","pluginId":"fail2ban","adapter":"fail2ban","versionId":"archive","options":{"sshJail":true,"banTime":"1h","maxRetry":"5"}}`

func TestInstallSuccess(t *testing.T) {
	h := newFakeHost()
	r, st := installFlow(t, h, Hooks{}, f2bInstall)
	if r.Status != StatusInstalled || !r.Verify.OK {
		t.Fatalf("result: %+v", r)
	}
	if strings.Join(r.PackagesInstalled, ",") != "fail2ban,python3-pyinotify,python3-systemd,whois" {
		t.Fatalf("packagesInstalled: %v", r.PackagesInstalled)
	}
	in, ok := st.Find("fail2ban", "")
	if !ok || in.OperationID != opID || len(in.Files) != 1 {
		t.Fatalf("state: %+v", in)
	}
	if h.ran("/usr/bin/apt-get purge") {
		t.Fatal("nothing may be purged on success")
	}
	// every apt-get call is noninteractive and puts -- before the package names
	for _, c := range h.calls {
		if strings.HasSuffix(c.Binary, "apt-get") {
			if strings.Join(c.Env, " ") != strings.Join(AptEnv, " ") {
				t.Fatalf("apt env: %v", c.Env)
			}
			if c.Args[0] != "update" && afterDashDash(c.Args) == nil {
				t.Fatalf("apt-get without --: %v", c.Args)
			}
		}
	}
}

func TestInstallVerifyFailureRollsBackOnlyNewPackages(t *testing.T) {
	h := newFakeHost()
	h.pkgs["whois"] = PkgState{Version: "5.5.22", Status: "ii"} // installed before: must survive
	pre := len(h.pkgs)
	r, st := installFlow(t, h, Hooks{ForceVerifyFailure: true}, f2bInstall)
	if r.Status != StatusRolledBack || r.DpkgRestored == nil || !*r.DpkgRestored || r.Error == nil || r.Error.Code != CodeVerifyFailed {
		t.Fatalf("result: %+v", r)
	}
	if strings.Join(r.PackagesRemoved, ",") != "fail2ban,python3-pyinotify,python3-systemd" {
		t.Fatalf("purged: %v (whois was there before)", r.PackagesRemoved)
	}
	if !h.pkgs["whois"].Installed() || len(h.pkgs) != pre {
		t.Fatalf("dpkg state not restored: %v", h.pkgs)
	}
	if len(r.Recovery) == 0 || !strings.Contains(strings.Join(r.Recovery, " "), "lab_forced_failure") {
		t.Fatalf("recovery text: %v", r.Recovery)
	}
	if _, ok := st.Find("fail2ban", ""); ok {
		t.Fatal("rolled-back install recorded")
	}
	// the purge was simulated first
	if !h.ran("/usr/bin/apt-get purge -s") {
		t.Fatal("purge not simulated")
	}
}

func TestInstallRealVerifyFailure(t *testing.T) {
	h := newFakeHost()
	h.failVerifyCmd["fail2ban-client"] = true
	r, _ := installFlow(t, h, Hooks{}, f2bInstall)
	if r.Status != StatusRolledBack || r.Verify.OK {
		t.Fatalf("result: %+v", r)
	}
}

func TestRollbackFailureNeedsManualRecovery(t *testing.T) {
	h := newFakeHost()
	h.failPurge = true
	r, _ := installFlow(t, h, Hooks{ForceVerifyFailure: true}, f2bInstall)
	if r.Status != StatusManualRecovery || r.Error.Code != CodeManualRecovery {
		t.Fatalf("result: %+v", r)
	}
	all := strings.Join(r.Recovery, "\n")
	for _, want := range []string{"dpkg --configure -a", "apt-get -f install", "apt-get purge -y -- fail2ban python3-pyinotify python3-systemd whois", "systemctl stop -- fail2ban.service"} {
		if !strings.Contains(all, want) {
			t.Fatalf("recovery lacks %q:\n%s", want, all)
		}
	}
}

func TestRollbackRefusesCollateralPurge(t *testing.T) {
	h := newFakeHost()
	h.purgeExtra = []string{"someones-app"}
	r, _ := installFlow(t, h, Hooks{ForceVerifyFailure: true}, f2bInstall)
	if r.Status != StatusManualRecovery {
		t.Fatalf("a purge that would remove other packages must not run: %+v", r)
	}
	for _, a := range h.argvs() {
		if strings.HasPrefix(a, "/usr/bin/apt-get purge -q") {
			t.Fatalf("purge executed: %s", a)
		}
	}
}

func TestInstallAptFailureRollsBack(t *testing.T) {
	h := newFakeHost()
	h.failInstall = true
	r, _ := installFlow(t, h, Hooks{}, f2bInstall)
	if r.Status != StatusRolledBack || r.Error.Code != CodeInstallFailed {
		t.Fatalf("result: %+v", r)
	}
}

func TestInstallPreflightBlocked(t *testing.T) {
	h := newFakeHost()
	h.pkgs["sshguard"] = PkgState{Version: "2", Status: "ii"}
	r, _ := installFlow(t, h, Hooks{}, f2bInstall)
	if r.Status != StatusFailed || r.Error.Code != CodePreflightFailed || h.ran("/usr/bin/apt-get install -q") {
		t.Fatalf("result: %+v", r)
	}
}

func TestPostgresTemplatesAndListenerCheck(t *testing.T) {
	h := newFakeHost()
	e := h.env()
	a := mustAdapter(t, "postgresql")
	files, err := a.files(e, Options{Bind: "private", Port: 5433})
	if err != nil || !strings.Contains(files[0].Content, "listen_addresses = '10.110.0.5'\nport = 5433\n") {
		t.Fatalf("private render (docker0 must be skipped): %v %+v", err, files)
	}
	files, _ = a.files(e, Options{Bind: "localhost", Port: 5432})
	if !strings.Contains(files[0].Content, "listen_addresses = 'localhost'") || strings.Contains(files[0].Content, "*") {
		t.Fatalf("localhost render: %s", files[0].Content)
	}
	e.Addresses = func() []netaddr.Address { return nil }
	if _, err := a.files(e, Options{Bind: "private", Port: 5432}); codeOf(err) != CodeInvalidOption {
		t.Fatalf("no private IPv4 must refuse: %v", err)
	}
	check := func(listeners string) bool {
		h.listeners = listeners
		for _, c := range a.verify(t.Context(), h.env(), Options{Bind: "localhost", Port: 5432}, "16") {
			if c.Name == "no_public_listener" {
				return c.OK
			}
		}
		t.Fatal("no listener check")
		return false
	}
	if !check("LISTEN 0 200 127.0.0.1:5432 0.0.0.0:*\nLISTEN 0 200 [::1]:5432 [::]:*\n") {
		t.Fatal("loopback listeners must pass")
	}
	if check("LISTEN 0 200 127.0.0.1:5432 0.0.0.0:*\nLISTEN 0 200 0.0.0.0:5432 0.0.0.0:*\n") {
		t.Fatal("0.0.0.0 must fail")
	}
	if check("LISTEN 0 200 [::]:5432 [::]:*\n") || check("LISTEN 0 200 203.0.113.9:5432 0.0.0.0:*\n") || check("") {
		t.Fatal(":: / public / no listener must fail")
	}
}

func TestDBCreateNeverLeaksPassword(t *testing.T) {
	h := newFakeHost()
	h.lsclusters = "16 main 5432 online postgres /var/lib/postgresql/16/main log\n"
	h.active[PostgresUnit] = true
	h.listeners = "LISTEN 0 200 127.0.0.1:5432 0.0.0.0:*\n"
	h.psqlOut = []string{
		"D|postgres|postgres|\n",
		"",
		"D|postgres|postgres|\nD|shop|shop_app|ppanel:managed\nR|shop_app|true|false|false|false|ppanel:managed\n",
	}
	pw := "Zx9_super-secret-password-0123456789ABCDEF"
	p, err := DecodeDBParams(KindDBCreate, []byte(`{"operationId":"`+opID+`","instanceId":"`+opID+`","database":"shop","role":"shop_app","password":"`+pw+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	r := RunDB(t.Context(), h.env(), KindDBCreate, p)
	if r.Status != "created" || r.Owner != "shop_app" {
		t.Fatalf("result: %+v", r)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), pw) {
		t.Fatal("password in result")
	}
	sawScram := false
	for _, c := range h.calls {
		if strings.Contains(strings.Join(c.Args, " "), pw) || strings.Contains(strings.Join(c.Env, " "), pw) {
			t.Fatalf("password in argv/env: %v", c.Args)
		}
		if strings.Contains(string(c.Stdin), pw) {
			t.Fatal("plaintext password on stdin (only the SCRAM verifier may go there)")
		}
		if strings.Contains(string(c.Stdin), "SCRAM-SHA-256$4096:") {
			sawScram = true
			if !strings.Contains(string(c.Stdin), "NOSUPERUSER NOCREATEDB NOCREATEROLE") || strings.Contains(string(c.Stdin), " SUPERUSER ") {
				t.Fatalf("role attributes: %s", c.Stdin)
			}
		}
	}
	if !sawScram {
		t.Fatal("no CREATE ROLE with a verifier was sent")
	}
}

func TestDBDropRefusesUnmanaged(t *testing.T) {
	h := newFakeHost()
	h.lsclusters = "16 main 5432 online postgres /x log\n"
	h.psqlOut = []string{"D|legacy|legacy_owner|\nR|legacy_owner|true|false|false|false|\n"}
	p, _ := DecodeDBParams(KindDBDrop, []byte(`{"database":"legacy","role":"legacy_owner","dropRole":true}`))
	r := RunDB(t.Context(), h.env(), KindDBDrop, p)
	if r.Status != "failed" || r.Error.Code != CodeDBNotManaged {
		t.Fatalf("result: %+v", r)
	}
	for _, c := range h.calls {
		if strings.Contains(string(c.Stdin), "DROP") {
			t.Fatal("DROP sent for an unmanaged database")
		}
	}
	h2 := newFakeHost()
	h2.lsclusters = "16 main 5432 online postgres /x log\n"
	h2.psqlOut = []string{"R|admin|true|true|true|true|\n"}
	p, _ = DecodeDBParams(KindDBRotate, []byte(`{"role":"admin","password":"Zx9_super-secret-password-0123456789ABCDEF"}`))
	if r := RunDB(t.Context(), h2.env(), KindDBRotate, p); r.Error == nil || r.Error.Code != CodeDBNotManaged {
		t.Fatalf("rotate of an unmanaged role: %+v", r)
	}
}

func TestScramVerifierVector(t *testing.T) {
	// RFC 7677 example credentials; independently computed with Python hashlib.pbkdf2_hmac
	salt := []byte{0x5b, 0x6d, 0x99, 0x68, 0x9d, 0x12, 0x35, 0x8e, 0xec, 0xa0, 0x4b, 0x14, 0x12, 0x36, 0xfa, 0x81}
	got, err := ScramVerifier("pencil", salt, 4096)
	want := "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU="
	if err != nil || got != want {
		t.Fatalf("verifier\n got %s\nwant %s", got, want)
	}
}

func TestStripStatementEcho(t *testing.T) {
	s := stripStatementEcho("psql:<stdin>:3: ERROR:  syntax error at or near \"x\"\nLINE 1: ALTER ROLE \"a\" PASSWORD 'SCRAM-SHA-256$4096:abc'\n        ^\n")
	if strings.Contains(s, "SCRAM") || strings.Contains(s, "LINE") || !strings.Contains(s, "syntax error") {
		t.Fatalf("stripped: %q", s)
	}
}

func TestPreflightForActions(t *testing.T) {
	h := newFakeHost()
	h.pkgs["fail2ban"] = PkgState{Version: "1.0.2", Status: "ii"}
	st := NewStore(t.TempDir())
	for action, want := range map[string]string{"install": "ALREADY_INSTALLED/blocking", "restart": "", "verify": "", "uninstall": ""} {
		r := mustReq(t, KindPreflight, `{"action":"`+action+`","pluginId":"fail2ban","adapter":"fail2ban"}`)
		pf := PreflightFor(t.Context(), h.env(), st, r)
		if got := findingCodes(pf.Findings); got != want {
			t.Errorf("%s: %q want %q", action, got, want)
		}
	}
	h2 := newFakeHost()
	r := mustReq(t, KindPreflight, `{"action":"restart","pluginId":"fail2ban","adapter":"fail2ban"}`)
	if pf := PreflightFor(t.Context(), h2.env(), st, r); pf.OK || findingCodes(pf.Findings) != "PLUGIN_NOT_INSTALLED/blocking" {
		t.Fatalf("restart of a missing plugin: %s", findingCodes(pf.Findings))
	}
}
