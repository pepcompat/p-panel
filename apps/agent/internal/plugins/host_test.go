package plugins

import (
	"strings"
	"testing"
)

func TestParseDpkgAndRollbackSet(t *testing.T) {
	pre := ParseDpkg("libc6\t2.39-0ubuntu8\tii \nfail2ban\t1.0.2-3\trc \nwhois\t5.5\tii \ncurl\t8.5\tii \n")
	post := ParseDpkg("libc6\t2.39-0ubuntu8.3\tii \nfail2ban\t1.0.2-3ubuntu0.1\tii \nwhois\t5.5\tii \ncurl\t8.5\tii \npython3-pyinotify\t0.9\tii \nhalf\t1\tiU \n")
	newly := NewlyInstalled(pre, post)
	if strings.Join(newly, ",") != "fail2ban,python3-pyinotify" {
		t.Fatalf("rollback set: %v (rc -> ii counts as new; pre-installed whois/curl never; half-installed iU not ii)", newly)
	}
	if up := Upgraded(pre, post); len(up) != 1 || !strings.HasPrefix(up[0], "libc6 ") {
		t.Fatalf("upgraded: %v", up)
	}
	after := ParseDpkg("libc6\t2.39-0ubuntu8.3\tii \nfail2ban\t1.0.2-3ubuntu0.1\trc \nwhois\t5.5\tii \ncurl\t8.5\tii \n")
	if probs := RestoredProblems(pre, after, newly); len(probs) != 0 {
		t.Fatalf("clean rollback reported problems: %v", probs)
	}
	broken := ParseDpkg("libc6\t2.39\tii \nfail2ban\t1.0.2\tii \ncurl\t8.5\tii \n")
	probs := RestoredProblems(pre, broken, newly)
	if len(probs) != 2 { // whois vanished + fail2ban still installed
		t.Fatalf("problems: %v", probs)
	}
}

func TestAptArgv(t *testing.T) {
	a := strings.Join(InstallArgs([]string{"fail2ban", "python3-systemd"}), " ")
	if a != "install -q -y -o DPkg::Lock::Timeout=300 --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -- fail2ban python3-systemd" {
		t.Fatalf("install argv: %s", a)
	}
	if p := strings.Join(PurgeArgs([]string{"x"}), " "); p != "purge -q -y -o DPkg::Lock::Timeout=300 -- x" {
		t.Fatalf("purge argv: %s", p)
	}
	if u := UpgradeArgs([]string{"x"}); u[len(u)-2] != "--" {
		t.Fatalf("upgrade argv: %v", u)
	}
	if strings.Join(AptEnv, " ") != "DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1" {
		t.Fatalf("apt env: %v", AptEnv)
	}
}

const policyOut = `fail2ban:
  Installed: (none)
  Candidate: 1.0.2-3ubuntu0.1
  Version table:
     1.0.2-3ubuntu0.1 500
        500 http://ports.ubuntu.com/ubuntu-ports noble-updates/universe arm64 Packages
     1.0.2-3 500
        500 http://ports.ubuntu.com/ubuntu-ports noble/universe arm64 Packages
docker.io:
  Installed: 26.1.3-0ubuntu1
  Candidate: 27.0.0-evil1
  Version table:
     27.0.0-evil1 500
        500 https://ppa.launchpadcontent.net/evil/ppa/ubuntu noble/main arm64 Packages
 *** 26.1.3-0ubuntu1 100
        100 /var/lib/dpkg/status
nothing:
  Installed: (none)
  Candidate: (none)
  Version table:
`

func TestParsePolicyAndTrust(t *testing.T) {
	p := ParsePolicy(policyOut)
	rel := ParseReleases(ubuntuRel)
	f := p["fail2ban"]
	if f.Candidate != "1.0.2-3ubuntu0.1" || len(f.Origins) != 1 || !TrustedOrigin(f.Origins[0], rel) {
		t.Fatalf("fail2ban: %+v", f)
	}
	d := p["docker.io"]
	if d.Installed != "26.1.3-0ubuntu1" || d.Candidate != "27.0.0-evil1" || len(d.Origins) != 1 || TrustedOrigin(d.Origins[0], rel) {
		t.Fatalf("ppa candidate must be untrusted: %+v", d)
	}
	if p["nothing"].Candidate != "(none)" {
		t.Fatalf("no candidate: %+v", p["nothing"])
	}
	if TrustedOrigin("http://evil.example/ubuntu noble/main arm64", rel) {
		t.Fatal("unknown source trusted")
	}
}

func TestParseSSAndPublic(t *testing.T) {
	out := `LISTEN 0      200        127.0.0.1:5432      0.0.0.0:*    users:(("postgres",pid=812,fd=6))
LISTEN 0      200            [::1]:5432         [::]:*    users:(("postgres",pid=812,fd=5))
LISTEN 0      4096   127.0.0.53%lo:53        0.0.0.0:*    users:(("systemd-resolve",pid=1,fd=14))
LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=9,fd=3))
LISTEN 0      128                *:8080            *:*    users:(("systemd-socket-",pid=77,fd=3))
LISTEN 0      128             [::]:22           [::]:*
`
	ls := ParseSS(out)
	if len(ls) != 6 {
		t.Fatalf("listeners: %+v", ls)
	}
	if ls[0].Addr != "127.0.0.1" || ls[0].Port != 5432 || ls[0].Process != "postgres" || ls[1].Addr != "::1" || ls[2].Addr != "127.0.0.53" {
		t.Fatalf("parse: %+v", ls[:3])
	}
	if ls[4].Addr != "0.0.0.0" || ls[4].Process != "systemd-socket-" {
		t.Fatalf("wildcard: %+v", ls[4])
	}
	for addr, pub := range map[string]bool{"0.0.0.0": true, "::": true, "203.0.113.7": true, "127.0.0.1": false, "::1": false,
		"10.110.0.5": false, "100.64.1.1": false, "fe80::1": false, "garbage": true} {
		if IsPublicAddr(addr) != pub {
			t.Errorf("IsPublicAddr(%s) != %v", addr, pub)
		}
	}
}

func TestParseSimulation(t *testing.T) {
	out := `NOTE: This is only a simulation!
Inst python3-pyinotify (0.9.6-2ubuntu1 Ubuntu:24.04/noble [all])
Inst libc6 [2.39-0ubuntu8] (2.39-0ubuntu8.3 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst evil (1.0 LP-PPA-evil:24.04/noble [arm64])
Remv podman-docker [4.9.3]
Conf python3-pyinotify (0.9.6-2ubuntu1 Ubuntu:24.04/noble [all])
`
	inst, remv := ParseSimulation(out)
	if len(inst) != 3 || inst[1][0] != "libc6" || inst[1][1] != "Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security" {
		t.Fatalf("inst: %+v", inst)
	}
	if !SimOriginTrusted(inst[0][1]) || !SimOriginTrusted(inst[1][1]) || SimOriginTrusted(inst[2][1]) || SimOriginTrusted("") {
		t.Fatal("simulation origin trust")
	}
	if len(remv) != 1 || remv[0] != "podman-docker" {
		t.Fatalf("remv: %v", remv)
	}
}

func TestFail2banStatusParse(t *testing.T) {
	if !jailListed("Status\n|- Number of jail:\t2\n`- Jail list:\trecidive, sshd\n", "sshd") {
		t.Fatal("sshd jail not found")
	}
	if jailListed("Status\n`- Jail list:\tsshd-ddos\n", "sshd") {
		t.Fatal("prefix match")
	}
}

func TestUpstreamVersion(t *testing.T) {
	for in, want := range map[string]string{"18.19.1+dfsg-6ubuntu5": "18.19.1", "1:2.3.4-1": "2.3.4", "22.11.0": "22.11.0", "1.0~rc1-2": "1.0"} {
		if got := UpstreamVersion(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}

func TestParseLsClusters(t *testing.T) {
	cs := ParseLsClusters("16  main    5432 online postgres /var/lib/postgresql/16/main /var/log/postgresql/postgresql-16-main.log\n")
	if len(cs) != 1 || cs[0].Port != 5432 || cs[0].Status != "online" || cs[0].Version != "16" {
		t.Fatalf("%+v", cs)
	}
}

func TestArgvNeverCarriesNewlines(t *testing.T) {
	for _, a := range append(append(append([]string{}, DpkgQueryArgs...), SSArgs...), psqlArgs(5432)...) {
		if strings.ContainsAny(a, "\n\r\x00") {
			t.Fatalf("argv element %q has a control character (execx refuses it)", a)
		}
	}
}
