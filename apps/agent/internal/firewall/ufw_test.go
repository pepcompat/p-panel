package firewall

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// TestNormalizeUFWLabFiles: user.rules / user6.rules captured on lab-node-f2 (ufw 0.36.2) with three
// tagged rules (one v6-only, one out+interface) and two untagged operator rules.
func TestNormalizeUFWLabFiles(t *testing.T) {
	v4, err := os.ReadFile("testdata/ufw-user.rules")
	if err != nil {
		t.Fatal(err)
	}
	v6, err := os.ReadFile("testdata/ufw-user6.rules")
	if err != nil {
		t.Fatal(err)
	}
	st, ext := normalizeUFW(v4, v6)
	if !st.Present || len(st.Unrecognized) != 0 || len(st.Rules) != 3 {
		b, _ := json.Marshal(st)
		t.Fatalf("%s", b)
	}
	byID := map[string]Rule{}
	for _, r := range st.Rules {
		byID[r.ID] = r
	}
	if r := byID["web"]; r.Ports != "8000-8100,9000" || r.Sources[0].Value != "10.9.0.0/16" || r.Protocol != "tcp" || r.Direction != "in" {
		t.Fatalf("web %+v", r)
	}
	if r := byID["dns"]; r.Direction != "out" || r.Interface != "eth0" || r.Action != "deny" || r.Destinations[0].Value != "1.2.3.4/32" || r.Ports != "53" {
		t.Fatalf("dns %+v", r)
	}
	if r := byID["v6"]; r.Sources[0].Value != "2001:db8::/32" || r.Protocol != "any" {
		t.Fatalf("v6 %+v", r)
	}
	// external: 443 (v4+v6) and the operator's 22 (v4+v6) — numbered like `ufw status numbered`
	if len(ext) != 4 || ext[0].Number != 1 || ext[1].Number != 4 || ext[2].Number != 5 || ext[3].Number != 7 {
		b, _ := json.Marshal(ext)
		t.Fatalf("%s", b)
	}
	if ext[1].Normalized == nil || ext[1].Normalized.Ports != "22" || !strings.Contains(ext[1].Rule, "comment=") {
		t.Fatalf("%+v", ext[1])
	}
}

func TestRenderUFW(t *testing.T) {
	p := goldenParams(t)
	// UFW: no icmp, no non-accept defaults
	if _, err := RenderUFW(p.Rules, p.Defaults); code(err) != CodeCapabilityUnsupport {
		t.Fatal(err)
	}
	var rules []Rule
	for _, r := range p.Rules {
		if r.Protocol != "icmp" {
			rules = append(rules, r)
		}
	}
	cmds, err := RenderUFW(rules, Defaults{Inbound: "accept", Outbound: "accept"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, c := range cmds {
		lines = append(lines, strings.Join(c, " "))
	}
	golden(t, "golden-ufw.txt", []byte(strings.Join(lines, "\n")+"\n"))
	sha8 := VersionSha8(rules)
	// prepend order is reversed: the LAST command inserts the FIRST rule
	if !strings.Contains(lines[len(lines)-1], "comment ppanel:ssh-center:"+sha8) {
		t.Fatal(lines[len(lines)-1])
	}
	// > 15 multiport slots are split
	many := Rule{ID: "many", Direction: "in", Action: "allow", Protocol: "tcp", Ports: "1-2,4-5,7-8,10-11,13-14,16-17,19-20,22-23,25-26,28-29",
		Sources: anyList, Destinations: anyList}
	cmds, err = RenderUFW([]Rule{many}, Defaults{"accept", "accept"})
	if err != nil || len(cmds) != 2 {
		t.Fatalf("%v %v", cmds, err)
	}
}

func TestTaggedNumbers(t *testing.T) {
	status := `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 443/tcp                    ALLOW IN    Anywhere
[ 2] 1.2.3.4 53/udp             DENY OUT    Anywhere on eth0           (out) # ppanel:dns:abcd1234
[ 3] 8000:8100,9000/tcp         ALLOW IN    10.9.0.0/16                # ppanel:web:abcd1234
[ 4] 22/tcp                     ALLOW IN    Anywhere                   # lab-operator-ssh
[ 5] 443/tcp (v6)               ALLOW IN    Anywhere (v6)
[ 6] Anywhere (v6)              ALLOW IN    2001:db8::/32              # ppanel:v6:abcd1234
[ 7] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # not ppanel: just text
`
	got := taggedNumbers([]byte(status))
	if len(got) != 3 || got[0] != 6 || got[1] != 3 || got[2] != 2 {
		t.Fatal(got)
	}
}

func ufwParams(t *testing.T, id, rules string) ApplyParams {
	t.Helper()
	raw := `{"applyId":"` + id + `","backend":"ufw","defaults":{"inbound":"accept","outbound":"accept"},"rollbackAfterSec":30,` +
		`"center":{"probeUrl":"https://center:4443"},"rules":` + rules + `}`
	p, err := DecodeApply(json.RawMessage(raw), false)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestUFWApplyPreservesForeignRules: untagged rules (the operator's SSH rule and another one) survive
// apply, re-apply and the watchdog restore; only `ppanel:` rules are replaced.
func TestUFWApplyPreservesForeignRules(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.f.ufwActive = true
	h.f.tuples = []fakeTuple{
		{false, "allow", "tcp", "22", "0.0.0.0/0", "0.0.0.0/0", "in", "lab-operator-ssh"},
		{true, "allow", "tcp", "22", "::/0", "::/0", "in", "lab-operator-ssh"},
		{false, "allow", "tcp", "8080", "0.0.0.0/0", "10.0.0.0/8", "in", ""},
	}
	h.f.writeUFWFiles()
	foreign := func() []string {
		var out []string
		for _, t := range h.f.ordered() {
			if !strings.HasPrefix(t.cmt, "ppanel:") {
				out = append(out, t.dport+"/"+t.src+"/"+t.cmt)
			}
		}
		return out
	}
	before := strings.Join(foreign(), ";")
	ins, err := h.m.Inspect(ctx, "")
	if err != nil || ins.Backend == nil || *ins.Backend != "ufw" || len(ins.External.UFW) != 3 || ins.Ppanel.Present {
		b, _ := json.Marshal(ins)
		t.Fatalf("%s %v", b, err)
	}
	res, err := h.m.Apply(ctx, ufwParams(t, "u1", `[{"id":"ssh","direction":"in","action":"allow","protocol":"tcp","ports":"22","sources":[{"kind":"cidr","value":"172.20.0.1"}]},
		{"id":"web","direction":"in","action":"allow","protocol":"tcp","ports":"80,443"}]`))
	if err != nil || res.Status != statusPendingConfirm || res.Backend != "ufw" {
		t.Fatal(res, err)
	}
	if got := strings.Join(foreign(), ";"); got != before {
		t.Fatalf("foreign rules changed: %s -> %s", before, got)
	}
	ord := h.f.ordered()
	if ord[0].cmt == "" || !strings.HasPrefix(ord[0].cmt, "ppanel:ssh:") || ord[0].src != "172.20.0.1/32" {
		t.Fatalf("pPanel rules not first in order: %+v", ord[0])
	}
	st, _, _, _ := h.m.ppanelState(ctx, "ufw")
	if st.Sha256 != res.AppliedSha256 || len(st.Rules) != 2 || st.Rules[0].ID != "ssh" || st.Rules[1].Ports != "80,443" {
		t.Fatalf("%+v", st)
	}
	if _, err := h.m.Confirm(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	// second version: old tagged rules deleted, new ones prepended, foreign untouched
	if _, err := h.m.Apply(ctx, ufwParams(t, "u2", `[{"id":"web","direction":"in","action":"allow","protocol":"tcp","ports":"443"}]`)); err != nil {
		t.Fatal(err)
	}
	tagged := 0
	for _, tp := range h.f.ordered() {
		if strings.HasPrefix(tp.cmt, "ppanel:") {
			tagged++
			if !strings.HasPrefix(tp.cmt, "ppanel:web:") || tp.dport != "443" {
				t.Fatalf("stale tagged rule %+v", tp)
			}
		}
	}
	if tagged != 2 || strings.Join(foreign(), ";") != before {
		t.Fatalf("tagged=%d foreign=%v", tagged, foreign())
	}
	// no confirm → watchdog restores the files of u2's snapshot (= state after u1)
	h.shift.Store(int64(31 * time.Second))
	o := h.waitOutcome("u2", 5*time.Second)
	if o.Status != statusRolledBack || o.Verified == nil || !*o.Verified {
		t.Fatalf("%+v", o)
	}
	st2, _, _, _ := h.m.ppanelState(ctx, "ufw")
	if st2.Sha256 != st.Sha256 || strings.Join(foreign(), ";") != before {
		t.Fatalf("ufw not restored: %+v", st2)
	}
	if h.f.ufwCalls[len(h.f.ufwCalls)-2] != "reload" && h.f.ufwCalls[len(h.f.ufwCalls)-1] != "reload" {
		t.Fatalf("no ufw reload after restore: %v", h.f.ufwCalls[len(h.f.ufwCalls)-3:])
	}
}

func TestUFWInactiveIsUnavailable(t *testing.T) {
	h := newHarness(t)
	h.f.ufwActive = false
	_, err := h.m.Apply(context.Background(), ufwParams(t, "u9", `[]`))
	if jcode(err) != CodeBackendUnavailable {
		t.Fatal(err)
	}
}

func TestUFWFailureMidApplyRestores(t *testing.T) {
	h := newHarness(t)
	h.f.ufwActive = true
	h.f.tuples = []fakeTuple{{false, "allow", "tcp", "22", "0.0.0.0/0", "0.0.0.0/0", "in", "lab-operator-ssh"}}
	h.f.writeUFWFiles()
	h.f.failUFW = "ppanel:b:"
	_, err := h.m.Apply(context.Background(), ufwParams(t, "u3", `[{"id":"a","direction":"in","action":"allow","protocol":"tcp","ports":"80"},{"id":"b","direction":"in","action":"allow","protocol":"tcp","ports":"81"}]`))
	if jcode(err) != CodeApplyFailed {
		t.Fatal(err)
	}
	if len(h.f.tuples) != 1 || h.f.tuples[0].cmt != "lab-operator-ssh" {
		t.Fatalf("not restored: %+v", h.f.tuples)
	}
}

// TestUFWSkippedRuleIsConflict: ufw "Skipping inserting existing rule" (a foreign rule with the same
// tuple) fails the apply with FIREWALL_UFW_CONFLICT and restores.
func TestUFWSkippedRuleIsConflict(t *testing.T) {
	h := newHarness(t)
	h.f.ufwActive = true
	h.f.skipOn = "port 22"
	_, err := h.m.Apply(context.Background(), ufwParams(t, "u4", `[{"id":"a","direction":"in","action":"deny","protocol":"tcp","ports":"22"}]`))
	if jcode(err) != CodeUFWConflict {
		t.Fatal(err)
	}
	if len(h.f.tuples) != 0 {
		t.Fatalf("%+v", h.f.tuples)
	}
}
