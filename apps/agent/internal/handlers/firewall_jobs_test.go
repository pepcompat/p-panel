package handlers

import (
	"testing"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/firewall"
	"github.com/ppanel/ppanel/apps/agent/internal/host"
	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
	"github.com/ppanel/ppanel/apps/agent/internal/metrics"
)

func fwApply(mut func(map[string]any)) map[string]any {
	p := map[string]any{
		"applyId": "ap-1", "backend": "nftables",
		"rules":    []any{map[string]any{"id": "ssh", "direction": "in", "action": "allow", "protocol": "tcp", "ports": "22"}},
		"defaults": map[string]any{"inbound": "drop", "outbound": "accept"}, "expectedPpanelSha256": nil,
		"rollbackAfterSec": 60, "center": map[string]any{"probeUrl": "https://center:4443"},
	}
	if mut != nil {
		mut(p)
	}
	return p
}

// P11: firewall.* are allowlisted typed jobs; mutating ones are mutating; params are validated and a
// disabled firewall (local config) is refused before ack.
func TestFirewallJobsRegistration(t *testing.T) {
	reg := jobs.NewRegistry()
	RegisterAll(reg, &Deps{Host: &host.Env{}, Sampler: &metrics.Sampler{}})
	for typ, mut := range map[string]bool{"firewall.inspect": false, "firewall.apply": true, "firewall.restore": true,
		"firewall.confirm": true, "firewall.rollback": true} {
		h, ok := reg.Get(typ)
		if !ok || h.Mutating() != mut {
			t.Fatalf("%s registered=%v mutating=%v", typ, ok, h != nil && h.Mutating())
		}
	}
	// disabled → FIREWALL_DISABLED before ack
	if _, _, rej := reg.Validate(grant("firewall.apply", fwApply(nil)), "s", time.Now()); rej == nil || rej.Code != firewall.CodeFirewallDisabled {
		t.Fatalf("%+v", rej)
	}
	reg = jobs.NewRegistry()
	RegisterAll(reg, &Deps{Host: &host.Env{}, Sampler: &metrics.Sampler{}, Firewall: &firewall.Manager{StateDir: t.TempDir()}})
	if _, p, rej := reg.Validate(grant("firewall.apply", fwApply(nil)), "s", time.Now()); rej != nil || p == nil {
		t.Fatalf("%+v", rej)
	}
	for name, c := range map[string]struct {
		typ string
		p   map[string]any
	}{
		"raw nft text": {"firewall.apply", fwApply(func(m map[string]any) { m["ruleset"] = "flush ruleset" })},
		"comment injection": {"firewall.apply", fwApply(func(m map[string]any) {
			m["rules"] = []any{map[string]any{"id": "x", "direction": "in", "action": "allow", "protocol": "any", "comment": "\"; flush ruleset"}}
		})},
		"unresolved group": {"firewall.apply", fwApply(func(m map[string]any) {
			m["rules"] = []any{map[string]any{"id": "x", "direction": "in", "action": "allow", "protocol": "any", "sources": []any{map[string]any{"kind": "group", "groupId": "g"}}}}
		})},
		"rollback window":     {"firewall.apply", fwApply(func(m map[string]any) { m["rollbackAfterSec"] = 5 })},
		"confirm traversal":   {"firewall.confirm", map[string]any{"applyId": "../../x"}},
		"rollback extra":      {"firewall.rollback", map[string]any{"applyId": "a", "force": true}},
		"inspect bad backend": {"firewall.inspect", map[string]any{"backend": "pf"}},
	} {
		if _, _, rej := reg.Validate(grant(c.typ, c.p), "s", time.Now()); rej == nil || rej.Code != jobs.RejectedInvalidParams {
			t.Fatalf("%s: %+v", name, rej)
		}
	}
	if _, _, rej := reg.Validate(grant("firewall.restore", fwApply(func(m map[string]any) { delete(m, "backend"); delete(m, "center") })), "s", time.Now()); rej != nil {
		t.Fatalf("restore with optional fields: %+v", rej)
	}
}
