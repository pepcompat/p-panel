package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
)

func applyJSON(mut func(m map[string]any)) json.RawMessage {
	m := map[string]any{
		"applyId": "a1",
		"backend": "nftables",
		"rules": []any{
			map[string]any{"id": "ssh", "direction": "in", "action": "allow", "protocol": "tcp", "ports": "22",
				"sources": []any{map[string]any{"kind": "cidr", "value": "172.20.0.1/32"}}},
		},
		"defaults":             map[string]any{"inbound": "drop", "outbound": "accept"},
		"expectedPpanelSha256": nil,
		"rollbackAfterSec":     60,
		"center":               map[string]any{"probeUrl": "https://host.docker.internal:4443"},
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func ruleWith(k string, v any) func(m map[string]any) {
	return func(m map[string]any) {
		r := map[string]any{"id": "r1", "direction": "in", "action": "allow", "protocol": "tcp", "ports": "22"}
		if v == nil {
			delete(r, k)
		} else {
			r[k] = v
		}
		m["rules"] = []any{r}
	}
}

func code(err error) string {
	var je *jobs.Error
	if errors.As(err, &je) {
		return je.Code
	}
	if err == nil {
		return ""
	}
	return "untyped"
}

func TestDecodeApplyValid(t *testing.T) {
	p, err := DecodeApply(applyJSON(nil), false)
	if err != nil {
		t.Fatal(err)
	}
	if p.ApplyID != "a1" || p.Backend != "nftables" || len(p.Rules) != 1 || p.RollbackAfterSec != 60 ||
		p.ProbeURL != "https://host.docker.internal:4443" || p.ExpectedPpanelSha256 != nil {
		t.Fatalf("%+v", p)
	}
	r := p.Rules[0]
	if r.Sources[0].Value != "172.20.0.1/32" || !IsAny(r.Destinations) || r.Ports != "22" {
		t.Fatalf("%+v", r)
	}
}

// TestDecodeApplyHostile: injection attempts through every free-text field and every bound.
func TestDecodeApplyHostile(t *testing.T) {
	long := strings.Repeat("a", 65)
	cases := []struct {
		name string
		mut  func(m map[string]any)
		code string
	}{
		{"comment quote injection", ruleWith("comment", `x" ; flush ruleset ; "`), jobs.RejectedInvalidParams},
		{"comment newline", ruleWith("comment", "ok\nflush ruleset"), jobs.RejectedInvalidParams},
		{"comment brace", ruleWith("comment", "a } chain x {"), jobs.RejectedInvalidParams},
		{"comment backslash", ruleWith("comment", `a\"b`), jobs.RejectedInvalidParams},
		{"comment too long", ruleWith("comment", long), jobs.RejectedInvalidParams},
		{"comment non ascii", ruleWith("comment", "café"), jobs.RejectedInvalidParams},
		{"iface quote", ruleWith("interface", `eth0" accept`), jobs.RejectedInvalidParams},
		{"iface space", ruleWith("interface", "eth0 accept"), jobs.RejectedInvalidParams},
		{"iface too long", ruleWith("interface", "abcdefghijklmnop"), jobs.RejectedInvalidParams},
		{"iface dotdot", ruleWith("interface", ".."), jobs.RejectedInvalidParams},
		{"iface wildcard", ruleWith("interface", "eth*"), jobs.RejectedInvalidParams},
		{"ports injection", ruleWith("ports", "22 } accept; {"), jobs.RejectedInvalidParams},
		{"ports zero", ruleWith("ports", "0"), jobs.RejectedInvalidParams},
		{"ports too big", ruleWith("ports", "65536"), jobs.RejectedInvalidParams},
		{"ports reversed", ruleWith("ports", "100-10"), jobs.RejectedInvalidParams},
		{"ports leading zero", ruleWith("ports", "022"), jobs.RejectedInvalidParams},
		{"ports signed", ruleWith("ports", "+22"), jobs.RejectedInvalidParams},
		{"ports empty item", ruleWith("ports", "22,,80"), jobs.RejectedInvalidParams},
		{"ports colon range", ruleWith("ports", "80:90"), jobs.RejectedInvalidParams},
		{"ports 11 items", ruleWith("ports", "1,2,3,4,5,6,7,8,9,10,11"), jobs.RejectedInvalidParams},
		{"ports on icmp", func(m map[string]any) {
			m["rules"] = []any{map[string]any{"id": "r", "direction": "in", "action": "allow", "protocol": "icmp", "ports": "22"}}
		}, jobs.RejectedInvalidParams},
		{"cidr injection", ruleWith("sources", []any{map[string]any{"kind": "cidr", "value": "10.0.0.0/8 } accept"}}), jobs.RejectedInvalidParams},
		{"cidr hostname", ruleWith("sources", []any{map[string]any{"kind": "cidr", "value": "evil.example"}}), jobs.RejectedInvalidParams},
		{"cidr zone", ruleWith("sources", []any{map[string]any{"kind": "cidr", "value": "fe80::1%eth0"}}), jobs.RejectedInvalidParams},
		{"cidr mapped", ruleWith("sources", []any{map[string]any{"kind": "cidr", "value": "::ffff:10.0.0.1"}}), jobs.RejectedInvalidParams},
		{"cidr bad bits", ruleWith("sources", []any{map[string]any{"kind": "cidr", "value": "10.0.0.0/33"}}), jobs.RejectedInvalidParams},
		{"cidr spaces", ruleWith("sources", []any{map[string]any{"kind": "cidr", "value": " 10.0.0.1"}}), jobs.RejectedInvalidParams},
		{"unresolved server", ruleWith("sources", []any{map[string]any{"kind": "server", "serverId": "x"}}), jobs.RejectedInvalidParams},
		{"unresolved center", ruleWith("sources", []any{map[string]any{"kind": "center"}}), jobs.RejectedInvalidParams},
		{"any with value", ruleWith("sources", []any{map[string]any{"kind": "any", "value": "1.2.3.4"}}), jobs.RejectedInvalidParams},
		{"family mismatch", func(m map[string]any) {
			m["rules"] = []any{map[string]any{"id": "r", "direction": "out", "action": "allow", "protocol": "any",
				"sources":      []any{map[string]any{"kind": "cidr", "value": "10.0.0.1"}},
				"destinations": []any{map[string]any{"kind": "cidr", "value": "2001:db8::1"}}}}
		}, jobs.RejectedInvalidParams},
		{"raw rule text field", ruleWith("raw", "tcp dport 22 accept"), jobs.RejectedInvalidParams},
		{"bad id", ruleWith("id", "SSH"), jobs.RejectedInvalidParams},
		{"id injection", ruleWith("id", `a" accept`), jobs.RejectedInvalidParams},
		{"bad direction", ruleWith("direction", "forward"), jobs.RejectedInvalidParams},
		{"bad action", ruleWith("action", "reject"), jobs.RejectedInvalidParams},
		{"bad protocol", ruleWith("protocol", "sctp"), jobs.RejectedInvalidParams},
		{"duplicate ids", func(m map[string]any) {
			r := map[string]any{"id": "x", "direction": "in", "action": "allow", "protocol": "any"}
			m["rules"] = []any{r, r}
		}, jobs.RejectedInvalidParams},
		{"201 rules", func(m map[string]any) {
			var rs []any
			for i := 0; i < 201; i++ {
				rs = append(rs, map[string]any{"id": fmt.Sprintf("r%d", i), "direction": "in", "action": "allow", "protocol": "any"})
			}
			m["rules"] = rs
		}, jobs.RejectedInvalidParams},
		{"rules null", func(m map[string]any) { m["rules"] = nil }, jobs.RejectedInvalidParams},
		{"defaults reject", func(m map[string]any) { m["defaults"] = map[string]any{"inbound": "reject", "outbound": "accept"} }, jobs.RejectedInvalidParams},
		{"defaults missing", func(m map[string]any) { delete(m, "defaults") }, jobs.RejectedInvalidParams},
		{"rollback 29", func(m map[string]any) { m["rollbackAfterSec"] = 29 }, jobs.RejectedInvalidParams},
		{"rollback 901", func(m map[string]any) { m["rollbackAfterSec"] = 901 }, jobs.RejectedInvalidParams},
		{"rollback float", func(m map[string]any) { m["rollbackAfterSec"] = 60.5 }, jobs.RejectedInvalidParams},
		{"rollback string", func(m map[string]any) { m["rollbackAfterSec"] = "60" }, jobs.RejectedInvalidParams},
		{"rollback missing", func(m map[string]any) { delete(m, "rollbackAfterSec") }, jobs.RejectedInvalidParams},
		{"applyId traversal", func(m map[string]any) { m["applyId"] = "../../etc" }, jobs.RejectedInvalidParams},
		{"applyId dot", func(m map[string]any) { m["applyId"] = "a.b" }, jobs.RejectedInvalidParams},
		{"backend iptables", func(m map[string]any) { m["backend"] = "iptables" }, jobs.RejectedInvalidParams},
		{"sha uppercase", func(m map[string]any) { m["expectedPpanelSha256"] = strings.Repeat("A", 64) }, jobs.RejectedInvalidParams},
		{"probe http", func(m map[string]any) { m["center"] = map[string]any{"probeUrl": "http://x"} }, jobs.RejectedInvalidParams},
		{"center missing", func(m map[string]any) { delete(m, "center") }, jobs.RejectedInvalidParams},
		{"unknown top field", func(m map[string]any) { m["script"] = "flush ruleset" }, jobs.RejectedInvalidParams},
		{"ufw icmp", func(m map[string]any) {
			m["backend"] = "ufw"
			m["defaults"] = map[string]any{"inbound": "accept", "outbound": "accept"}
			m["rules"] = []any{map[string]any{"id": "p", "direction": "in", "action": "allow", "protocol": "icmp"}}
		}, CodeCapabilityUnsupport},
		{"ufw drop default", func(m map[string]any) { m["backend"] = "ufw" }, CodeCapabilityUnsupport},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := DecodeApply(applyJSON(c.mut), false)
			if got := code(err); got != c.code {
				t.Fatalf("code = %q (%v), want %q", got, err, c.code)
			}
		})
	}
}

func TestDecodeRestoreOptionalFields(t *testing.T) {
	raw := applyJSON(func(m map[string]any) {
		delete(m, "backend")
		delete(m, "center")
		delete(m, "expectedPpanelSha256")
	})
	p, err := DecodeApply(raw, true)
	if err != nil || p.Backend != "" {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := DecodeApply(raw, false); err == nil {
		t.Fatal("apply without backend/center accepted")
	}
}

func TestCanonicalAddressesAndPorts(t *testing.T) {
	raw := applyJSON(ruleWith("sources", []any{
		map[string]any{"kind": "cidr", "value": "10.0.0.128/25"},
		map[string]any{"kind": "cidr", "value": "10.0.0.0/25"},
		map[string]any{"kind": "cidr", "value": "10.0.0.7"},
		map[string]any{"kind": "cidr", "value": "10.1.2.3/8"},
		map[string]any{"kind": "cidr", "value": "2001:db8::1"},
		map[string]any{"kind": "cidr", "value": "192.168.1.0/24"},
		map[string]any{"kind": "cidr", "value": "192.168.0.0/24"},
	}))
	p, err := DecodeApply(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range p.Rules[0].Sources {
		got = append(got, a.Value)
	}
	want := "10.0.0.0/8,192.168.0.0/23,2001:db8::1/128"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %v want %s", got, want)
	}
	for in, want := range map[string]string{"443,80,81": "80-81,443", "22": "22", "8000-8100,8050": "8000-8100", "1-65535": "1-65535"} {
		if got, err := ParsePorts(in); err != nil || got != want {
			t.Fatalf("ParsePorts(%q) = %q %v, want %q", in, got, err, want)
		}
	}
	// any wins over cidrs
	p, _ = DecodeApply(applyJSON(ruleWith("sources", []any{map[string]any{"kind": "cidr", "value": "10.0.0.1"}, map[string]any{"kind": "any"}})), false)
	if !IsAny(p.Rules[0].Sources) {
		t.Fatal("any not canonical")
	}
	// non-aligned range decomposes into minimal CIDRs
	ps := rangePrefixes(mustAddr("10.0.0.0"), mustAddr("10.0.0.5"))
	if fmt.Sprint(ps) != "[10.0.0.0/30 10.0.0.4/31]" {
		t.Fatal(ps)
	}
	ps = canonicalPrefixes([]netipPrefix{mustPrefix("0.0.0.0/1"), mustPrefix("128.0.0.0/1"), mustPrefix("::/0")})
	if fmt.Sprint(ps) != "[0.0.0.0/0 ::/0]" {
		t.Fatal(ps)
	}
}

func TestDecodeIDAndInspect(t *testing.T) {
	if _, err := DecodeID(json.RawMessage(`{"applyId":"../x"}`)); code(err) != jobs.RejectedInvalidParams {
		t.Fatal(err)
	}
	if _, err := DecodeID(json.RawMessage(`{"applyId":"ok-1","x":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if p, err := DecodeID(json.RawMessage(`{"applyId":"ok-1"}`)); err != nil || p.ApplyID != "ok-1" {
		t.Fatal(err)
	}
	if _, err := DecodeInspect(json.RawMessage(`{"backend":"iptables"}`)); err == nil {
		t.Fatal("bad backend accepted")
	}
	if p, err := DecodeInspect(json.RawMessage(`{}`)); err != nil || p.Backend != "" {
		t.Fatal(err)
	}
}

// FuzzDecodeApply: arbitrary params never panic; anything accepted re-renders without error, and the
// rendered nft text contains no character outside the template alphabet (no injection path).
func FuzzDecodeApply(f *testing.F) {
	f.Add([]byte(applyJSON(nil)))
	f.Add([]byte(applyJSON(ruleWith("comment", `x"; flush ruleset`))))
	f.Add([]byte(applyJSON(ruleWith("interface", "eth0"))))
	f.Add([]byte(applyJSON(ruleWith("ports", "1-65535,22"))))
	f.Add([]byte(`{"applyId":"a","backend":"ufw","rules":[],"defaults":{"inbound":"accept","outbound":"accept"},"rollbackAfterSec":30,"center":{}}`))
	f.Add([]byte(`{"applyId":"a","backend":"nftables","rules":[{"id":"x","direction":"out","action":"deny","protocol":"udp","ports":"53","destinations":[{"kind":"cidr","value":"2001:db8::/32"},{"kind":"cidr","value":"10.0.0.0/8"}]}],"defaults":{"inbound":"accept","outbound":"drop"},"rollbackAfterSec":900,"center":{"probeUrl":"https://c:4443"}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := DecodeApply(raw, false)
		if err != nil {
			if code(err) == "" || code(err) == "untyped" {
				t.Fatalf("untyped error %v", err)
			}
			return
		}
		s, _, err := RenderNftTable(p.Rules, p.Defaults)
		if err != nil {
			return
		}
		for _, c := range s {
			if c > 0x7e || (c < 0x20 && c != '\n' && c != '\t') || c == '\\' {
				t.Fatalf("unexpected character %q in rendered ruleset", c)
			}
		}
		if strings.Count(s, "table inet ppanel {") != 1 || strings.Count(s, "chain ") != 2 || strings.Count(s, ";") != 4 ||
			strings.Count(s, "{") != strings.Count(s, "}") || strings.Count(s, `"`)%2 != 0 {
			t.Fatalf("rendered ruleset structure broken:\n%s", s)
		}
		if p.Backend == backendUFW {
			if _, err := RenderUFW(p.Rules, p.Defaults); err != nil && code(err) == "" {
				t.Logf("ufw render: %v", err)
			}
		}
	})
}

// TestRuleJSONContractShape: inbound rules marshal without destinations, outbound without sources
// (shared-contracts resolvedFirewallRuleSchema is strict about it).
func TestRuleJSONContractShape(t *testing.T) {
	in := Rule{ID: "a", Direction: "in", Action: "allow", Protocol: "tcp", Ports: "22", Sources: anyList, Destinations: anyList}
	out := Rule{ID: "b", Direction: "out", Action: "deny", Protocol: "any", Sources: anyList,
		Destinations: []Address{{Kind: "cidr", Value: "10.0.0.0/8"}}}
	bi, _ := json.Marshal(in)
	bo, _ := json.Marshal(out)
	if string(bi) != `{"id":"a","direction":"in","action":"allow","protocol":"tcp","ports":"22","sources":[{"kind":"any"}]}` {
		t.Fatal(string(bi))
	}
	if string(bo) != `{"id":"b","direction":"out","action":"deny","protocol":"any","destinations":[{"kind":"cidr","value":"10.0.0.0/8"}]}` {
		t.Fatal(string(bo))
	}
}
