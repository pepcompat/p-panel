package firewall

import (
	"fmt"
	"net/netip"
	"strings"
)

// nftables rendering (contract §1/§2). The ONLY nft text the agent ever produces comes from these fixed
// templates; every interpolated value was validated by the decoder (ids/interfaces/comments by regex,
// addresses re-printed from netip, ports re-printed from integers).
//
//	table inet ppanel {
//	  chain input  { type filter hook input  priority filter - 1; policy accept; <baseline> <rules> <default> }
//	  chain output { type filter hook output priority filter - 1; policy accept; <baseline> <rules> <default> }
//	}
//
// Comments carry the identity of every rendered rule so the observation can be normalized back:
// `ppanel:baseline:lo|ct`, `ppanel:rule:<id>[:<comment>]`, `ppanel:default:in|out`.

const (
	nftTable       = "ppanel"
	nftFamily      = "inet"
	commentBase    = "ppanel:baseline:"
	commentRule    = "ppanel:rule:"
	commentDefault = "ppanel:default:"
)

// RenderNftTable renders the complete `table inet ppanel { ... }` block.
func RenderNftTable(rules []Rule, d Defaults) (string, int, error) {
	var b strings.Builder
	n := 0
	b.WriteString("table inet ppanel {\n")
	for _, dir := range []string{"in", "out"} {
		chain, hook, ifKey, def := "input", "input", "iifname", d.Inbound
		if dir == "out" {
			chain, hook, ifKey, def = "output", "output", "oifname", d.Outbound
		}
		fmt.Fprintf(&b, "\tchain %s {\n\t\ttype filter hook %s priority filter - 1; policy accept;\n", chain, hook)
		fmt.Fprintf(&b, "\t\t%s \"lo\" accept comment \"%slo\"\n", ifKey, commentBase)
		fmt.Fprintf(&b, "\t\tct state established,related accept comment \"%sct\"\n", commentBase)
		for _, r := range rules {
			if r.Direction != dir {
				continue
			}
			lines, err := renderNftRule(r)
			if err != nil {
				return "", 0, err
			}
			for _, l := range lines {
				b.WriteString("\t\t" + l + "\n")
				n++
			}
		}
		fmt.Fprintf(&b, "\t\t%s comment \"%s%s\"\n", def, commentDefault, dir)
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	if n > maxRenderedRulesPerApply {
		return "", 0, fmt.Errorf("rendered ruleset too large (%d nft rules)", n)
	}
	return b.String(), n, nil
}

// RenderNftTransaction renders the `nft -f` input that atomically replaces table inet ppanel
// (the `table` + `delete table` pair makes the delete valid whether or not the table exists).
func RenderNftTransaction(rules []Rule, d Defaults) (string, error) {
	t, _, err := RenderNftTable(rules, d)
	if err != nil {
		return "", err
	}
	return nftReplacePrefix + t, nil
}

const nftReplacePrefix = "table inet ppanel\ndelete table inet ppanel\n"

// nftRemoveTable removes table inet ppanel (restore of an "absent" snapshot).
const nftRemoveTable = nftReplacePrefix

func ruleComment(r Rule) string {
	c := commentRule + r.ID
	if r.Comment != "" {
		c += ":" + r.Comment
	}
	return c
}

// renderNftRule renders one schema rule as 1–2 nft rules (one per address family when the rule has
// family-specific addresses in both families).
func renderNftRule(r Rule) ([]string, error) {
	if !RuleIDRe.MatchString(r.ID) || (r.Interface != "" && !InterfaceRe.MatchString(r.Interface)) ||
		len(r.Comment) > 64 || !CommentRe.MatchString(r.Comment) {
		return nil, fmt.Errorf("rule %q failed re-validation", r.ID)
	}
	s4, s6, sAny := splitFamilies(r.Sources)
	d4, d6, dAny := splitFamilies(r.Destinations)
	var common []string
	if r.Interface != "" {
		key := "iifname"
		if r.Direction == "out" {
			key = "oifname"
		}
		common = append(common, fmt.Sprintf("%s %q", key, r.Interface))
	}
	verdict := "accept"
	if r.Action == "deny" {
		verdict = "drop"
	}
	tail := fmt.Sprintf("%s comment %q", verdict, ruleComment(r))
	if sAny && dAny {
		parts := append(append([]string{}, common...), protoMatch(r, "")...)
		return []string{strings.Join(append(parts, tail), " ")}, nil
	}
	var out []string
	for _, fam := range []string{"ip", "ip6"} {
		src, dst := s4, d4
		if fam == "ip6" {
			src, dst = s6, d6
		}
		if (!sAny && len(src) == 0) || (!dAny && len(dst) == 0) {
			continue // this family is not covered by both sides
		}
		parts := append([]string{}, common...)
		if !sAny {
			parts = append(parts, addrMatch(fam, "saddr", src))
		}
		if !dAny {
			parts = append(parts, addrMatch(fam, "daddr", dst))
		}
		parts = append(parts, protoMatch(r, fam)...)
		out = append(out, strings.Join(append(parts, tail), " "))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("rule %q: sources and destinations have no address family in common", r.ID)
	}
	return out, nil
}

// addrMatch renders `ip saddr 10.0.0.0/8` / `ip6 daddr { a, b }`. A /0 prefix matches the whole family.
func addrMatch(fam, field string, ps []netip.Prefix) string {
	for _, p := range ps {
		if p.Bits() == 0 {
			if fam == "ip" {
				return "meta nfproto ipv4"
			}
			return "meta nfproto ipv6"
		}
	}
	vals := make([]string, len(ps))
	for i, p := range ps {
		vals[i] = p.String()
	}
	if len(vals) == 1 {
		return fmt.Sprintf("%s %s %s", fam, field, vals[0])
	}
	return fmt.Sprintf("%s %s { %s }", fam, field, strings.Join(vals, ", "))
}

// protoMatch renders the protocol/port match. fam "" = family-independent rule.
func protoMatch(r Rule, fam string) []string {
	switch r.Protocol {
	case "tcp", "udp":
		if r.Ports == "" {
			return []string{"meta l4proto " + r.Protocol}
		}
		rs := portRanges(r.Ports)
		vals := make([]string, len(rs))
		for i, pr := range rs {
			if pr.lo == pr.hi {
				vals[i] = fmt.Sprint(pr.lo)
			} else {
				vals[i] = fmt.Sprintf("%d-%d", pr.lo, pr.hi)
			}
		}
		if len(vals) == 1 {
			return []string{fmt.Sprintf("%s dport %s", r.Protocol, vals[0])}
		}
		return []string{fmt.Sprintf("%s dport { %s }", r.Protocol, strings.Join(vals, ", "))}
	case "icmp":
		switch fam {
		case "ip":
			return []string{"meta l4proto icmp"}
		case "ip6":
			return []string{"meta l4proto ipv6-icmp"}
		}
		return []string{"meta l4proto { icmp, ipv6-icmp }"}
	}
	return nil
}
