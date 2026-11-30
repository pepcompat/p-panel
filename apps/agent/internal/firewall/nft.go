package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// ---------------- nft -j list ruleset parsing ----------------

type nftDoc struct {
	Nftables []map[string]json.RawMessage `json:"nftables"`
}

type nftTableObj struct {
	Family string `json:"family"`
	Name   string `json:"name"`
}

type nftChainObj struct {
	Family string          `json:"family"`
	Table  string          `json:"table"`
	Name   string          `json:"name"`
	Type   string          `json:"type"`
	Hook   string          `json:"hook"`
	Prio   json.RawMessage `json:"prio"`
	Policy string          `json:"policy"`
}

type nftRuleObj struct {
	Family  string                       `json:"family"`
	Table   string                       `json:"table"`
	Chain   string                       `json:"chain"`
	Comment string                       `json:"comment"`
	Expr    []map[string]json.RawMessage `json:"expr"`
}

// ExternalChain is one chain of a table pPanel does not own.
type ExternalChain struct {
	Name      string  `json:"name"`
	Hook      *string `json:"hook"`
	Policy    *string `json:"policy"`
	RuleCount int     `json:"ruleCount"`
}

// ExternalTable is one nftables table pPanel does not own (never modified).
type ExternalTable struct {
	Family string          `json:"family"`
	Table  string          `json:"table"`
	Chains []ExternalChain `json:"chains"`
}

// PpanelState is pPanel's own objects normalized back to the §1 schema. Sha256 is computed by the
// agent over the canonical normalized form (rules, defaults, baseline, unrecognized entries, chain
// signatures); it is opaque: compare it only with other agent-reported pPanel sha256 values.
type PpanelState struct {
	Present      bool      `json:"present"`
	Backend      string    `json:"backend"`
	Rules        []Rule    `json:"rules"`
	Defaults     *Defaults `json:"defaults"`
	Baseline     []string  `json:"baseline"`
	Unrecognized []string  `json:"unrecognized"`
	Sha256       string    `json:"sha256"`
}

type nftRuleset struct {
	tables []nftTableObj
	chains []nftChainObj
	rules  []nftRuleObj
}

func parseNftJSON(b []byte) (*nftRuleset, error) {
	var d nftDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("nft -j output: %v", err)
	}
	rs := &nftRuleset{}
	for _, obj := range d.Nftables {
		for k, v := range obj {
			switch k {
			case "table":
				var t nftTableObj
				if json.Unmarshal(v, &t) == nil {
					rs.tables = append(rs.tables, t)
				}
			case "chain":
				var c nftChainObj
				if json.Unmarshal(v, &c) == nil {
					rs.chains = append(rs.chains, c)
				}
			case "rule":
				var r nftRuleObj
				if json.Unmarshal(v, &r) == nil {
					rs.rules = append(rs.rules, r)
				}
			}
		}
	}
	return rs, nil
}

func strp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// externalNft lists every table except inet ppanel with chain hook/policy and rule counts.
func externalNft(rs *nftRuleset) []ExternalTable {
	out := []ExternalTable{}
	idx := map[string]int{}
	for _, t := range rs.tables {
		if t.Family == nftFamily && t.Name == nftTable {
			continue
		}
		idx[t.Family+"/"+t.Name] = len(out)
		out = append(out, ExternalTable{Family: t.Family, Table: t.Name, Chains: []ExternalChain{}})
	}
	cidx := map[string]int{}
	for _, c := range rs.chains {
		i, ok := idx[c.Family+"/"+c.Table]
		if !ok {
			continue
		}
		cidx[c.Family+"/"+c.Table+"/"+c.Name] = len(out[i].Chains)
		out[i].Chains = append(out[i].Chains, ExternalChain{Name: c.Name, Hook: strp(c.Hook), Policy: strp(c.Policy)})
	}
	for _, r := range rs.rules {
		i, ok := idx[r.Family+"/"+r.Table]
		if !ok {
			continue
		}
		if j, ok := cidx[r.Family+"/"+r.Table+"/"+r.Chain]; ok {
			out[i].Chains[j].RuleCount++
		}
	}
	return out
}

// nftParsed is one nft rule of our fixed templates, decoded from its JSON expression list.
type nftParsed struct {
	ifKey, iface  string
	fam           string // "", "ip", "ip6"
	saddr, daddr  []netip.Prefix
	proto         string // "", tcp, udp, icmp
	ports         string
	ctEstablished bool
	verdict       string
}

func parseNftExpr(expr []map[string]json.RawMessage) (nftParsed, bool) {
	var p nftParsed
	for _, e := range expr {
		if len(e) != 1 {
			return p, false
		}
		for k, v := range e {
			switch k {
			case "accept", "drop":
				if p.verdict != "" {
					return p, false
				}
				p.verdict = k
			case "counter":
				// counters do not change filtering (an operator may add them); ignored
			case "match":
				if !parseMatch(v, &p) {
					return p, false
				}
			default:
				return p, false
			}
		}
	}
	return p, p.verdict != ""
}

type nftMatch struct {
	Op    string          `json:"op"`
	Left  json.RawMessage `json:"left"`
	Right json.RawMessage `json:"right"`
}

type nftLeft struct {
	Meta *struct {
		Key string `json:"key"`
	} `json:"meta"`
	Ct *struct {
		Key string `json:"key"`
	} `json:"ct"`
	Payload *struct {
		Protocol string `json:"protocol"`
		Field    string `json:"field"`
	} `json:"payload"`
}

func setFam(p *nftParsed, fam string) bool {
	if p.fam != "" && p.fam != fam {
		return false
	}
	p.fam = fam
	return true
}

func parseMatch(raw json.RawMessage, p *nftParsed) bool {
	var m nftMatch
	if json.Unmarshal(raw, &m) != nil || (m.Op != "==" && m.Op != "in") {
		return false
	}
	var l nftLeft
	if json.Unmarshal(m.Left, &l) != nil {
		return false
	}
	switch {
	case l.Meta != nil:
		switch l.Meta.Key {
		case "iifname", "oifname":
			var s string
			if json.Unmarshal(m.Right, &s) != nil || p.ifKey != "" || !InterfaceRe.MatchString(s) {
				return false
			}
			p.ifKey, p.iface = l.Meta.Key, s
			return true
		case "nfproto":
			var s string
			if json.Unmarshal(m.Right, &s) != nil {
				return false
			}
			switch s {
			case "ipv4":
				return setFam(p, "ip")
			case "ipv6":
				return setFam(p, "ip6")
			}
			return false
		case "l4proto":
			vals, ok := rightStrings(m.Right)
			if !ok || p.proto != "" {
				return false
			}
			sort.Strings(vals)
			switch strings.Join(vals, ",") {
			case "tcp", "udp":
				p.proto = vals[0]
			case "icmp":
				p.proto = "icmp"
				return setFam(p, "ip")
			case "ipv6-icmp":
				p.proto = "icmp"
				return setFam(p, "ip6")
			case "icmp,ipv6-icmp":
				p.proto = "icmp"
			default:
				return false
			}
			return true
		}
		return false
	case l.Ct != nil:
		if l.Ct.Key != "state" {
			return false
		}
		vals, ok := rightStrings(m.Right)
		sort.Strings(vals)
		if !ok || strings.Join(vals, ",") != "established,related" {
			return false
		}
		p.ctEstablished = true
		return true
	case l.Payload != nil:
		switch l.Payload.Protocol {
		case "tcp", "udp":
			if l.Payload.Field != "dport" || (p.proto != "" && p.proto != l.Payload.Protocol) || p.ports != "" {
				return false
			}
			ports, ok := rightPorts(m.Right)
			if !ok {
				return false
			}
			p.proto, p.ports = l.Payload.Protocol, ports
			return true
		case "ip", "ip6":
			if !setFam(p, l.Payload.Protocol) {
				return false
			}
			ps, ok := rightPrefixes(m.Right, l.Payload.Protocol == "ip")
			if !ok {
				return false
			}
			switch l.Payload.Field {
			case "saddr":
				if p.saddr != nil {
					return false
				}
				p.saddr = ps
			case "daddr":
				if p.daddr != nil {
					return false
				}
				p.daddr = ps
			default:
				return false
			}
			return true
		}
	}
	return false
}

// rightValues returns the elements of a match right side: a scalar, a JSON array or {"set": [...]}.
func rightValues(raw json.RawMessage) []json.RawMessage {
	var set struct {
		Set []json.RawMessage `json:"set"`
	}
	if json.Unmarshal(raw, &set) == nil && set.Set != nil {
		return set.Set
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) == nil {
		return arr
	}
	return []json.RawMessage{raw}
}

func rightStrings(raw json.RawMessage) ([]string, bool) {
	var out []string
	for _, v := range rightValues(raw) {
		var s string
		if json.Unmarshal(v, &s) != nil {
			return nil, false
		}
		out = append(out, s)
	}
	return out, len(out) > 0
}

func rightPorts(raw json.RawMessage) (string, bool) {
	var rs []portRange
	for _, v := range rightValues(raw) {
		var n int
		if json.Unmarshal(v, &n) == nil {
			rs = append(rs, portRange{n, n})
			continue
		}
		var r struct {
			Range []int `json:"range"`
		}
		if json.Unmarshal(v, &r) == nil && len(r.Range) == 2 {
			rs = append(rs, portRange{r.Range[0], r.Range[1]})
			continue
		}
		return "", false
	}
	for _, r := range rs {
		if r.lo < 1 || r.hi > 65535 || r.hi < r.lo {
			return "", false
		}
	}
	if len(rs) == 0 {
		return "", false
	}
	return formatPorts(mergePorts(rs)), true
}

func rightPrefixes(raw json.RawMessage, v4 bool) ([]netip.Prefix, bool) {
	var out []netip.Prefix
	for _, v := range rightValues(raw) {
		var s string
		if json.Unmarshal(v, &s) == nil {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Is4() != v4 {
				return nil, false
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		var pr struct {
			Prefix *struct {
				Addr string `json:"addr"`
				Len  int    `json:"len"`
			} `json:"prefix"`
			Range []string `json:"range"`
		}
		if json.Unmarshal(v, &pr) != nil {
			return nil, false
		}
		switch {
		case pr.Prefix != nil:
			a, err := netip.ParseAddr(pr.Prefix.Addr)
			if err != nil || a.Is4() != v4 {
				return nil, false
			}
			p, err := a.Prefix(pr.Prefix.Len)
			if err != nil {
				return nil, false
			}
			out = append(out, p)
		case len(pr.Range) == 2:
			a, err1 := netip.ParseAddr(pr.Range[0])
			b, err2 := netip.ParseAddr(pr.Range[1])
			if err1 != nil || err2 != nil || a.Is4() != v4 {
				return nil, false
			}
			ps := rangePrefixes(a, b)
			if ps == nil {
				return nil, false
			}
			out = append(out, ps...)
		default:
			return nil, false
		}
	}
	return out, len(out) > 0
}

// ---------------- normalization of table inet ppanel ----------------

type partial struct {
	rule         Rule
	srcAny       bool
	dstAny       bool
	src, dst     []netip.Prefix
	familySeen   map[string]bool
	sig          string
	lastPosition int
}

func rawEntry(chain string, r nftRuleObj) string {
	b, _ := json.Marshal(map[string]any{"chain": chain, "comment": r.Comment, "expr": r.Expr})
	return string(b)
}

// normalizeNft normalizes table inet ppanel of a parsed ruleset.
func normalizeNft(rs *nftRuleset) PpanelState {
	st := PpanelState{Backend: backendNftables, Rules: []Rule{}, Baseline: []string{}, Unrecognized: []string{}}
	for _, t := range rs.tables {
		if t.Family == nftFamily && t.Name == nftTable {
			st.Present = true
		}
	}
	var chainSig []string
	baseChains := map[string]string{} // chain name -> direction
	for _, c := range rs.chains {
		if c.Family != nftFamily || c.Table != nftTable {
			continue
		}
		sig := fmt.Sprintf("%s|%s|%s|%s|%s", c.Name, c.Type, c.Hook, strings.TrimSpace(string(c.Prio)), c.Policy)
		chainSig = append(chainSig, sig)
		switch {
		case c.Name == "input" && c.Type == "filter" && c.Hook == "input" && string(c.Prio) == "-1" && c.Policy == "accept":
			baseChains[c.Name] = "in"
		case c.Name == "output" && c.Type == "filter" && c.Hook == "output" && string(c.Prio) == "-1" && c.Policy == "accept":
			baseChains[c.Name] = "out"
		default:
			st.Unrecognized = append(st.Unrecognized, "chain:"+sig)
		}
	}
	var parts []*partial
	var defIn, defOut string
	for i, r := range rs.rules {
		if r.Family != nftFamily || r.Table != nftTable {
			continue
		}
		dir, ok := baseChains[r.Chain]
		if !ok {
			st.Unrecognized = append(st.Unrecognized, rawEntry(r.Chain, r))
			continue
		}
		p, parsed := parseNftExpr(r.Expr)
		wantIf := "iifname"
		if dir == "out" {
			wantIf = "oifname"
		}
		if parsed && p.ifKey != "" && p.ifKey != wantIf {
			parsed = false
		}
		switch {
		case !parsed:
			st.Unrecognized = append(st.Unrecognized, rawEntry(r.Chain, r))
		case r.Comment == commentBase+"lo" && p.iface == "lo" && p.verdict == "accept" && p.fam == "" && p.proto == "" &&
			p.saddr == nil && p.daddr == nil && !p.ctEstablished:
			st.Baseline = append(st.Baseline, r.Chain+":lo")
		case r.Comment == commentBase+"ct" && p.ctEstablished && p.verdict == "accept" && p.iface == "" && p.fam == "" &&
			p.proto == "" && p.saddr == nil && p.daddr == nil:
			st.Baseline = append(st.Baseline, r.Chain+":ct")
		case r.Comment == commentDefault+dir && p.iface == "" && p.fam == "" && p.proto == "" && p.saddr == nil &&
			p.daddr == nil && !p.ctEstablished:
			if dir == "in" {
				defIn = p.verdict
			} else {
				defOut = p.verdict
			}
		case strings.HasPrefix(r.Comment, commentRule) && !p.ctEstablished:
			id, comment, _ := strings.Cut(strings.TrimPrefix(r.Comment, commentRule), ":")
			if !RuleIDRe.MatchString(id) || len(comment) > 64 || !CommentRe.MatchString(comment) {
				st.Unrecognized = append(st.Unrecognized, rawEntry(r.Chain, r))
				continue
			}
			action := "allow"
			if p.verdict == "drop" {
				action = "deny"
			}
			proto := p.proto
			if proto == "" {
				proto = "any"
			}
			sig := strings.Join([]string{dir, id, comment, action, proto, p.ports, p.iface}, "|")
			var cur *partial
			if n := len(parts); n > 0 && parts[n-1].sig == sig && parts[n-1].lastPosition == i-1 && !parts[n-1].familySeen[p.fam] && p.fam != "" {
				cur = parts[n-1]
			} else {
				cur = &partial{rule: Rule{ID: id, Direction: dir, Action: action, Protocol: proto, Ports: p.ports,
					Interface: p.iface, Comment: comment}, sig: sig, familySeen: map[string]bool{}}
				parts = append(parts, cur)
			}
			cur.lastPosition = i
			cur.familySeen[p.fam] = true
			// `meta nfproto ipv4|ipv6` without an address match was rendered from a /0 prefix: it is
			// attributed to the side the direction filters on (sources for in, destinations for out)
			nfOnly := p.fam != "" && p.saddr == nil && p.daddr == nil
			switch {
			case p.saddr != nil:
				cur.src = append(cur.src, p.saddr...)
			case nfOnly && dir == "in":
				cur.src = append(cur.src, famAll(p.fam))
			default:
				cur.srcAny = true
			}
			switch {
			case p.daddr != nil:
				cur.dst = append(cur.dst, p.daddr...)
			case nfOnly && dir == "out":
				cur.dst = append(cur.dst, famAll(p.fam))
			default:
				cur.dstAny = true
			}
		default:
			st.Unrecognized = append(st.Unrecognized, rawEntry(r.Chain, r))
		}
	}
	seen := map[string]bool{}
	for _, pt := range parts {
		r := pt.rule
		r.Sources, r.Destinations = anyList, anyList
		if !pt.srcAny && len(pt.src) > 0 {
			r.Sources = canonicalAddresses(pt.src)
		}
		if !pt.dstAny && len(pt.dst) > 0 {
			r.Destinations = canonicalAddresses(pt.dst)
		}
		if !contractShape(r) {
			st.Unrecognized = append(st.Unrecognized, "unsupported-shape:"+r.ID)
			continue
		}
		if seen[r.ID] {
			st.Unrecognized = append(st.Unrecognized, "duplicate-rule:"+r.ID)
		}
		seen[r.ID] = true
		st.Rules = append(st.Rules, r)
	}
	if defIn != "" || defOut != "" {
		st.Defaults = &Defaults{Inbound: defIn, Outbound: defOut}
	}
	st.Sha256 = stateSha(st, chainSig)
	return st
}

func famAll(fam string) netip.Prefix {
	if fam == "ip" {
		return netip.MustParsePrefix("0.0.0.0/0")
	}
	return netip.MustParsePrefix("::/0")
}

// stateSha hashes the canonical normalized state (deterministic JSON of structs/slices).
func stateSha(st PpanelState, extra []string) string {
	canon := struct {
		Present      bool      `json:"present"`
		Backend      string    `json:"backend"`
		Chains       []string  `json:"chains"`
		Baseline     []string  `json:"baseline"`
		Rules        []Rule    `json:"rules"`
		Defaults     *Defaults `json:"defaults"`
		Unrecognized []string  `json:"unrecognized"`
	}{st.Present, st.Backend, extra, st.Baseline, st.Rules, st.Defaults, st.Unrecognized}
	if canon.Chains == nil {
		canon.Chains = []string{}
	}
	b, _ := json.Marshal(canon)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
