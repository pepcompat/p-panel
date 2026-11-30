package firewall

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// UFW adapter (contract §2): pPanel owns ONLY rules whose comment starts with `ppanel:`; the tag is
// `ppanel:<ruleId>:<versionSha8>`. Untagged rules and the host defaults are never touched.

const ufwTagPrefix = "ppanel:"

var sha8Re = regexp.MustCompile(`^[0-9a-f]{8}$`)

// ufwTuple is one `### tuple ###` line of /etc/ufw/user.rules or user6.rules (ufw's own structured
// record of every user rule: action proto dport dst sport src direction[_iface] [dapp sapp] [comment=hex]).
type ufwTuple struct {
	Raw       string
	V6        bool
	Action    string
	Proto     string
	DPort     string
	Dst       string
	SPort     string
	Src       string
	Direction string
	Iface     string
	Apps      bool
	Comment   string
}

// ExternalUFWRule is an untagged UFW rule (never modified), best-effort normalized.
type ExternalUFWRule struct {
	Number     int    `json:"number"`
	Rule       string `json:"rule"`
	Normalized *Rule  `json:"normalized"`
}

func parseUFWTuples(b []byte, v6 bool) []ufwTuple {
	var out []ufwTuple
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		rest, ok := strings.CutPrefix(line, "### tuple ### ")
		if !ok {
			continue
		}
		t := ufwTuple{Raw: rest, V6: v6}
		if i := strings.Index(rest, " comment="); i >= 0 {
			if c, err := hex.DecodeString(strings.TrimSpace(rest[i+len(" comment="):])); err == nil {
				t.Comment = string(c)
			}
			rest = rest[:i]
		}
		f := strings.Fields(rest)
		switch len(f) {
		case 7:
		case 9:
			t.Apps = true
			f = append(f[:6], f[8])
		default:
			out = append(out, t) // kept raw, not normalizable
			continue
		}
		t.Action, t.Proto, t.DPort, t.Dst, t.SPort, t.Src = f[0], f[1], f[2], f[3], f[4], f[5]
		t.Direction, t.Iface, _ = strings.Cut(f[6], "_")
		out = append(out, t)
	}
	return out
}

func (t ufwTuple) tagged() bool { return strings.HasPrefix(t.Comment, ufwTagPrefix) }

// tagRuleID returns the rule id of a `ppanel:<id>:<sha8>` tag.
func tagRuleID(c string) (string, bool) {
	rest, ok := strings.CutPrefix(c, ufwTagPrefix)
	if !ok {
		return "", false
	}
	id, sha8, ok := strings.Cut(rest, ":")
	if !ok || !RuleIDRe.MatchString(id) || !sha8Re.MatchString(sha8) {
		return "", false
	}
	return id, true
}

func ufwAddr(s string) (netip.Prefix, bool, bool) { // prefix, isAny, ok
	if s == "0.0.0.0/0" || s == "::/0" || s == "any" {
		return netip.Prefix{}, true, true
	}
	p, err := ParseCIDR(s)
	if err != nil {
		return netip.Prefix{}, false, false
	}
	return p, false, true
}

// tupleRule normalizes a tuple to the §1 schema (nil when it cannot be expressed: limit/reject, apps,
// route rules, source ports, other protocols).
func tupleRule(t ufwTuple, id string) *Rule {
	if t.Action == "" || t.Apps || t.SPort != "any" {
		return nil
	}
	r := Rule{ID: id}
	switch t.Action {
	case "allow":
		r.Action = "allow"
	case "deny":
		r.Action = "deny"
	default:
		return nil
	}
	switch t.Direction {
	case "in", "out":
		r.Direction = t.Direction
	default:
		return nil
	}
	if t.Iface != "" {
		if !InterfaceRe.MatchString(t.Iface) {
			return nil
		}
		r.Interface = t.Iface
	}
	switch t.Proto {
	case "tcp", "udp", "any":
		r.Protocol = t.Proto
	default:
		return nil
	}
	if t.DPort != "any" {
		if r.Protocol == "any" {
			return nil
		}
		ps, err := ParsePorts(strings.ReplaceAll(t.DPort, ":", "-"))
		if err != nil {
			return nil
		}
		r.Ports = ps
	}
	r.Sources, r.Destinations = anyList, anyList
	if p, isAny, ok := ufwAddr(t.Src); !ok {
		return nil
	} else if !isAny {
		r.Sources = []Address{{Kind: "cidr", Value: p.String()}}
	}
	if p, isAny, ok := ufwAddr(t.Dst); !ok {
		return nil
	} else if !isAny {
		r.Destinations = []Address{{Kind: "cidr", Value: p.String()}}
	}
	return &r
}

// normalizeUFW returns pPanel's tagged rules (merged per rule id, in first-seen order) and the external
// (untagged) rules numbered like `ufw status numbered` (IPv4 list first, then IPv6).
func normalizeUFW(v4, v6 []byte) (PpanelState, []ExternalUFWRule) {
	st := PpanelState{Backend: backendUFW, Rules: []Rule{}, Baseline: []string{}, Unrecognized: []string{}}
	ext := []ExternalUFWRule{}
	type acc struct {
		rule           Rule
		src, dst       []netip.Prefix
		srcAny, dstAny bool
		bad            bool
	}
	var order []string
	accs := map[string]*acc{}
	n := 0
	tuples := append(parseUFWTuples(v4, false), parseUFWTuples(v6, true)...)
	for _, t := range tuples {
		n++
		if !t.tagged() {
			ext = append(ext, ExternalUFWRule{Number: n, Rule: t.Raw, Normalized: tupleRule(t, "external-"+strconv.Itoa(n))})
			continue
		}
		st.Present = true
		id, ok := tagRuleID(t.Comment)
		var r *Rule
		if ok {
			r = tupleRule(t, id)
		}
		if r == nil {
			st.Unrecognized = append(st.Unrecognized, t.Raw)
			continue
		}
		a, seen := accs[id]
		if !seen {
			a = &acc{rule: *r}
			accs[id] = a
			order = append(order, id)
		} else if a.rule.Direction != r.Direction || a.rule.Action != r.Action || a.rule.Protocol != r.Protocol ||
			a.rule.Interface != r.Interface {
			a.bad = true
		}
		if r.Ports != "" {
			if a.rule.Ports == "" || !seen {
				a.rule.Ports = r.Ports
			} else if a.rule.Ports != r.Ports {
				// one rule split into several ufw rules (> 15 multiport slots): merge the port lists
				merged, err := ParsePorts(a.rule.Ports + "," + r.Ports)
				if err != nil {
					merged = formatPorts(mergePorts(append(portRanges(a.rule.Ports), portRanges(r.Ports)...)))
				}
				a.rule.Ports = merged
			}
		}
		if IsAny(r.Sources) {
			a.srcAny = true
		} else {
			p, _ := netip.ParsePrefix(r.Sources[0].Value)
			a.src = append(a.src, p)
		}
		if IsAny(r.Destinations) {
			a.dstAny = true
		} else {
			p, _ := netip.ParsePrefix(r.Destinations[0].Value)
			a.dst = append(a.dst, p)
		}
	}
	for _, id := range order {
		a := accs[id]
		if a.bad {
			st.Unrecognized = append(st.Unrecognized, "inconsistent-rule:"+id)
			continue
		}
		r := a.rule
		r.Sources, r.Destinations = anyList, anyList
		if !a.srcAny && len(a.src) > 0 {
			r.Sources = canonicalAddresses(a.src)
		}
		if !a.dstAny && len(a.dst) > 0 {
			r.Destinations = canonicalAddresses(a.dst)
		}
		if !contractShape(r) {
			st.Unrecognized = append(st.Unrecognized, "unsupported-shape:"+id)
			continue
		}
		st.Rules = append(st.Rules, r)
	}
	st.Sha256 = stateSha(st, nil)
	return st, ext
}

// VersionSha8 is the `<versionSha8>` of the UFW tag: the first 8 hex chars of the sha256 of the
// canonical desired rules.
func VersionSha8(rules []Rule) string {
	b, _ := json.Marshal(rules)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:8]
}

// ufwMaxPortSlots is ufw's multiport limit (a range counts as two).
const ufwMaxPortSlots = 15

// ufwPortChunks splits canonical ports into ufw `port` arguments of at most 15 slots each.
func ufwPortChunks(ports string) []string {
	if ports == "" {
		return []string{""}
	}
	var out []string
	var cur []string
	slots := 0
	for _, r := range portRanges(ports) {
		w, s := 1, strconv.Itoa(r.lo)
		if r.hi != r.lo {
			w, s = 2, fmt.Sprintf("%d:%d", r.lo, r.hi)
		}
		if slots+w > ufwMaxPortSlots {
			out = append(out, strings.Join(cur, ","))
			cur, slots = nil, 0
		}
		cur = append(cur, s)
		slots += w
	}
	return append(out, strings.Join(cur, ","))
}

// maxUFWCommands bounds the ufw invocations of one apply (each one reloads the firewall).
const maxUFWCommands = 400

// RenderUFW renders the ufw argv (without the binary) for the desired rules, in APPLY order: each command
// is `prepend`, so the list is reversed relative to the rule order and the first rule ends up first.
func RenderUFW(rules []Rule, d Defaults) ([][]string, error) {
	if err := ufwSupports(rules, d); err != nil {
		return nil, err
	}
	sha8 := VersionSha8(rules)
	var cmds [][]string
	for _, r := range rules {
		if !RuleIDRe.MatchString(r.ID) || (r.Interface != "" && !InterfaceRe.MatchString(r.Interface)) {
			return nil, fmt.Errorf("rule %q failed re-validation", r.ID)
		}
		tag := ufwTagPrefix + r.ID + ":" + sha8
		s4, s6, sAny := splitFamilies(r.Sources)
		d4, d6, dAny := splitFamilies(r.Destinations)
		type pair struct{ src, dst string }
		var pairs []pair
		if sAny && dAny {
			pairs = append(pairs, pair{"any", "any"})
		} else {
			for _, fam := range []int{4, 6} {
				src, dst := s4, d4
				if fam == 6 {
					src, dst = s6, d6
				}
				if (!sAny && len(src) == 0) || (!dAny && len(dst) == 0) {
					continue
				}
				ss, ds := []string{"any"}, []string{"any"}
				if !sAny {
					ss = prefixStrings(src)
				}
				if !dAny {
					ds = prefixStrings(dst)
				}
				for _, a := range ss {
					for _, b := range ds {
						pairs = append(pairs, pair{a, b})
					}
				}
			}
		}
		if len(pairs) == 0 {
			return nil, fmt.Errorf("rule %q: sources and destinations have no address family in common", r.ID)
		}
		action := "allow"
		if r.Action == "deny" {
			action = "deny"
		}
		for _, pr := range pairs {
			for _, chunk := range ufwPortChunks(r.Ports) {
				args := []string{"prepend", action, r.Direction}
				if r.Interface != "" {
					args = append(args, "on", r.Interface)
				}
				if r.Protocol == "tcp" || r.Protocol == "udp" {
					args = append(args, "proto", r.Protocol)
				}
				args = append(args, "from", pr.src, "to", pr.dst)
				if chunk != "" {
					args = append(args, "port", chunk)
				}
				args = append(args, "comment", tag)
				cmds = append(cmds, args)
			}
		}
		if len(cmds) > maxUFWCommands {
			return nil, fmt.Errorf("rendered ufw rule set too large (> %d ufw rules)", maxUFWCommands)
		}
	}
	// prepend in reverse so the final order equals the rule order
	for i, j := 0, len(cmds)-1; i < j; i, j = i+1, j-1 {
		cmds[i], cmds[j] = cmds[j], cmds[i]
	}
	return cmds, nil
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

var ufwNumberedRe = regexp.MustCompile(`^\[\s*(\d+)\]\s.*#\s(ppanel:[A-Za-z0-9:._-]*)\s*$`)

// taggedNumbers parses `ufw status numbered` and returns the numbers of pPanel-tagged rules, highest
// first (deleting in that order keeps the remaining numbers valid).
func taggedNumbers(status []byte) []int {
	var nums []int
	sc := bufio.NewScanner(bytes.NewReader(status))
	for sc.Scan() {
		m := ufwNumberedRe.FindStringSubmatch(strings.TrimRight(sc.Text(), " "))
		if m == nil {
			continue
		}
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			nums = append(nums, n)
		}
	}
	for i, j := 0, len(nums)-1; i < j; i, j = i+1, j-1 {
		nums[i], nums[j] = nums[j], nums[i]
	}
	return nums
}
