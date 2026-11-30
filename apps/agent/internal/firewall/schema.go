// Package firewall implements the P11 host firewall jobs (docs/P11_FIREWALL_CONTRACT.md §1, §2, §4, §6):
// firewall.inspect (read-only), firewall.apply / confirm / rollback / restore with a detached host-side
// watchdog that restores the previous pPanel objects at a deadline unless the Center confirms.
//
// Invariants:
//   - rules are a strict, structured schema; the agent renders nft scripts / ufw argv from FIXED templates
//     (no raw rule text is ever accepted, no shell is ever used);
//   - pPanel owns ONLY the nftables table `inet ppanel` and UFW rules whose comment starts with `ppanel:`;
//     every other table/chain/rule is reported as external and never modified;
//   - at most one apply is pending per host (a second apply is refused until the first is committed or
//     rolled back), so a watchdog can never restore a snapshot older than a later apply.
package firewall

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
)

// Error codes (contract §7 + agent-side codes documented in docs/AGENT_PROTOCOL.md P11).
const (
	CodeDrift                = "FIREWALL_DRIFT"
	CodePostProbeFailed      = "POST_PROBE_FAILED"
	CodeBackendUnavailable   = "BACKEND_UNAVAILABLE"
	CodeCapabilityUnsupport  = "CAPABILITY_UNSUPPORTED"
	CodeApplyPending         = "FIREWALL_APPLY_PENDING"
	CodeApplyUnknown         = "FIREWALL_APPLY_UNKNOWN"
	CodeApplyFailed          = "FIREWALL_APPLY_FAILED"
	CodeRenderInvalid        = "FIREWALL_RENDER_INVALID"
	CodeAlreadyCommitted     = "FIREWALL_ALREADY_COMMITTED"
	CodeWatchdogFailed       = "FIREWALL_WATCHDOG_FAILED"
	CodeFirewallDisabled     = "FIREWALL_DISABLED"
	CodeSnapshotFailed       = "FIREWALL_SNAPSHOT_FAILED"
	CodeInspectFailed        = "FIREWALL_INSPECT_FAILED"
	CodeUFWConflict          = "FIREWALL_UFW_CONFLICT"
	reasonWatchdogDeadline   = "WATCHDOG_DEADLINE"
	reasonRollbackRequested  = "ROLLBACK_REQUESTED"
	reasonConfirmed          = "CONFIRMED"
	reasonApplyFailed        = "APPLY_FAILED"
	reasonRestoreFailed      = "RESTORE_FAILED"
	reasonStartupRestore     = "AGENT_STARTUP_RESTORE"
	reasonPostProbeFailed    = CodePostProbeFailed
	backendNftables          = "nftables"
	backendUFW               = "ufw"
	statusPendingConfirm     = "pending_confirm"
	statusCommitted          = "committed"
	statusRolledBack         = "rolled_back"
	statusFailed             = "failed"
	maxRules                 = 200
	maxAddressesPerRule      = 64
	maxPortItems             = 10
	minRollbackAfterSec      = 30
	maxRollbackAfterSec      = 900
	maxProbeURLBytes         = 2048
	maxRenderedRulesPerApply = 2000
)

var (
	// RuleIDRe is the contract rule id pattern.
	RuleIDRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	// InterfaceRe is the contract interface pattern (host backends only).
	InterfaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	// CommentRe is the contract comment charset (≤ 64 checked separately).
	CommentRe = regexp.MustCompile(`^[A-Za-z0-9 ._:-]*$`)
	// ApplyIDRe bounds the apply id: it names a directory under <stateDir>/firewall (no dots, no slashes).
	ApplyIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	shaRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Address is a RESOLVED address: only `any` or a literal CIDR reaches the agent.
type Address struct {
	Kind  string `json:"kind"`
	Value string `json:"value,omitempty"`
}

// Rule is one resolved, canonical rule. Sources/Destinations are canonical: either exactly
// [{kind:any}] or a non-empty list of minimal, sorted CIDRs (IPv4 first).
type Rule struct {
	ID           string    `json:"id"`
	Direction    string    `json:"direction"`
	Action       string    `json:"action"`
	Protocol     string    `json:"protocol"`
	Ports        string    `json:"ports,omitempty"`
	Sources      []Address `json:"sources"`
	Destinations []Address `json:"destinations"`
	Interface    string    `json:"interface,omitempty"`
	Comment      string    `json:"comment,omitempty"`
}

// MarshalJSON emits the contract shape (shared-contracts resolvedFirewallRuleSchema, strict): inbound
// rules carry only `sources`, outbound rules only `destinations` (the other side is always any).
func (r Rule) MarshalJSON() ([]byte, error) {
	type plain Rule
	out := struct {
		plain
		Sources      []Address `json:"sources,omitempty"`
		Destinations []Address `json:"destinations,omitempty"`
	}{plain: plain(r)}
	if r.Direction == "out" {
		out.Destinations = r.Destinations
		if !IsAny(r.Sources) && len(r.Sources) > 0 {
			out.Sources = r.Sources
		}
	} else {
		out.Sources = r.Sources
		if !IsAny(r.Destinations) && len(r.Destinations) > 0 {
			out.Destinations = r.Destinations
		}
	}
	return json.Marshal(out)
}

// contractShape reports whether r only filters on the side its direction allows (in: sources,
// out: destinations).
func contractShape(r Rule) bool {
	if r.Direction == "in" {
		return IsAny(r.Destinations)
	}
	return IsAny(r.Sources)
}

// Defaults are the policy defaults (rendered as the final rule of each base chain on nftables).
type Defaults struct {
	Inbound  string `json:"inbound"`
	Outbound string `json:"outbound"`
}

// ApplyParams are the decoded firewall.apply / firewall.restore params.
type ApplyParams struct {
	ApplyID              string
	Backend              string // "" = detected backend (firewall.restore only)
	Rules                []Rule
	Defaults             Defaults
	ExpectedPpanelSha256 *string // nil = no drift guard
	RollbackAfterSec     int
	ProbeURL             string
}

// IDParams are the firewall.confirm / firewall.rollback params.
type IDParams struct{ ApplyID string }

// InspectParams are the firewall.inspect params.
type InspectParams struct{ Backend string }

func invalid(format string, a ...any) error {
	return jobs.Errorf(jobs.RejectedInvalidParams, format, a...)
}

type rawAddress struct {
	Kind  *string `json:"kind"`
	Value *string `json:"value"`
}

type rawRule struct {
	ID           *string       `json:"id"`
	Direction    *string       `json:"direction"`
	Action       *string       `json:"action"`
	Protocol     *string       `json:"protocol"`
	Ports        *string       `json:"ports"`
	Sources      *[]rawAddress `json:"sources"`
	Destinations *[]rawAddress `json:"destinations"`
	Interface    *string       `json:"interface"`
	Comment      *string       `json:"comment"`
}

type rawDefaults struct {
	Inbound  *string `json:"inbound"`
	Outbound *string `json:"outbound"`
}

type rawCenter struct {
	ProbeURL *string `json:"probeUrl"`
}

type rawApply struct {
	ApplyID              *string         `json:"applyId"`
	Backend              *string         `json:"backend"`
	Rules                *[]rawRule      `json:"rules"`
	Defaults             *rawDefaults    `json:"defaults"`
	ExpectedPpanelSha256 *string         `json:"expectedPpanelSha256"`
	RollbackAfterSec     json.RawMessage `json:"rollbackAfterSec"`
	Center               *rawCenter      `json:"center"`
}

// DecodeApply strictly decodes firewall.apply params. restore=true is firewall.restore: backend,
// expectedPpanelSha256 and center become optional. Pure (no host access).
func DecodeApply(raw json.RawMessage, restore bool) (ApplyParams, error) {
	var r rawApply
	if err := jobs.DecodeStrict(raw, &r); err != nil {
		return ApplyParams{}, invalid("%v", err)
	}
	if r.ApplyID == nil || !ApplyIDRe.MatchString(*r.ApplyID) {
		return ApplyParams{}, invalid("applyId must match %s", ApplyIDRe.String())
	}
	p := ApplyParams{ApplyID: *r.ApplyID}
	switch {
	case r.Backend != nil && (*r.Backend == backendNftables || *r.Backend == backendUFW):
		p.Backend = *r.Backend
	case r.Backend == nil && restore:
	default:
		return ApplyParams{}, invalid("backend must be nftables or ufw")
	}
	if r.Rules == nil {
		return ApplyParams{}, invalid("rules is required (null refused)")
	}
	if len(*r.Rules) > maxRules {
		return ApplyParams{}, invalid("at most %d rules", maxRules)
	}
	seen := map[string]bool{}
	for i, rr := range *r.Rules {
		rule, err := decodeRule(rr)
		if err != nil {
			return ApplyParams{}, invalid("rules[%d]: %v", i, err)
		}
		if seen[rule.ID] {
			return ApplyParams{}, invalid("rules[%d]: duplicate id %q", i, rule.ID)
		}
		seen[rule.ID] = true
		p.Rules = append(p.Rules, rule)
	}
	if p.Rules == nil {
		p.Rules = []Rule{}
	}
	if r.Defaults == nil || r.Defaults.Inbound == nil || r.Defaults.Outbound == nil {
		return ApplyParams{}, invalid("defaults.inbound and defaults.outbound are required")
	}
	if !verdictOK(*r.Defaults.Inbound) || !verdictOK(*r.Defaults.Outbound) {
		return ApplyParams{}, invalid("defaults must be accept or drop")
	}
	p.Defaults = Defaults{Inbound: *r.Defaults.Inbound, Outbound: *r.Defaults.Outbound}
	if r.ExpectedPpanelSha256 != nil {
		if !shaRe.MatchString(*r.ExpectedPpanelSha256) {
			return ApplyParams{}, invalid("expectedPpanelSha256 must be 64 lowercase hex characters or null")
		}
		s := *r.ExpectedPpanelSha256
		p.ExpectedPpanelSha256 = &s
	}
	if len(r.RollbackAfterSec) == 0 || string(r.RollbackAfterSec) == "null" {
		return ApplyParams{}, invalid("rollbackAfterSec is required")
	}
	n, err := strconv.Atoi(string(r.RollbackAfterSec)) // the literal: refuses "60", 60.0, 6e1
	if err != nil || n < minRollbackAfterSec || n > maxRollbackAfterSec {
		return ApplyParams{}, invalid("rollbackAfterSec must be an integer %d-%d", minRollbackAfterSec, maxRollbackAfterSec)
	}
	p.RollbackAfterSec = n
	if r.Center == nil {
		if !restore {
			return ApplyParams{}, invalid("center is required")
		}
	} else if r.Center.ProbeURL != nil {
		u := *r.Center.ProbeURL
		if len(u) > maxProbeURLBytes || !strings.HasPrefix(u, "https://") || strings.ContainsAny(u, " \t\r\n\x00") {
			return ApplyParams{}, invalid("center.probeUrl must be an https URL")
		}
		p.ProbeURL = u
	}
	if p.Backend == backendUFW {
		if err := ufwSupports(p.Rules, p.Defaults); err != nil {
			return ApplyParams{}, err
		}
	}
	return p, nil
}

func verdictOK(v string) bool { return v == "accept" || v == "drop" }

func decodeRule(rr rawRule) (Rule, error) {
	if rr.ID == nil || !RuleIDRe.MatchString(*rr.ID) {
		return Rule{}, fmt.Errorf("id must match %s", RuleIDRe.String())
	}
	r := Rule{ID: *rr.ID}
	if rr.Direction == nil || (*rr.Direction != "in" && *rr.Direction != "out") {
		return Rule{}, fmt.Errorf("direction must be in or out")
	}
	r.Direction = *rr.Direction
	if rr.Action == nil || (*rr.Action != "allow" && *rr.Action != "deny") {
		return Rule{}, fmt.Errorf("action must be allow or deny")
	}
	r.Action = *rr.Action
	if rr.Protocol == nil {
		return Rule{}, fmt.Errorf("protocol is required")
	}
	switch *rr.Protocol {
	case "tcp", "udp", "icmp", "any":
		r.Protocol = *rr.Protocol
	default:
		return Rule{}, fmt.Errorf("protocol must be tcp, udp, icmp or any")
	}
	if rr.Ports != nil {
		if r.Protocol != "tcp" && r.Protocol != "udp" {
			return Rule{}, fmt.Errorf("ports are only allowed for tcp/udp")
		}
		ps, err := ParsePorts(*rr.Ports)
		if err != nil {
			return Rule{}, err
		}
		r.Ports = ps
	}
	var err error
	if r.Sources, err = decodeAddresses(rr.Sources, "sources"); err != nil {
		return Rule{}, err
	}
	if r.Destinations, err = decodeAddresses(rr.Destinations, "destinations"); err != nil {
		return Rule{}, err
	}
	if !contractShape(r) {
		// contract §1: inbound rules filter on sources, outbound rules on destinations
		if r.Direction == "in" {
			return Rule{}, fmt.Errorf("inbound rules use sources (destinations must be absent or any)")
		}
		return Rule{}, fmt.Errorf("outbound rules use destinations (sources must be absent or any)")
	}
	if !familiesCompatible(r.Sources, r.Destinations) {
		return Rule{}, fmt.Errorf("sources and destinations have no address family in common")
	}
	if rr.Interface != nil {
		if !InterfaceRe.MatchString(*rr.Interface) || *rr.Interface == "." || *rr.Interface == ".." {
			return Rule{}, fmt.Errorf("interface must match %s", InterfaceRe.String())
		}
		r.Interface = *rr.Interface
	}
	if rr.Comment != nil {
		if len(*rr.Comment) > 64 || !CommentRe.MatchString(*rr.Comment) {
			return Rule{}, fmt.Errorf("comment must be at most 64 characters of [A-Za-z0-9 ._:-]")
		}
		r.Comment = strings.TrimSpace(*rr.Comment)
	}
	return r, nil
}

var anyList = []Address{{Kind: "any"}}

// decodeAddresses validates resolved addresses (any | literal CIDR/IP only) and canonicalizes them.
// Absent / empty = any.
func decodeAddresses(in *[]rawAddress, field string) ([]Address, error) {
	if in == nil || len(*in) == 0 {
		return anyList, nil
	}
	if len(*in) > maxAddressesPerRule {
		return nil, fmt.Errorf("%s: at most %d addresses", field, maxAddressesPerRule)
	}
	var prefixes []netip.Prefix
	isAny := false
	for i, a := range *in {
		if a.Kind == nil {
			return nil, fmt.Errorf("%s[%d]: kind is required", field, i)
		}
		switch *a.Kind {
		case "any":
			if a.Value != nil {
				return nil, fmt.Errorf("%s[%d]: any takes no value", field, i)
			}
			isAny = true
		case "cidr":
			if a.Value == nil {
				return nil, fmt.Errorf("%s[%d]: cidr value is required", field, i)
			}
			p, err := ParseCIDR(*a.Value)
			if err != nil {
				return nil, fmt.Errorf("%s[%d]: %v", field, i, err)
			}
			prefixes = append(prefixes, p)
		default:
			// server / group / center are resolved by the Center; anything else never reaches a host
			return nil, fmt.Errorf("%s[%d]: kind %q is not a resolved address (any|cidr only)", field, i, *a.Kind)
		}
	}
	if isAny {
		return anyList, nil
	}
	return canonicalAddresses(prefixes), nil
}

// ParseCIDR parses a literal IPv4/IPv6 address or CIDR: no zones, no IPv4-mapped IPv6, host bits are
// masked off (10.1.2.3/8 -> 10.0.0.0/8).
func ParseCIDR(s string) (netip.Prefix, error) {
	if s == "" || len(s) > 64 || strings.TrimSpace(s) != s {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR")
	}
	var p netip.Prefix
	if strings.Contains(s, "/") {
		pp, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		p = pp
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid IP address %q (zones are refused)", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Zone() != "" || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("zoned or IPv4-mapped addresses are refused: %q", s)
	}
	return p.Masked(), nil
}

func familiesCompatible(src, dst []Address) bool {
	sv4, sv6 := families(src)
	dv4, dv6 := families(dst)
	return (sv4 && dv4) || (sv6 && dv6)
}

// families reports which families an address list covers (any = both).
func families(l []Address) (v4, v6 bool) {
	for _, a := range l {
		if a.Kind == "any" {
			return true, true
		}
		if p, err := netip.ParsePrefix(a.Value); err == nil {
			if p.Addr().Is4() {
				v4 = true
			} else {
				v6 = true
			}
		}
	}
	return
}

// IsAny reports whether l is the canonical any list.
func IsAny(l []Address) bool { return len(l) == 1 && l[0].Kind == "any" }

// ParsePorts validates and canonicalizes a ports string: '22' | '8000-8100' | '80,443', at most 10
// items, 1–65535, ranges low ≤ high. Canonical form: sorted, merged ("443,80,81" -> "80-81,443").
func ParsePorts(s string) (string, error) {
	if s == "" || len(s) > 128 {
		return "", fmt.Errorf("ports must be a non-empty list")
	}
	items := strings.Split(s, ",")
	if len(items) > maxPortItems {
		return "", fmt.Errorf("ports: at most %d items", maxPortItems)
	}
	var rs []portRange
	for _, it := range items {
		lo, hi, isRange := strings.Cut(it, "-")
		a, err := parsePort(lo)
		if err != nil {
			return "", err
		}
		b := a
		if isRange {
			if b, err = parsePort(hi); err != nil {
				return "", err
			}
			if b < a {
				return "", fmt.Errorf("ports: range %q is reversed", it)
			}
		}
		rs = append(rs, portRange{a, b})
	}
	return formatPorts(mergePorts(rs)), nil
}

func parsePort(s string) (int, error) {
	if s == "" || len(s) > 5 {
		return 0, fmt.Errorf("ports: invalid port %q", s)
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("ports: invalid port %q", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("ports: port %q out of range 1-65535", s)
	}
	return n, nil
}

type portRange struct{ lo, hi int }

func mergePorts(rs []portRange) []portRange {
	sort.Slice(rs, func(i, j int) bool { return rs[i].lo < rs[j].lo || (rs[i].lo == rs[j].lo && rs[i].hi < rs[j].hi) })
	var out []portRange
	for _, r := range rs {
		if n := len(out); n > 0 && r.lo <= out[n-1].hi+1 {
			if r.hi > out[n-1].hi {
				out[n-1].hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func formatPorts(rs []portRange) string {
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		if r.lo == r.hi {
			parts = append(parts, strconv.Itoa(r.lo))
		} else {
			parts = append(parts, strconv.Itoa(r.lo)+"-"+strconv.Itoa(r.hi))
		}
	}
	return strings.Join(parts, ",")
}

// portRanges parses an already canonical ports string.
func portRanges(s string) []portRange {
	if s == "" {
		return nil
	}
	var out []portRange
	for _, it := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(it, "-")
		a, _ := strconv.Atoi(lo)
		b := a
		if isRange {
			b, _ = strconv.Atoi(hi)
		}
		out = append(out, portRange{a, b})
	}
	return out
}

// DecodeID strictly decodes { applyId }.
func DecodeID(raw json.RawMessage) (IDParams, error) {
	var r struct {
		ApplyID *string `json:"applyId"`
	}
	if err := jobs.DecodeStrict(raw, &r); err != nil {
		return IDParams{}, invalid("%v", err)
	}
	if r.ApplyID == nil || !ApplyIDRe.MatchString(*r.ApplyID) {
		return IDParams{}, invalid("applyId must match %s", ApplyIDRe.String())
	}
	return IDParams{ApplyID: *r.ApplyID}, nil
}

// DecodeInspect strictly decodes { backend? }.
func DecodeInspect(raw json.RawMessage) (InspectParams, error) {
	var r struct {
		Backend *string `json:"backend"`
	}
	if err := jobs.DecodeStrict(raw, &r); err != nil {
		return InspectParams{}, invalid("%v", err)
	}
	if r.Backend != nil && *r.Backend != backendNftables && *r.Backend != backendUFW {
		return InspectParams{}, invalid("backend must be nftables or ufw")
	}
	p := InspectParams{}
	if r.Backend != nil {
		p.Backend = *r.Backend
	}
	return p, nil
}

// ufwSupports enforces the UFW capability flags (contract §2): no defaults other than accept (host
// defaults are untouched) and no ICMP (the ufw CLI cannot express it).
func ufwSupports(rules []Rule, d Defaults) error {
	if d.Inbound != "accept" || d.Outbound != "accept" {
		return jobs.Errorf(CodeCapabilityUnsupport, "ufw backend: policy defaults are not managed (host defaults stay untouched); defaults must be accept/accept")
	}
	for _, r := range rules {
		if r.Protocol == "icmp" {
			return jobs.Errorf(CodeCapabilityUnsupport, "ufw backend: rule %q uses icmp, which the ufw CLI cannot express", r.ID)
		}
	}
	return nil
}
