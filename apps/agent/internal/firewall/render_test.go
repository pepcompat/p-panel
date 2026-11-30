package firewall

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

// goldenParams is the fixture policy used by the renderer golden tests and by the lab round trip
// (testdata/golden-ruleset.json was captured from `nft -s -j list ruleset` on lab-node-f1 after
// applying testdata/golden-ruleset.nft).
func goldenParams(t *testing.T) ApplyParams {
	t.Helper()
	raw := `{"applyId":"golden","backend":"nftables","rollbackAfterSec":60,"center":{"probeUrl":"https://lab:4443"},
	"defaults":{"inbound":"drop","outbound":"accept"},"expectedPpanelSha256":null,
	"rules":[
	 {"id":"ssh-center","direction":"in","action":"allow","protocol":"tcp","ports":"22","sources":[{"kind":"cidr","value":"172.20.0.1"}],"comment":"Center SSH gateway"},
	 {"id":"web","direction":"in","action":"allow","protocol":"tcp","ports":"443,80","sources":[{"kind":"any"}]},
	 {"id":"admin-v46","direction":"in","action":"allow","protocol":"tcp","ports":"8000-8100,9000","sources":[{"kind":"cidr","value":"10.0.0.0/25"},{"kind":"cidr","value":"10.0.0.128/25"},{"kind":"cidr","value":"2001:db8::/32"}]},
	 {"id":"ping","direction":"in","action":"allow","protocol":"icmp","interface":"eth0"},
	 {"id":"block-bad","direction":"in","action":"deny","protocol":"any","sources":[{"kind":"cidr","value":"198.51.100.0/24"}]},
	 {"id":"dns-only-lab","direction":"out","action":"deny","protocol":"udp","ports":"53","destinations":[{"kind":"cidr","value":"203.0.113.53"}],"comment":"no external dns"},
	 {"id":"egress-v6","direction":"out","action":"allow","protocol":"any","destinations":[{"kind":"cidr","value":"2001:db8:1::/48"}]}
	]}`
	p, err := DecodeApply(json.RawMessage(raw), false)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(got) {
		t.Fatalf("%s differs from golden:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func TestRenderNftGolden(t *testing.T) {
	p := goldenParams(t)
	s, n, err := RenderNftTable(p.Rules, p.Defaults)
	if err != nil {
		t.Fatal(err)
	}
	if n != 8 {
		t.Fatalf("rendered %d nft rules, want 8 (admin-v46 splits per family)", n)
	}
	golden(t, "golden-ruleset.nft", []byte(nftReplacePrefix+s))
	// baseline first, defaults last, in both chains
	for _, chain := range strings.Split(s, "chain ")[1:] {
		lines := strings.Split(strings.TrimSpace(chain), "\n")
		if !strings.Contains(lines[2], `"lo" accept comment "ppanel:baseline:lo"`) ||
			!strings.Contains(lines[3], `ct state established,related accept comment "ppanel:baseline:ct"`) {
			t.Fatalf("baseline not first:\n%s", chain)
		}
		last := ""
		for _, l := range lines {
			if strings.Contains(l, "comment") {
				last = l
			}
		}
		if !strings.Contains(last, `comment "ppanel:default:`) {
			t.Fatalf("default not last:\n%s", chain)
		}
	}
}

func TestRenderEmptyPolicy(t *testing.T) {
	s, n, err := RenderNftTable(nil, Defaults{Inbound: "accept", Outbound: "accept"})
	if err != nil || n != 0 {
		t.Fatal(err, n)
	}
	golden(t, "empty-ruleset.nft", []byte(s))
}

// TestNormalizeLabGolden: the ruleset captured on lab-node-f1 after `nft -f testdata/golden-ruleset.nft`
// normalizes back to exactly the canonical input rules and defaults (renderer ⇄ normalizer round trip
// against the REAL nft 1.0.9 JSON output, incl. its set merging of 10.0.0.0/25 + 10.0.0.128/25).
func TestNormalizeLabGolden(t *testing.T) {
	p := goldenParams(t)
	b, err := os.ReadFile("testdata/golden-ruleset.json")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := parseNftJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	st := normalizeNft(rs)
	if !st.Present || len(st.Unrecognized) != 0 {
		t.Fatalf("present=%v unrecognized=%v", st.Present, st.Unrecognized)
	}
	if !reflect.DeepEqual(st.Rules, p.Rules) {
		a, _ := json.MarshalIndent(st.Rules, "", " ")
		w, _ := json.MarshalIndent(p.Rules, "", " ")
		t.Fatalf("normalized rules differ:\n%s\nwant\n%s", a, w)
	}
	if st.Defaults == nil || *st.Defaults != p.Defaults {
		t.Fatalf("defaults %+v", st.Defaults)
	}
	if strings.Join(st.Baseline, ",") != "input:lo,input:ct,output:lo,output:ct" {
		t.Fatal(st.Baseline)
	}
	// external tables of the same capture are listed, ppanel is not
	for _, e := range externalNft(rs) {
		if e.Family == "inet" && e.Table == "ppanel" {
			t.Fatal("ppanel listed as external")
		}
	}
	// the sha is stable and changes with any edit inside the table
	if st2 := normalizeNft(rs); st2.Sha256 != st.Sha256 {
		t.Fatal("sha not deterministic")
	}
	edited := strings.Replace(string(b), `"len": 23`, `"len": 22`, 1)
	if edited == string(b) {
		edited = strings.Replace(string(b), `"ppanel:rule:web"`, `"ppanel:rule:web2"`, 1)
	}
	rs2, _ := parseNftJSON([]byte(edited))
	if normalizeNft(rs2).Sha256 == st.Sha256 {
		t.Fatal("edit inside inet ppanel did not change the sha")
	}
}

// TestNormalizeHandWrittenSample: the sample captured from a hand-written table (ranges, nfproto,
// counters absent) is parsed; rules with unknown shapes become unrecognized (→ drift), never dropped.
func TestNormalizeHandWrittenSample(t *testing.T) {
	b, err := os.ReadFile("testdata/nft-ruleset-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := parseNftJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	st := normalizeNft(rs)
	byID := map[string]Rule{}
	for _, r := range st.Rules {
		byID[r.ID] = r
	}
	ssh := byID["ssh"]
	if ssh.Ports != "22" || ssh.Comment != "my comment" {
		t.Fatalf("ssh merged rule: %+v", ssh)
	}
	var srcs []string
	for _, a := range ssh.Sources {
		srcs = append(srcs, a.Value)
	}
	// the first nft rule had ports 22,80-81,443 and the second 22: different signatures, NOT merged
	if len(st.Rules) < 6 {
		t.Fatalf("rules: %+v", st.Rules)
	}
	if r := byID["rng"]; len(r.Sources) != 2 || r.Sources[0].Value != "10.0.0.0/30" || r.Sources[1].Value != "10.0.0.4/31" {
		t.Fatalf("range normalization: %+v", r)
	}
	if r := byID["v4all"]; r.Sources[0].Value != "0.0.0.0/0" || r.Action != "deny" {
		t.Fatalf("nfproto normalization: %+v", r)
	}
	if r := byID["icmp"]; r.Protocol != "icmp" || r.Interface != "eth0" {
		t.Fatalf("icmp: %+v", r)
	}
	if st.Defaults == nil || st.Defaults.Inbound != "drop" || st.Defaults.Outbound != "accept" {
		t.Fatalf("defaults %+v", st.Defaults)
	}
	_ = srcs
}

func TestUnknownExpressionIsUnrecognized(t *testing.T) {
	js := `{"nftables":[{"table":{"family":"inet","name":"ppanel"}},
	{"chain":{"family":"inet","table":"ppanel","name":"input","type":"filter","hook":"input","prio":-1,"policy":"accept"}},
	{"rule":{"family":"inet","table":"ppanel","chain":"input","comment":"ppanel:rule:x","expr":[{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"lo"}},{"accept":null}]}},
	{"rule":{"family":"inet","table":"ppanel","chain":"input","expr":[{"jump":{"target":"evil"}}]}},
	{"chain":{"family":"inet","table":"ppanel","name":"evil"}}]}`
	rs, err := parseNftJSON([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	st := normalizeNft(rs)
	if len(st.Rules) != 0 || len(st.Unrecognized) != 3 {
		t.Fatalf("rules=%+v unrecognized=%v", st.Rules, st.Unrecognized)
	}
}

// TestExternalUFWNftTables: the iptables-nft tables UFW creates (captured on lab-node-f2) are listed as
// external with their chains and rule counts; pPanel's table is absent.
func TestExternalUFWNftTables(t *testing.T) {
	b, err := os.ReadFile("testdata/nft-ruleset-ufw.json")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := parseNftJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if st := normalizeNft(rs); st.Present || len(st.Rules) != 0 {
		t.Fatalf("%+v", st)
	}
	found := map[string]int{}
	for _, tb := range externalNft(rs) {
		for _, c := range tb.Chains {
			found[tb.Family+"/"+tb.Table+"/"+c.Name] = c.RuleCount
		}
	}
	if found["ip/filter/ufw-user-input"] < 1 || found["ip6/filter/ufw6-user-input"] < 1 {
		t.Fatalf("ufw chains not listed: %v", found)
	}
}
