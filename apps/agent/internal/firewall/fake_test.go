package firewall

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
)

// fakeHost emulates nft and ufw for the manager tests.
//
// nft: the state is the text of table inet ppanel (or absent). `nft -f F` strips the replace prefix and
// stores the rest; `nft -s -j list ruleset` returns the external table `ip filter` plus, when present,
// table inet ppanel with one rule whose comment carries a hash of the stored text (so every distinct
// state has a distinct normalized sha and identical states have identical shas).
//
// ufw: an in-memory tuple list mirrored into <dir>/user.rules and user6.rules; prepend / delete N /
// status numbered / reload / version / status behave like ufw 0.36.
type fakeHost struct {
	t   *testing.T
	mu  sync.Mutex
	dir string
	// nft
	nftPresent bool
	nftText    string
	failApply  int // fail the next N `nft -f` (not -c)
	failCheck  bool
	applies    int
	// ufw
	ufwActive bool
	tuples    []fakeTuple
	ufwCalls  []string
	failUFW   string // fail ufw commands whose argv contains this
	skipOn    string // prepends whose argv contains this print "Skipping inserting existing rule"
}

type fakeTuple struct {
	v6                                       bool
	action, proto, dport, dst, src, dir, cmt string
}

func newFakeHost(t *testing.T) (*fakeHost, *Host) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeHost{t: t, dir: dir}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"nft", "ufw"} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/false\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ufwDir := filepath.Join(dir, "ufw")
	if err := os.Mkdir(ufwDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f.writeUFWFiles()
	h := &Host{Exec: f, NftBinary: filepath.Join(bin, "nft"), UFWBinary: filepath.Join(bin, "ufw"),
		IptablesBinary: filepath.Join(bin, "missing"), UFWDir: ufwDir}
	return f, h
}

func (f *fakeHost) Run(_ context.Context, binary string, args []string, _ time.Duration, _ int) (execx.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch filepath.Base(binary) {
	case "nft":
		return f.nft(args)
	case "ufw":
		return f.ufw(args)
	}
	return execx.Result{ExitCode: 127, Stderr: []byte("not found")}, nil
}

func ok(out string) (execx.Result, error) { return execx.Result{Stdout: []byte(out)}, nil }
func fail(msg string) (execx.Result, error) {
	return execx.Result{ExitCode: 1, Stderr: []byte(msg)}, nil
}

func (f *fakeHost) nft(args []string) (execx.Result, error) {
	a := strings.Join(args, " ")
	switch {
	case a == "--version":
		return ok("nftables v1.0.9 (Old Doc Yak #3)\n")
	case a == "list tables":
		return ok("table ip filter\n")
	case a == "-s -j list ruleset":
		return ok(f.rulesetJSON())
	case a == "-s list ruleset":
		return ok("table ip filter {}\n" + f.nftText)
	case a == "-s list table inet ppanel":
		if !f.nftPresent {
			return fail("Error: No such file or directory")
		}
		return ok(f.nftText)
	case len(args) == 3 && args[0] == "-c" && args[1] == "-f":
		if f.failCheck {
			return fail("Error: syntax error")
		}
		return ok("")
	case len(args) == 2 && args[0] == "-f":
		b, err := os.ReadFile(args[1])
		if err != nil {
			return fail(err.Error())
		}
		if f.failApply > 0 {
			f.failApply--
			return fail("Error: Could not process rule: Operation not permitted")
		}
		f.applies++
		rest := strings.TrimPrefix(string(b), nftReplacePrefix)
		if rest == string(b) {
			return fail("fake nft: script without replace prefix")
		}
		f.nftText = strings.TrimSpace(rest)
		f.nftPresent = f.nftText != ""
		return ok("")
	}
	return fail("fake nft: unsupported " + a)
}

func (f *fakeHost) rulesetJSON() string {
	objs := []any{
		map[string]any{"metainfo": map[string]any{"version": "1.0.9"}},
		map[string]any{"table": map[string]any{"family": "ip", "name": "filter"}},
		map[string]any{"chain": map[string]any{"family": "ip", "table": "filter", "name": "INPUT", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
		map[string]any{"rule": map[string]any{"family": "ip", "table": "filter", "chain": "INPUT", "expr": []any{map[string]any{"accept": nil}}}},
	}
	if f.nftPresent {
		h := fmt.Sprintf("%x", len(f.nftText)) + "-" + hex.EncodeToString([]byte(f.nftText))[:16] + strconv.Itoa(len(strings.Split(f.nftText, "\n")))
		objs = append(objs,
			map[string]any{"table": map[string]any{"family": "inet", "name": "ppanel"}},
			map[string]any{"chain": map[string]any{"family": "inet", "table": "ppanel", "name": "input", "type": "filter", "hook": "input", "prio": -1, "policy": "accept"}},
			map[string]any{"rule": map[string]any{"family": "inet", "table": "ppanel", "chain": "input", "comment": "state:" + h + ":" + shaOf(f.nftText),
				"expr": []any{map[string]any{"accept": nil}}}})
	}
	b, _ := json.Marshal(map[string]any{"nftables": objs})
	return string(b)
}

func shaOf(s string) string { return hex.EncodeToString([]byte(fmt.Sprint(len(s), s)))[:40] }

func (f *fakeHost) writeUFWFiles() {
	var v4, v6 strings.Builder
	v4.WriteString("*filter\n### RULES ###\n")
	v6.WriteString("*filter\n### RULES ###\n")
	for _, t := range f.tuples {
		line := fmt.Sprintf("### tuple ### %s %s %s %s any %s %s", t.action, t.proto, t.dport, t.dst, t.src, t.dir)
		if t.cmt != "" {
			line += " comment=" + hex.EncodeToString([]byte(t.cmt))
		}
		if t.v6 {
			v6.WriteString(line + "\n-A ufw6-user-input -j ACCEPT\n")
		} else {
			v4.WriteString(line + "\n-A ufw-user-input -j ACCEPT\n")
		}
	}
	v4.WriteString("### END RULES ###\nCOMMIT\n")
	v6.WriteString("### END RULES ###\nCOMMIT\n")
	_ = os.WriteFile(filepath.Join(f.dir, "ufw", "user.rules"), []byte(v4.String()), 0o640)
	_ = os.WriteFile(filepath.Join(f.dir, "ufw", "user6.rules"), []byte(v6.String()), 0o640)
}

// readUFWFiles reloads the tuple list from the files (after a snapshot restore + `ufw reload`).
func (f *fakeHost) readUFWFiles() {
	v4, _ := os.ReadFile(filepath.Join(f.dir, "ufw", "user.rules"))
	v6, _ := os.ReadFile(filepath.Join(f.dir, "ufw", "user6.rules"))
	f.tuples = nil
	for _, t := range append(parseUFWTuples(v4, false), parseUFWTuples(v6, true)...) {
		dir := t.Direction
		if t.Iface != "" {
			dir += "_" + t.Iface
		}
		f.tuples = append(f.tuples, fakeTuple{t.V6, t.Action, t.Proto, t.DPort, t.Dst, t.Src, dir, t.Comment})
	}
}

func (f *fakeHost) ordered() []fakeTuple {
	var v4, v6 []fakeTuple
	for _, t := range f.tuples {
		if t.v6 {
			v6 = append(v6, t)
		} else {
			v4 = append(v4, t)
		}
	}
	return append(v4, v6...)
}

func (f *fakeHost) ufw(args []string) (execx.Result, error) {
	a := strings.Join(args, " ")
	f.ufwCalls = append(f.ufwCalls, a)
	if f.failUFW != "" && strings.Contains(a, f.failUFW) {
		return fail("ERROR: fake failure")
	}
	switch {
	case a == "version":
		return ok("ufw 0.36.2\nCopyright 2008-2023 Canonical Ltd.\n")
	case a == "status":
		if f.ufwActive {
			return ok("Status: active\n")
		}
		return ok("Status: inactive\n")
	case a == "status numbered":
		var b strings.Builder
		b.WriteString("Status: active\n\n     To                         Action      From\n     --                         ------      ----\n")
		for i, t := range f.ordered() {
			fmt.Fprintf(&b, "[%2d] %s %s %s %s", i+1, t.dport, strings.ToUpper(t.action), t.dir, t.src)
			if t.cmt != "" {
				b.WriteString(" # " + t.cmt)
			}
			b.WriteString("\n")
		}
		return ok(b.String())
	case a == "reload":
		f.readUFWFiles()
		return ok("Firewall reloaded\n")
	case len(args) == 3 && args[0] == "--force" && args[1] == "delete":
		n, _ := strconv.Atoi(args[2])
		ord := f.ordered()
		if n < 1 || n > len(ord) {
			return fail("ERROR: Could not find rule")
		}
		victim := ord[n-1]
		for i, t := range f.tuples {
			if t == victim {
				f.tuples = append(f.tuples[:i], f.tuples[i+1:]...)
				break
			}
		}
		f.writeUFWFiles()
		return ok("Rule deleted\n")
	case len(args) > 0 && args[0] == "prepend" && f.skipOn != "" && strings.Contains(a, f.skipOn):
		return ok("Skipping inserting existing rule\n")
	case len(args) > 0 && args[0] == "prepend":
		t := fakeTuple{action: args[1], dir: args[2], proto: "any", dport: "any"}
		src, dst := "any", "any"
		for i := 3; i < len(args); i++ {
			switch args[i] {
			case "on":
				t.dir += "_" + args[i+1]
				i++
			case "proto":
				t.proto = args[i+1]
				i++
			case "from":
				src = args[i+1]
				i++
			case "to":
				dst = args[i+1]
				i++
			case "port":
				t.dport = args[i+1]
				i++
			case "comment":
				t.cmt = args[i+1]
				i++
			default:
				return fail("fake ufw: bad arg " + args[i])
			}
		}
		fam := func(s string) int {
			if s == "any" {
				return 0
			}
			if p, err := netip.ParsePrefix(s); err == nil {
				if p.Addr().Is4() {
					return 4
				}
				return 6
			}
			return -1
		}
		fs, fd := fam(src), fam(dst)
		var add []fakeTuple
		for _, v6 := range []bool{false, true} {
			want := 4
			if v6 {
				want = 6
			}
			if (fs != 0 && fs != want) || (fd != 0 && fd != want) {
				continue
			}
			tt := t
			tt.v6 = v6
			tt.src, tt.dst = src, dst
			if src == "any" {
				tt.src = map[bool]string{false: "0.0.0.0/0", true: "::/0"}[v6]
			}
			if dst == "any" {
				tt.dst = map[bool]string{false: "0.0.0.0/0", true: "::/0"}[v6]
			}
			add = append(add, tt)
		}
		f.tuples = append(add, f.tuples...)
		f.writeUFWFiles()
		return ok("Rule inserted\n")
	}
	return fail("fake ufw: unsupported " + a)
}

func (f *fakeHost) state() (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nftPresent, f.nftText
}
