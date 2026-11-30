package firewall

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
	"github.com/ppanel/ppanel/apps/agent/internal/safefs"
)

// Host runs the fixed firewall binaries (nft, ufw, iptables) through execx (never a shell).
type Host struct {
	Exec execx.Executor
	// Binary overrides (absolute); empty = resolved from the fixed system directories.
	NftBinary, UFWBinary, IptablesBinary string
	// UFWDir is where user.rules / user6.rules live (default /etc/ufw).
	UFWDir string
}

const (
	cmdTimeout     = 30 * time.Second
	maxCmdOutput   = 8 << 20
	maxUFWRulesLen = 4 << 20
)

func (h *Host) ufwDir() string {
	if h.UFWDir != "" {
		return h.UFWDir
	}
	return "/etc/ufw"
}

func (h *Host) bin(name, override string) (string, bool) { return execx.Find(name, override) }

func (h *Host) run(ctx context.Context, bin string, args ...string) (execx.Result, error) {
	return h.Exec.Run(ctx, bin, args, cmdTimeout, maxCmdOutput)
}

// cmdErr formats a failed invocation (stderr truncated).
func cmdErr(what string, res execx.Result, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %v", what, err)
	}
	return fmt.Errorf("%s exited %d: %s", what, res.ExitCode, truncate(strings.TrimSpace(string(res.Stderr)), 500))
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// ---------------- detection (facts + inspect) ----------------

// NftInfo / UFWInfo / Backends are the contract §2 detection block.
type NftInfo struct {
	Available bool    `json:"available"`
	Version   *string `json:"version"`
}

type UFWInfo struct {
	Available bool    `json:"available"`
	Active    bool    `json:"active"`
	Version   *string `json:"version"`
}

type Backends struct {
	Nftables     NftInfo `json:"nftables"`
	UFW          UFWInfo `json:"ufw"`
	IptablesMode *string `json:"iptablesMode"`
	// Selected is the backend the Center should use: ufw if active, else nftables if available, else null.
	Selected *string `json:"selected"`
}

var (
	nftVersionRe = regexp.MustCompile(`nftables v([0-9][0-9A-Za-z.+~-]*)`)
	ufwVersionRe = regexp.MustCompile(`(?m)^ufw ([0-9][0-9A-Za-z.+~-]*)`)
)

// Detect reports nftables / ufw availability and the iptables mode. Never mutates anything.
func (h *Host) Detect(ctx context.Context) Backends {
	var b Backends
	if nft, ok := h.bin("nft", h.NftBinary); ok {
		if res, err := h.run(ctx, nft, "--version"); err == nil && res.ExitCode == 0 {
			if m := nftVersionRe.FindSubmatch(res.Stdout); m != nil {
				v := string(m[1])
				b.Nftables.Version = &v
			}
			// usable = we can actually read the ruleset (needs CAP_NET_ADMIN)
			if res, err := h.run(ctx, nft, "list", "tables"); err == nil && res.ExitCode == 0 {
				b.Nftables.Available = true
			}
		}
	}
	if ufw, ok := h.bin("ufw", h.UFWBinary); ok {
		if res, err := h.run(ctx, ufw, "version"); err == nil && res.ExitCode == 0 {
			b.UFW.Available = true
			if m := ufwVersionRe.FindSubmatch(res.Stdout); m != nil {
				v := string(m[1])
				b.UFW.Version = &v
			}
			if res, err := h.run(ctx, ufw, "status"); err == nil && res.ExitCode == 0 {
				b.UFW.Active = strings.HasPrefix(strings.TrimSpace(string(res.Stdout)), "Status: active")
			}
		}
	}
	if ipt, ok := h.bin("iptables", h.IptablesBinary); ok {
		if res, err := h.run(ctx, ipt, "-V"); err == nil && res.ExitCode == 0 {
			out := string(res.Stdout) + string(res.Stderr)
			var m string
			switch {
			case strings.Contains(out, "(nf_tables)"):
				m = "nft"
			case strings.Contains(out, "(legacy)"):
				m = "legacy"
			default:
				m = "legacy" // iptables < 1.8 has no mode suffix and is always legacy
			}
			b.IptablesMode = &m
		}
	}
	switch {
	case b.UFW.Active:
		s := backendUFW
		b.Selected = &s
	case b.Nftables.Available:
		s := backendNftables
		b.Selected = &s
	}
	return b
}

// ---------------- nftables operations ----------------

func (h *Host) nft() (string, error) {
	nft, ok := h.bin("nft", h.NftBinary)
	if !ok {
		return "", errors.New("nft binary not found")
	}
	return nft, nil
}

// NftRulesetJSON returns `nft -s -j list ruleset` (stateless: no counters).
func (h *Host) NftRulesetJSON(ctx context.Context) ([]byte, error) {
	nft, err := h.nft()
	if err != nil {
		return nil, err
	}
	res, err := h.run(ctx, nft, "-s", "-j", "list", "ruleset")
	if err != nil || res.ExitCode != 0 {
		return nil, cmdErr("nft -j list ruleset", res, err)
	}
	return res.Stdout, nil
}

// NftRulesetText returns `nft -s list ruleset` (raw sha only).
func (h *Host) NftRulesetText(ctx context.Context) ([]byte, error) {
	nft, err := h.nft()
	if err != nil {
		return nil, err
	}
	res, err := h.run(ctx, nft, "-s", "list", "ruleset")
	if err != nil || res.ExitCode != 0 {
		return nil, cmdErr("nft list ruleset", res, err)
	}
	return res.Stdout, nil
}

// NftTableText returns `nft -s list table inet ppanel`; present=false when the table does not exist.
func (h *Host) NftTableText(ctx context.Context) (text []byte, present bool, err error) {
	nft, err := h.nft()
	if err != nil {
		return nil, false, err
	}
	js, err := h.NftRulesetJSON(ctx)
	if err != nil {
		return nil, false, err
	}
	rs, err := parseNftJSON(js)
	if err != nil {
		return nil, false, err
	}
	for _, t := range rs.tables {
		if t.Family == nftFamily && t.Name == nftTable {
			present = true
		}
	}
	if !present {
		return nil, false, nil
	}
	res, err := h.run(ctx, nft, "-s", "list", "table", nftFamily, nftTable)
	if err != nil || res.ExitCode != 0 {
		return nil, false, cmdErr("nft list table inet ppanel", res, err)
	}
	return res.Stdout, true, nil
}

// NftCheckFile runs `nft -c -f path` (syntax + kernel validation, nothing applied).
func (h *Host) NftCheckFile(ctx context.Context, path string) error {
	nft, err := h.nft()
	if err != nil {
		return err
	}
	res, err := h.run(ctx, nft, "-c", "-f", path)
	if err != nil || res.ExitCode != 0 {
		return cmdErr("nft -c -f", res, err)
	}
	return nil
}

// NftApplyFile runs `nft -f path`: ONE transaction (all or nothing).
func (h *Host) NftApplyFile(ctx context.Context, path string) error {
	nft, err := h.nft()
	if err != nil {
		return err
	}
	res, err := h.run(ctx, nft, "-f", path)
	if err != nil || res.ExitCode != 0 {
		return cmdErr("nft -f", res, err)
	}
	return nil
}

// ---------------- ufw operations ----------------

func (h *Host) ufw() (string, error) {
	u, ok := h.bin("ufw", h.UFWBinary)
	if !ok {
		return "", errors.New("ufw binary not found")
	}
	return u, nil
}

// UFWRulesFiles reads user.rules and user6.rules (missing user6.rules = IPv6 disabled → empty).
func (h *Host) UFWRulesFiles() (v4, v6 []byte, err error) {
	v4, _, err = safefs.ReadFileNoFollow(filepath.Join(h.ufwDir(), "user.rules"), maxUFWRulesLen)
	if err != nil {
		return nil, nil, fmt.Errorf("read user.rules: %w", err)
	}
	v6, _, err = safefs.ReadFileNoFollow(filepath.Join(h.ufwDir(), "user6.rules"), maxUFWRulesLen)
	if errors.Is(err, os.ErrNotExist) {
		return v4, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read user6.rules: %w", err)
	}
	return v4, v6, nil
}

// UFWRun runs `ufw <args...>` (args come only from RenderUFW / fixed literals).
func (h *Host) UFWRun(ctx context.Context, args ...string) (execx.Result, error) {
	u, err := h.ufw()
	if err != nil {
		return execx.Result{}, err
	}
	res, err := h.run(ctx, u, args...)
	if err != nil || res.ExitCode != 0 {
		return res, cmdErr("ufw "+args[0], res, err)
	}
	return res, nil
}

// UFWActive reports `ufw status` == active.
func (h *Host) UFWActive(ctx context.Context) bool {
	u, err := h.ufw()
	if err != nil {
		return false
	}
	res, err := h.run(ctx, u, "status")
	return err == nil && res.ExitCode == 0 && strings.HasPrefix(strings.TrimSpace(string(res.Stdout)), "Status: active")
}

// UFWWriteRules atomically replaces user.rules / user6.rules (snapshot restore), 0640 root:root.
func (h *Host) UFWWriteRules(v4, v6 []byte, hasV6 bool) error {
	d, err := safefs.OpenDir(h.ufwDir())
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.WriteFileAtomic("user.rules", v4, 0o640, 0, 0, os.Geteuid() == 0); err != nil {
		return err
	}
	if hasV6 {
		return d.WriteFileAtomic("user6.rules", v6, 0o640, 0, 0, os.Geteuid() == 0)
	}
	return nil
}

// ---------------- iptables-save sha (external drift context only) ----------------

var counterRe = regexp.MustCompile(`\[\d+:\d+\]`)

// IptablesSaveSha returns the sha256 of `iptables-save` + `ip6tables-save` without comments/counters,
// or nil when unavailable.
func (h *Host) IptablesSaveSha(ctx context.Context) *string {
	var buf bytes.Buffer
	found := false
	for _, name := range []string{"iptables-save", "ip6tables-save"} {
		bin, ok := h.bin(name, "")
		if !ok {
			continue
		}
		res, err := h.run(ctx, bin)
		if err != nil || res.ExitCode != 0 {
			continue
		}
		found = true
		sc := bufio.NewScanner(bytes.NewReader(res.Stdout))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			l := sc.Text()
			if strings.HasPrefix(l, "#") {
				continue
			}
			buf.WriteString(counterRe.ReplaceAllString(l, "[0:0]") + "\n")
		}
	}
	if !found {
		return nil
	}
	sum := sha256.Sum256(buf.Bytes())
	s := hex.EncodeToString(sum[:])
	return &s
}
