package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
)

// tsFormat is a fixed-width UTC timestamp (lexicographic order = time order).
const tsFormat = "2006-01-02T15:04:05.000Z07:00"

// ProbeOutcome is the post-apply probe of the Center (TLS + GET /agent/v1/ping over the active path).
type ProbeOutcome struct {
	OK        bool   `json:"ok"`
	URL       string `json:"url,omitempty"`
	Path      string `json:"path,omitempty"`
	LatencyMs *int64 `json:"latencyMs,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Manager runs the firewall jobs. It is used by the agent (handlers) and by the detached
// `ppanel-agent firewall-watchdog` process (watchdog.go).
type Manager struct {
	StateDir string
	Host     *Host
	// Probe probes the Center after an apply (5 s). nil = the probe fails (fail closed → restore).
	Probe func(ctx context.Context, probeURL string) ProbeOutcome
	// SpawnWatchdog starts `ppanel-agent firewall-watchdog --state-dir … --apply-id …` outside the agent's
	// lifetime: a transient systemd unit under systemd, else a setsid child (Spawner.Spawn).
	SpawnWatchdog func(stateDir, applyID string) (WatchdogStart, error)
	// WatchdogReadyTimeout bounds the wait for a spawned watchdog to hold its lock (default 5 s).
	WatchdogReadyTimeout time.Duration
	Now                  func() time.Time
	Log                  *slog.Logger

	mu          sync.Mutex // serializes apply / confirm / rollback / reconcile in this process
	cleanupMu   sync.Mutex // NOT mu: the heartbeat must never wait for a long (UFW) apply
	lastCleanup time.Time
	detected    *Backends
	detectedAt  time.Time
	stOnce      sync.Once
	st          *store
	stErr       error
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, nil))
}

func (m *Manager) store() (*store, error) {
	m.stOnce.Do(func() { m.st, m.stErr = newStore(m.StateDir) })
	return m.st, m.stErr
}

func jerr(code, format string, a ...any) *jobs.Error { return jobs.Errorf(code, format, a...) }

// ---------------- inspect ----------------

// External is the inspect `external` block (never modified by pPanel).
type External struct {
	Nftables           []ExternalTable   `json:"nftables"`
	UFW                []ExternalUFWRule `json:"ufw"`
	IptablesSaveSha256 *string           `json:"iptablesSaveSha256"`
}

// Inspection is the firewall.inspect result (contract §4).
type Inspection struct {
	InspectedAt string      `json:"inspectedAt"`
	Backends    Backends    `json:"backends"`
	Backend     *string     `json:"backend"`
	Ppanel      PpanelState `json:"ppanel"`
	External    External    `json:"external"`
	RawSha256   string      `json:"rawSha256"`
	Firewall    Report      `json:"firewall"`
}

// ppanelState observes pPanel's own objects on backend.
func (m *Manager) ppanelState(ctx context.Context, backend string) (PpanelState, *nftRuleset, []ExternalUFWRule, error) {
	switch backend {
	case backendNftables:
		js, err := m.Host.NftRulesetJSON(ctx)
		if err != nil {
			return PpanelState{}, nil, nil, err
		}
		rs, err := parseNftJSON(js)
		if err != nil {
			return PpanelState{}, nil, nil, err
		}
		return normalizeNft(rs), rs, nil, nil
	case backendUFW:
		v4, v6, err := m.Host.UFWRulesFiles()
		if err != nil {
			return PpanelState{}, nil, nil, err
		}
		st, ext := normalizeUFW(v4, v6)
		return st, nil, ext, nil
	}
	return PpanelState{}, nil, nil, fmt.Errorf("unknown backend %q", backend)
}

// Inspect is firewall.inspect (read-only). backend "" = the detected backend.
func (m *Manager) Inspect(ctx context.Context, backend string) (*Inspection, error) {
	b := m.Host.Detect(ctx)
	out := &Inspection{InspectedAt: m.now().UTC().Format(tsFormat), Backends: b,
		Ppanel:   PpanelState{Rules: []Rule{}, Baseline: []string{}, Unrecognized: []string{}},
		External: External{Nftables: []ExternalTable{}, UFW: []ExternalUFWRule{}}}
	if backend == "" && b.Selected != nil {
		backend = *b.Selected
	}
	raw := sha256.New()
	if b.Nftables.Available {
		js, err := m.Host.NftRulesetJSON(ctx)
		if err != nil {
			return nil, jerr(CodeInspectFailed, "%v", err)
		}
		rs, err := parseNftJSON(js)
		if err != nil {
			return nil, jerr(CodeInspectFailed, "%v", err)
		}
		out.External.Nftables = externalNft(rs)
		if txt, err := m.Host.NftRulesetText(ctx); err == nil {
			raw.Write(txt)
		}
		if backend == backendNftables {
			out.Ppanel = normalizeNft(rs)
		}
	}
	raw.Write([]byte("\n--ufw--\n"))
	if b.UFW.Available {
		if v4, v6, err := m.Host.UFWRulesFiles(); err == nil {
			raw.Write(v4)
			raw.Write(v6)
			st, ext := normalizeUFW(v4, v6)
			out.External.UFW = ext
			if backend == backendUFW {
				out.Ppanel = st
			}
		} else if backend == backendUFW {
			return nil, jerr(CodeInspectFailed, "%v", err)
		}
	}
	if backend == backendNftables && !b.Nftables.Available || backend == backendUFW && !b.UFW.Available {
		backend = ""
	}
	if backend != "" {
		out.Backend = &backend
		out.Ppanel.Backend = backend
	}
	out.External.IptablesSaveSha256 = m.Host.IptablesSaveSha(ctx)
	out.RawSha256 = hex.EncodeToString(raw.Sum(nil))
	if st, err := m.store(); err == nil {
		out.Firewall = st.report()
	}
	return out, nil
}

// ---------------- apply ----------------

// ApplyResult is the firewall.apply / firewall.restore job output.
type ApplyResult struct {
	ApplyID        string        `json:"applyId"`
	Backend        string        `json:"backend"`
	Status         string        `json:"status"` // pending_confirm | rolled_back
	Reason         string        `json:"reason,omitempty"`
	AppliedSha256  string        `json:"appliedSha256"`
	PreviousSha256 string        `json:"previousSha256"`
	Deadline       string        `json:"deadline"`
	WatchdogPid    int           `json:"watchdogPid"`
	WatchdogMode   string        `json:"watchdogMode"` // systemd | detached
	WatchdogUnit   string        `json:"watchdogUnit,omitempty"`
	Probe          *ProbeOutcome `json:"probe"`
	RenderedRules  int           `json:"renderedRules"`
	Restore        *Outcome      `json:"restore,omitempty"`
}

func (m *Manager) backendAvailable(ctx context.Context, backend string) error {
	b := m.Host.Detect(ctx)
	switch backend {
	case backendNftables:
		if !b.Nftables.Available {
			return jerr(CodeBackendUnavailable, "nftables is not available on this host")
		}
	case backendUFW:
		if !b.UFW.Available || !b.UFW.Active {
			return jerr(CodeBackendUnavailable, "ufw is not installed or not active on this host")
		}
	default:
		if b.Selected == nil {
			return jerr(CodeBackendUnavailable, "no firewall backend (nftables/ufw) is available on this host")
		}
	}
	return nil
}

// Apply is firewall.apply (and firewall.restore with p.Backend possibly empty).
func (m *Manager) Apply(ctx context.Context, p ApplyParams) (*ApplyResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.store()
	if err != nil {
		return nil, jerr(CodeSnapshotFailed, "firewall state dir: %v", err)
	}
	// re-delivered job: the stored result is authoritative (never applies twice)
	if st.exists(p.ApplyID) {
		d, _ := st.dir(p.ApplyID)
		var prev ApplyResult
		if err := readJSON(d, fileResult, &prev); err == nil {
			if o, _ := readOutcome(d); o != nil && prev.Status == statusPendingConfirm {
				prev.Status, prev.Reason = o.Status, o.Reason
			}
			return &prev, nil
		}
		return nil, jerr(CodeApplyPending, "apply %s already exists without a result", p.ApplyID)
	}
	m.reconcileLocked(ctx)
	for _, pe := range st.report().Pending {
		return nil, jerr(CodeApplyPending, "apply %s is still pending (deadline %s): confirm or roll it back first", pe.ApplyID, pe.Deadline)
	}
	backend := p.Backend
	if backend == "" {
		if b := m.Host.Detect(ctx); b.Selected != nil {
			backend = *b.Selected
		}
	}
	if err := m.backendAvailable(ctx, backend); err != nil {
		return nil, err
	}
	if backend == backendUFW {
		if err := ufwSupports(p.Rules, p.Defaults); err != nil {
			return nil, err
		}
	}
	// 1. drift guard
	prevState, _, _, err := m.ppanelState(ctx, backend)
	if err != nil {
		return nil, jerr(CodeInspectFailed, "%v", err)
	}
	if p.ExpectedPpanelSha256 != nil && *p.ExpectedPpanelSha256 != prevState.Sha256 {
		e := jerr(CodeDrift, "pPanel's own firewall objects changed since the last observation; nothing was changed")
		e.Details = map[string]any{"expectedPpanelSha256": *p.ExpectedPpanelSha256, "observedPpanelSha256": prevState.Sha256}
		return nil, e
	}
	// render (+ nft -c) BEFORE anything is armed or changed
	var nftScript string
	var ufwCmds [][]string
	rendered := 0
	switch backend {
	case backendNftables:
		s, n, err := RenderNftTable(p.Rules, p.Defaults)
		if err != nil {
			return nil, jerr(CodeRenderInvalid, "%v", err)
		}
		nftScript, rendered = nftReplacePrefix+s, n
	case backendUFW:
		c, err := RenderUFW(p.Rules, p.Defaults)
		if err != nil {
			var je *jobs.Error
			if errors.As(err, &je) {
				return nil, je
			}
			return nil, jerr(CodeRenderInvalid, "%v", err)
		}
		ufwCmds, rendered = c, len(c)
	}
	dir, err := st.create(p.ApplyID)
	if err != nil {
		return nil, jerr(CodeSnapshotFailed, "create snapshot dir: %v", err)
	}
	abort := func(e *jobs.Error) (*ApplyResult, error) {
		_ = os.RemoveAll(dir) // nothing was changed and no watchdog is armed
		return nil, e
	}
	if backend == backendNftables {
		if err := writeFile(dir, fileDesired, []byte(nftScript)); err != nil {
			return abort(jerr(CodeSnapshotFailed, "%v", err))
		}
		if err := m.Host.NftCheckFile(ctx, filepath.Join(dir, fileDesired)); err != nil {
			return abort(jerr(CodeRenderInvalid, "%v", err))
		}
	}
	// 1b. snapshot pPanel's current objects
	now := m.now().UTC()
	meta := applyMeta{ApplyID: p.ApplyID, Backend: backend, CreatedAt: now, RollbackAfterSec: p.RollbackAfterSec,
		PreviousSha256: prevState.Sha256, PreviousPresent: prevState.Present}
	switch backend {
	case backendNftables:
		txt, present, err := m.Host.NftTableText(ctx)
		if err != nil {
			return abort(jerr(CodeSnapshotFailed, "%v", err))
		}
		meta.PreviousPresent = present
		if present {
			if err := writeFile(dir, filePrevNft, txt); err != nil {
				return abort(jerr(CodeSnapshotFailed, "%v", err))
			}
		}
	case backendUFW:
		v4, v6, err := m.Host.UFWRulesFiles()
		if err != nil {
			return abort(jerr(CodeSnapshotFailed, "%v", err))
		}
		meta.UFWActive, meta.UFWHasV6 = true, v6 != nil
		if err := writeFile(dir, filePrevUFW4, v4); err != nil {
			return abort(jerr(CodeSnapshotFailed, "%v", err))
		}
		if v6 != nil {
			if err := writeFile(dir, filePrevUFW6, v6); err != nil {
				return abort(jerr(CodeSnapshotFailed, "%v", err))
			}
		}
	}
	// 2. arm the watchdog (deadline = now + rollbackAfterSec) and wait until it holds its lock
	meta.Deadline = now.Add(time.Duration(p.RollbackAfterSec) * time.Second)
	if err := writeJSON(dir, fileMeta, meta); err != nil {
		return abort(jerr(CodeSnapshotFailed, "%v", err))
	}
	lk, err := lockWait(dir, fileApplyLock)
	if err != nil {
		return abort(jerr(CodeSnapshotFailed, "apply lock: %v", err))
	}
	defer lk.Close()
	wd, err := m.spawnWatchdog(dir, p.ApplyID)
	if err != nil {
		return abort(jerr(CodeWatchdogFailed, "%v", err))
	}
	meta.WatchdogPid, meta.WatchdogMode, meta.WatchdogUnit = wd.Pid, wd.Mode, wd.Unit
	_ = writeJSON(dir, fileMeta, meta)
	res := &ApplyResult{ApplyID: p.ApplyID, Backend: backend, PreviousSha256: prevState.Sha256,
		Deadline: meta.Deadline.Format(time.RFC3339), WatchdogPid: wd.Pid, WatchdogMode: wd.Mode, WatchdogUnit: wd.Unit,
		RenderedRules: rendered}
	m.log().Info("firewall apply armed", "applyId", p.ApplyID, "backend", backend, "deadline", res.Deadline,
		"watchdogPid", wd.Pid, "watchdogMode", wd.Mode)
	// 3. apply
	var applyErr error
	switch backend {
	case backendNftables:
		applyErr = m.Host.NftApplyFile(ctx, filepath.Join(dir, fileDesired))
	case backendUFW:
		applyErr = m.applyUFW(ctx, ufwCmds)
	}
	if applyErr != nil {
		o := m.restoreLocked(ctx, dir, meta, reasonApplyFailed)
		codeOut := CodeApplyFailed
		var je *jobs.Error
		if errors.As(applyErr, &je) {
			codeOut = je.Code
		}
		e := jerr(codeOut, "apply failed and the previous pPanel objects were restored: %v", applyErr)
		if o.Status != statusRolledBack {
			e.Message = fmt.Sprintf("apply failed (%v) AND the restore failed: %s", applyErr, o.Error)
		}
		e.Details = map[string]any{"restore": o}
		return nil, e
	}
	after, _, _, err := m.ppanelState(ctx, backend)
	if err == nil {
		res.AppliedSha256 = after.Sha256
		meta.AppliedSha256 = after.Sha256
		_ = writeJSON(dir, fileMeta, meta)
	}
	// 4. post-apply probe of the Center over the active path (5 s)
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	probe := ProbeOutcome{Error: "NO_PROBER"}
	if m.Probe != nil {
		probe = m.Probe(pctx, p.ProbeURL)
	}
	cancel()
	res.Probe = &probe
	if !probe.OK {
		o := m.restoreLocked(ctx, dir, meta, reasonPostProbeFailed)
		res.Status, res.Reason, res.Restore = statusRolledBack, CodePostProbeFailed, &o
		m.log().Warn("firewall apply rolled back: post-apply probe failed", "applyId", p.ApplyID, "probeError", probe.Error)
	} else {
		res.Status = statusPendingConfirm
	}
	_ = writeJSON(dir, fileResult, res)
	return res, nil
}

func (m *Manager) applyUFW(ctx context.Context, cmds [][]string) error {
	status, err := m.Host.UFWRun(ctx, "status", "numbered")
	if err != nil {
		return err
	}
	for _, n := range taggedNumbers(status.Stdout) {
		if _, err := m.Host.UFWRun(ctx, "--force", "delete", strconv.Itoa(n)); err != nil {
			return err
		}
	}
	for _, c := range cmds {
		res, err := m.Host.UFWRun(ctx, c...)
		if err != nil {
			return err
		}
		// ufw silently skips a rule whose tuple (ignoring action/comment) already exists — typically an
		// operator's untagged rule. pPanel never edits that rule, so the desired state cannot be reached.
		if out := string(res.Stdout); strings.Contains(out, "Skipping") {
			e := jerr(CodeUFWConflict, "ufw refused a pPanel rule because an identical rule already exists (ufw: %s)",
				truncate(strings.TrimSpace(out), 200))
			e.Details = map[string]any{"ufwArgs": c}
			return e
		}
	}
	return nil
}

func (m *Manager) spawnWatchdog(dir, applyID string) (WatchdogStart, error) {
	if m.SpawnWatchdog == nil {
		return WatchdogStart{}, errors.New("no watchdog spawner configured")
	}
	wd, err := m.SpawnWatchdog(m.StateDir, applyID)
	if err != nil {
		return WatchdogStart{}, err
	}
	pid := wd.Pid
	wait := m.WatchdogReadyTimeout
	if wait <= 0 {
		wait = 5 * time.Second
	}
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if watchdogAlive(dir) {
			return wd, nil
		}
	}
	if pid > 1 {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	return WatchdogStart{}, fmt.Errorf("watchdog (%s, pid %d) did not start within %s", wd.Mode, pid, wait)
}

// ---------------- restore / outcome ----------------

// restoreLocked restores the snapshot of dir (caller holds apply.lock) and writes outcome.json.
func (m *Manager) restoreLocked(ctx context.Context, dir string, meta applyMeta, reason string) Outcome {
	if o, _ := readOutcome(dir); o != nil {
		return *o
	}
	o := Outcome{ApplyID: meta.ApplyID, Status: statusRolledBack, Reason: reason}
	var err error
	switch meta.Backend {
	case backendNftables:
		script := nftRemoveTable
		if meta.PreviousPresent {
			prev, rerr := readFile(dir, filePrevNft)
			if rerr != nil {
				err = fmt.Errorf("read snapshot: %v", rerr)
				break
			}
			script = nftReplacePrefix + string(prev)
		}
		if werr := writeFile(dir, fileRestore, []byte(script)); werr != nil {
			err = werr
			break
		}
		err = m.Host.NftApplyFile(ctx, filepath.Join(dir, fileRestore))
	case backendUFW:
		v4, rerr := readFile(dir, filePrevUFW4)
		if rerr != nil {
			err = fmt.Errorf("read snapshot: %v", rerr)
			break
		}
		var v6 []byte
		if meta.UFWHasV6 {
			if v6, rerr = readFile(dir, filePrevUFW6); rerr != nil {
				err = fmt.Errorf("read snapshot: %v", rerr)
				break
			}
		}
		if err = m.Host.UFWWriteRules(v4, v6, meta.UFWHasV6); err != nil {
			break
		}
		if meta.UFWActive {
			_, err = m.Host.UFWRun(ctx, "reload")
		}
	default:
		err = fmt.Errorf("unknown backend %q", meta.Backend)
	}
	if err != nil {
		o.Status, o.Reason, o.Error = statusFailed, reasonRestoreFailed, truncate(err.Error(), 1000)
	} else if st, _, _, serr := m.ppanelState(ctx, meta.Backend); serr == nil {
		v := st.Sha256 == meta.PreviousSha256
		o.RestoredSha256, o.Verified = st.Sha256, &v
	}
	o.At = m.now().UTC().Format(tsFormat)
	if werr := writeJSON(dir, fileOutcome, o); werr != nil {
		m.log().Error("firewall: cannot write outcome", "applyId", meta.ApplyID, "error", werr.Error())
	}
	m.log().Warn("firewall snapshot restored", "applyId", meta.ApplyID, "status", o.Status, "reason", reason, "error", o.Error)
	return o
}

// signalWatchdog wakes the watchdog of dir (it re-reads outcome/confirmed and exits). The pid is only
// signalled when /proc says it IS this apply's watchdog (no stray kill after pid reuse).
func signalWatchdog(dir string, meta applyMeta) {
	if meta.WatchdogPid <= 1 {
		return
	}
	cmd, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(meta.WatchdogPid), "cmdline"))
	if err != nil || !strings.Contains(string(cmd), "firewall-watchdog") || !strings.Contains(string(cmd), meta.ApplyID) {
		return
	}
	_ = syscall.Kill(meta.WatchdogPid, syscall.SIGTERM)
}

// ConfirmResult is the firewall.confirm / firewall.rollback output.
type ConfirmResult struct {
	ApplyID string `json:"applyId"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	At      string `json:"at,omitempty"`
}

func (m *Manager) openApply(applyID string) (string, applyMeta, error) {
	st, err := m.store()
	if err != nil {
		return "", applyMeta{}, jerr(CodeSnapshotFailed, "%v", err)
	}
	if !st.exists(applyID) {
		return "", applyMeta{}, jerr(CodeApplyUnknown, "no firewall apply %s on this host", applyID)
	}
	d, _ := st.dir(applyID)
	meta, err := readMeta(d)
	if err != nil {
		return "", applyMeta{}, jerr(CodeApplyUnknown, "apply %s has no readable meta: %v", applyID, err)
	}
	return d, meta, nil
}

// Confirm is firewall.confirm: marker + outcome committed + stop the watchdog. If the watchdog
// already restored, the result is rolled_back.
func (m *Manager) Confirm(_ context.Context, applyID string) (*ConfirmResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir, meta, err := m.openApply(applyID)
	if err != nil {
		return nil, err
	}
	lk, err := lockWait(dir, fileApplyLock)
	if err != nil {
		return nil, jerr(CodeSnapshotFailed, "apply lock: %v", err)
	}
	defer lk.Close()
	if o, _ := readOutcome(dir); o != nil {
		return &ConfirmResult{ApplyID: applyID, Status: o.Status, Reason: o.Reason, At: o.At}, nil
	}
	if err := writeFile(dir, fileConfirmed, []byte(m.now().UTC().Format(tsFormat)+"\n")); err != nil {
		return nil, jerr(CodeSnapshotFailed, "write confirmed marker: %v", err)
	}
	o := Outcome{ApplyID: applyID, Status: statusCommitted, Reason: reasonConfirmed, At: m.now().UTC().Format(tsFormat)}
	if err := writeJSON(dir, fileOutcome, o); err != nil {
		return nil, jerr(CodeSnapshotFailed, "write outcome: %v", err)
	}
	signalWatchdog(dir, meta)
	m.log().Info("firewall apply committed", "applyId", applyID)
	return &ConfirmResult{ApplyID: applyID, Status: statusCommitted, Reason: reasonConfirmed, At: o.At}, nil
}

// Rollback is firewall.rollback: restore the snapshot now (refused once committed).
func (m *Manager) Rollback(ctx context.Context, applyID string) (*ConfirmResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir, meta, err := m.openApply(applyID)
	if err != nil {
		return nil, err
	}
	lk, err := lockWait(dir, fileApplyLock)
	if err != nil {
		return nil, jerr(CodeSnapshotFailed, "apply lock: %v", err)
	}
	defer lk.Close()
	if o, _ := readOutcome(dir); o != nil {
		if o.Status == statusCommitted {
			return nil, jerr(CodeAlreadyCommitted, "apply %s was committed at %s; use firewall.restore with the previous rules", applyID, o.At)
		}
		return &ConfirmResult{ApplyID: applyID, Status: o.Status, Reason: o.Reason, At: o.At}, nil
	}
	o := m.restoreLocked(ctx, dir, meta, reasonRollbackRequested)
	signalWatchdog(dir, meta)
	if o.Status != statusRolledBack {
		e := jerr(CodeApplyFailed, "restore failed: %s", o.Error)
		e.Details = map[string]any{"outcome": o}
		return nil, e
	}
	return &ConfirmResult{ApplyID: applyID, Status: o.Status, Reason: o.Reason, At: o.At}, nil
}

// ---------------- heartbeat + start-up reconciliation ----------------

// Report returns the heartbeat `firewall` block (and removes snapshots older than 7 days, hourly).
func (m *Manager) Report() *Report {
	st, err := m.store()
	if err != nil {
		return nil
	}
	if now := m.now(); now.Sub(m.lastCleanupTime()) > time.Hour {
		m.setLastCleanup(now)
		if rm := st.cleanup(now); len(rm) > 0 {
			m.log().Info("firewall snapshots removed (older than 7 days)", "applyIds", rm)
		}
	}
	r := st.report()
	r.Backends = m.cachedDetect()
	return &r
}

// detectTTL bounds how often the heartbeat re-runs backend detection (nft/ufw/iptables invocations).
const detectTTL = 5 * time.Minute

func (m *Manager) cachedDetect() *Backends {
	if m.Host == nil {
		return nil
	}
	m.cleanupMu.Lock()
	if m.detected != nil && m.now().Sub(m.detectedAt) < detectTTL {
		b := *m.detected
		m.cleanupMu.Unlock()
		return &b
	}
	m.cleanupMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	b := m.Host.Detect(ctx)
	cancel()
	m.cleanupMu.Lock()
	m.detected, m.detectedAt = &b, m.now()
	m.cleanupMu.Unlock()
	return &b
}

func (m *Manager) lastCleanupTime() time.Time {
	m.cleanupMu.Lock()
	defer m.cleanupMu.Unlock()
	return m.lastCleanup
}

func (m *Manager) setLastCleanup(t time.Time) {
	m.cleanupMu.Lock()
	m.lastCleanup = t
	m.cleanupMu.Unlock()
}

// Reconcile runs at agent start-up: every pending apply whose watchdog is gone is resolved — a
// confirmed marker becomes `committed`, a passed deadline is restored now (AGENT_STARTUP_RESTORE),
// otherwise a new watchdog is armed. Outcomes then reach the Center in the next heartbeat.
func (m *Manager) Reconcile(ctx context.Context) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reconcileLocked(ctx)
}

func (m *Manager) reconcileLocked(ctx context.Context) []string {
	st, err := m.store()
	if err != nil {
		return nil
	}
	var actions []string
	for _, id := range st.entries() {
		d := filepath.Join(st.root, id)
		if o, _ := readOutcome(d); o != nil {
			continue
		}
		meta, err := readMeta(d)
		if err != nil || watchdogAlive(d) {
			continue
		}
		lk, err := lockWait(d, fileApplyLock)
		if err != nil {
			continue
		}
		switch {
		case fileExists(d, fileConfirmed):
			o := Outcome{ApplyID: id, Status: statusCommitted, Reason: reasonConfirmed, At: m.now().UTC().Format(tsFormat)}
			_ = writeJSON(d, fileOutcome, o)
			actions = append(actions, id+":committed")
		case !m.now().Before(meta.Deadline):
			o := m.restoreLocked(ctx, d, meta, reasonStartupRestore)
			actions = append(actions, id+":"+o.Status)
		default:
			if wd, err := m.SpawnWatchdogFor(d, id); err == nil {
				meta.WatchdogPid, meta.WatchdogMode, meta.WatchdogUnit = wd.Pid, wd.Mode, wd.Unit
				_ = writeJSON(d, fileMeta, meta)
				actions = append(actions, id+":watchdog-rearmed")
			} else {
				o := m.restoreLocked(ctx, d, meta, reasonStartupRestore)
				actions = append(actions, id+":"+o.Status)
			}
		}
		lk.Close()
	}
	if len(actions) > 0 {
		m.log().Warn("firewall start-up reconciliation", "actions", actions)
	}
	return actions
}

// SpawnWatchdogFor re-arms a watchdog for an existing apply directory.
func (m *Manager) SpawnWatchdogFor(dir, applyID string) (WatchdogStart, error) {
	return m.spawnWatchdog(dir, applyID)
}
