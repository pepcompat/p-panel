package firewall

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
)

// harness: a Manager for the "agent" and an in-process watchdog (goroutine running RunWatchdog with its
// own Manager on the same state dir and host). shift moves the watchdog's clock forward.
type harness struct {
	t     *testing.T
	f     *fakeHost
	m     *Manager
	dir   string
	shift atomic.Int64
	probe atomic.Bool
	wg    sync.WaitGroup
	ctx   context.Context
	stop  context.CancelFunc
	spawn atomic.Bool // false = the spawner "fails to start" (no watchdog)
}

func newHarness(t *testing.T) *harness {
	f, host := newFakeHost(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, f: f, dir: dir}
	h.ctx, h.stop = context.WithCancel(context.Background())
	h.probe.Store(true)
	h.spawn.Store(true)
	now := func() time.Time { return time.Now().Add(time.Duration(h.shift.Load())) }
	quiet := slog.New(slog.NewJSONHandler(io.Discard, nil))
	h.m = &Manager{StateDir: h.dir, Host: host, Now: now, WatchdogReadyTimeout: 2 * time.Second, Log: quiet,
		Probe: func(context.Context, string) ProbeOutcome {
			if h.probe.Load() {
				return ProbeOutcome{OK: true, URL: "https://center:4443", Path: "public"}
			}
			return ProbeOutcome{Error: "DIAL_TIMEOUT"}
		}}
	h.m.SpawnWatchdog = func(stateDir, applyID string) (WatchdogStart, error) {
		if !h.spawn.Load() {
			return WatchdogStart{Pid: 999999, Mode: WatchdogModeDetached}, nil // "started" but never takes the lock
		}
		wd := &Manager{StateDir: stateDir, Host: host, Now: now, Log: quiet}
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			if err := wd.RunWatchdog(h.ctx, applyID); err != nil && err != context.Canceled {
				t.Errorf("watchdog: %v", err)
			}
		}()
		return WatchdogStart{Pid: 1, Mode: WatchdogModeDetached}, nil // pid 1 is never signalled
	}
	t.Cleanup(func() { h.stop(); h.wg.Wait() })
	return h
}

func (h *harness) params(id string, rules string, expected *string) ApplyParams {
	h.t.Helper()
	m := map[string]any{"applyId": id, "backend": "nftables", "defaults": map[string]any{"inbound": "drop", "outbound": "accept"},
		"rollbackAfterSec": 30, "center": map[string]any{"probeUrl": "https://center:4443"}}
	var rs any
	_ = json.Unmarshal([]byte(rules), &rs)
	m["rules"] = rs
	if expected != nil {
		m["expectedPpanelSha256"] = *expected
	}
	b, _ := json.Marshal(m)
	p, err := DecodeApply(b, false)
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

const rulesA = `[{"id":"ssh","direction":"in","action":"allow","protocol":"tcp","ports":"22","sources":[{"kind":"cidr","value":"172.20.0.1"}]}]`
const rulesB = `[{"id":"ssh","direction":"in","action":"allow","protocol":"tcp","ports":"22"},{"id":"web","direction":"in","action":"allow","protocol":"tcp","ports":"80,443"}]`

func (h *harness) waitOutcome(id string, d time.Duration) *Outcome {
	h.t.Helper()
	dir := filepath.Join(h.dir, "firewall", id)
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if o, _ := readOutcome(dir); o != nil {
			return o
		}
	}
	h.t.Fatalf("no outcome for %s", id)
	return nil
}

func jcode(err error) string {
	if je, ok := err.(*jobs.Error); ok {
		return je.Code
	}
	return ""
}

func TestApplyConfirmCommitted(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	res, err := h.m.Apply(ctx, h.params("ap1", rulesA, nil))
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != statusPendingConfirm || res.AppliedSha256 == "" || res.PreviousSha256 == res.AppliedSha256 || !res.Probe.OK {
		t.Fatalf("%+v", res)
	}
	present, text := h.f.state()
	if !present || !strings.Contains(text, `ppanel:rule:ssh`) {
		t.Fatalf("not applied: %q", text)
	}
	// snapshot dir/file permissions
	d := filepath.Join(h.dir, "firewall", "ap1")
	if fi, _ := os.Stat(d); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir perm %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(d, fileMeta)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("meta perm %v", fi.Mode().Perm())
	}
	rep := h.m.Report()
	if len(rep.Pending) != 1 || rep.Pending[0].ApplyID != "ap1" {
		t.Fatalf("report %+v", rep)
	}
	c, err := h.m.Confirm(ctx, "ap1")
	if err != nil || c.Status != statusCommitted {
		t.Fatalf("%+v %v", c, err)
	}
	h.stop()
	h.wg.Wait() // the watchdog exits on the outcome
	if present2, text2 := h.f.state(); !present2 || text2 != text {
		t.Fatal("state changed after confirm")
	}
	// past the deadline nothing is restored any more
	h.shift.Store(int64(time.Hour))
	if acts := h.m.Reconcile(ctx); len(acts) != 0 {
		t.Fatalf("reconcile acted on a committed apply: %v", acts)
	}
	rep = h.m.Report()
	if len(rep.Pending) != 0 || len(rep.Outcomes) != 1 || rep.Outcomes[0].Status != statusCommitted {
		t.Fatalf("report %+v", rep)
	}
	// re-delivered apply job returns the stored result, never re-applies
	n := h.f.applies
	again, err := h.m.Apply(ctx, h.params("ap1", rulesB, nil))
	if err != nil || again.ApplyID != "ap1" || h.f.applies != n {
		t.Fatalf("redelivery re-applied: %+v %v", again, err)
	}
	// rollback after commit is refused
	if _, err := h.m.Rollback(ctx, "ap1"); jcode(err) != CodeAlreadyCommitted {
		t.Fatal(err)
	}
}

func TestWatchdogRestoresAtDeadline(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	// previous state: rulesB committed
	if _, err := h.m.Apply(ctx, h.params("base", rulesB, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.Confirm(ctx, "base"); err != nil {
		t.Fatal(err)
	}
	_, before := h.f.state()
	res, err := h.m.Apply(ctx, h.params("ap2", rulesA, nil))
	if err != nil || res.Status != statusPendingConfirm {
		t.Fatal(res, err)
	}
	if _, during := h.f.state(); during == before {
		t.Fatal("apply did not change the table")
	}
	h.shift.Store(int64(31 * time.Second)) // the agent is "gone": no confirm; the deadline passes
	o := h.waitOutcome("ap2", 5*time.Second)
	if o.Status != statusRolledBack || o.Reason != reasonWatchdogDeadline || o.Verified == nil || !*o.Verified {
		t.Fatalf("%+v", o)
	}
	if _, after := h.f.state(); after != before {
		t.Fatalf("not restored:\n%s\nwant\n%s", after, before)
	}
	// a late confirm reports the truth
	c, err := h.m.Confirm(ctx, "ap2")
	if err != nil || c.Status != statusRolledBack {
		t.Fatalf("%+v %v", c, err)
	}
	// rollback is idempotent
	if r, err := h.m.Rollback(ctx, "ap2"); err != nil || r.Status != statusRolledBack {
		t.Fatal(r, err)
	}
	rep := h.m.Report()
	if len(rep.Pending) != 0 || rep.Outcomes[0].ApplyID != "ap2" || rep.Outcomes[0].Reason != reasonWatchdogDeadline {
		t.Fatalf("%+v", rep)
	}
}

func TestWatchdogRestoresAbsentTable(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.m.Apply(ctx, h.params("first", rulesA, nil)); err != nil {
		t.Fatal(err)
	}
	h.shift.Store(int64(time.Minute))
	h.waitOutcome("first", 5*time.Second)
	if present, _ := h.f.state(); present {
		t.Fatal("table inet ppanel not removed (it did not exist before)")
	}
}

func TestRollbackNow(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.m.Apply(ctx, h.params("ap3", rulesA, nil)); err != nil {
		t.Fatal(err)
	}
	r, err := h.m.Rollback(ctx, "ap3")
	if err != nil || r.Status != statusRolledBack || r.Reason != reasonRollbackRequested {
		t.Fatal(r, err)
	}
	if present, _ := h.f.state(); present {
		t.Fatal("not restored")
	}
	if c, _ := h.m.Confirm(ctx, "ap3"); c.Status != statusRolledBack {
		t.Fatal("confirm after rollback must report rolled_back")
	}
	if _, err := h.m.Confirm(ctx, "nope"); jcode(err) != CodeApplyUnknown {
		t.Fatal(err)
	}
}

// TestConfirmDeadlineRace: confirm and the deadline fire together many times; exactly one outcome
// wins and the host state always matches it.
func TestConfirmDeadlineRace(t *testing.T) {
	for i := 0; i < 15; i++ {
		h := newHarness(t)
		ctx := context.Background()
		id := "race" + string(rune('a'+i))
		if _, err := h.m.Apply(ctx, h.params(id, rulesA, nil)); err != nil {
			t.Fatal(err)
		}
		_, applied := h.f.state()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); h.shift.Store(int64(31 * time.Second)) }()
		var c *ConfirmResult
		go func() { defer wg.Done(); c, _ = h.m.Confirm(ctx, id) }()
		wg.Wait()
		o := h.waitOutcome(id, 5*time.Second)
		if c == nil || c.Status != o.Status {
			t.Fatalf("confirm said %+v, outcome %+v", c, o)
		}
		present, text := h.f.state()
		switch o.Status {
		case statusCommitted:
			if text != applied {
				t.Fatal("committed but table restored")
			}
		case statusRolledBack:
			if present {
				t.Fatal("rolled back but table still applied")
			}
		default:
			t.Fatalf("%+v", o)
		}
		h.stop()
		h.wg.Wait()
	}
}

func TestDriftGuard(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	res, err := h.m.Apply(ctx, h.params("d1", rulesA, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.Confirm(ctx, "d1"); err != nil {
		t.Fatal(err)
	}
	applied := res.AppliedSha256
	// someone edits table inet ppanel by hand
	h.f.mu.Lock()
	h.f.nftText += "\n# hand edit"
	h.f.mu.Unlock()
	_, edited := h.f.state()
	n := h.f.applies
	_, err = h.m.Apply(ctx, h.params("d2", rulesB, &applied))
	if jcode(err) != CodeDrift {
		t.Fatalf("want FIREWALL_DRIFT, got %v", err)
	}
	if _, now := h.f.state(); now != edited || h.f.applies != n {
		t.Fatal("drift guard changed the host")
	}
	if _, err := os.Stat(filepath.Join(h.dir, "firewall", "d2")); !os.IsNotExist(err) {
		t.Fatal("snapshot dir left behind after a refused apply")
	}
	// with the observed sha (after review) the apply replaces the table
	ins, err := h.m.Inspect(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	obs := ins.Ppanel.Sha256
	if obs == applied {
		t.Fatal("inspect did not see the edit")
	}
	if _, err := h.m.Apply(ctx, h.params("d3", rulesB, &obs)); err != nil {
		t.Fatal(err)
	}
}

func TestPostProbeFailureRestores(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.probe.Store(false)
	res, err := h.m.Apply(ctx, h.params("p1", rulesA, nil))
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != statusRolledBack || res.Reason != CodePostProbeFailed || res.Restore == nil || res.Probe.OK {
		t.Fatalf("%+v", res)
	}
	if present, _ := h.f.state(); present {
		t.Fatal("not restored after probe failure")
	}
	o := h.waitOutcome("p1", time.Second)
	if o.Reason != CodePostProbeFailed {
		t.Fatal(o)
	}
}

func TestApplyFailureRestoresAndPendingBlocks(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.f.failApply = 1
	_, err := h.m.Apply(ctx, h.params("f1", rulesA, nil))
	if jcode(err) != CodeApplyFailed {
		t.Fatal(err)
	}
	h.f.failCheck = true
	if _, err := h.m.Apply(ctx, h.params("f2", rulesA, nil)); jcode(err) != CodeRenderInvalid {
		t.Fatal(err)
	}
	h.f.failCheck = false
	if _, err := h.m.Apply(ctx, h.params("f3", rulesA, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.Apply(ctx, h.params("f4", rulesB, nil)); jcode(err) != CodeApplyPending {
		t.Fatalf("second apply while one is pending: %v", err)
	}
}

func TestWatchdogSpawnFailureChangesNothing(t *testing.T) {
	h := newHarness(t)
	h.m.WatchdogReadyTimeout = 200 * time.Millisecond
	h.spawn.Store(false)
	_, err := h.m.Apply(context.Background(), h.params("w1", rulesA, nil))
	if jcode(err) != CodeWatchdogFailed {
		t.Fatal(err)
	}
	if present, _ := h.f.state(); present || h.f.applies != 0 {
		t.Fatal("applied without an armed watchdog")
	}
}

// TestStartupReconciliation: the agent AND its watchdog died (host reboot / both killed).
func TestStartupReconciliation(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.m.Apply(ctx, h.params("r1", rulesA, nil)); err != nil {
		t.Fatal(err)
	}
	h.stop() // kill the watchdog goroutine (lock released)
	h.wg.Wait()
	// before the deadline: a new watchdog is armed
	h.ctx, h.stop = context.WithCancel(context.Background())
	acts := h.m.Reconcile(ctx)
	if len(acts) != 1 || acts[0] != "r1:watchdog-rearmed" {
		t.Fatal(acts)
	}
	h.stop()
	h.wg.Wait()
	// after the deadline: restored by the agent itself
	h.shift.Store(int64(time.Hour))
	acts = h.m.Reconcile(ctx)
	if len(acts) != 1 || acts[0] != "r1:rolled_back" {
		t.Fatal(acts)
	}
	o, _ := readOutcome(filepath.Join(h.dir, "firewall", "r1"))
	if o.Reason != reasonStartupRestore {
		t.Fatal(o)
	}
	if present, _ := h.f.state(); present {
		t.Fatal("not restored")
	}
	// confirmed marker without outcome (crash between the two writes) → committed
	h.shift.Store(0)
	h.ctx, h.stop = context.WithCancel(context.Background())
	if _, err := h.m.Apply(ctx, h.params("r2", rulesA, nil)); err != nil {
		t.Fatal(err)
	}
	h.stop()
	h.wg.Wait()
	d := filepath.Join(h.dir, "firewall", "r2")
	if err := writeFile(d, fileConfirmed, []byte("x")); err != nil {
		t.Fatal(err)
	}
	h.shift.Store(int64(time.Hour))
	if acts := h.m.Reconcile(ctx); len(acts) != 1 || acts[0] != "r2:committed" {
		t.Fatal(acts)
	}
	if present, _ := h.f.state(); !present {
		t.Fatal("a confirmed apply was restored")
	}
}

func TestReportBoundsAndCleanup(t *testing.T) {
	h := newHarness(t)
	st, err := h.m.store()
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-(16*24 + 12) * time.Hour)
	for i := 0; i < 14; i++ {
		id := "old" + string(rune('a'+i))
		d, _ := st.create(id)
		_ = writeJSON(d, fileMeta, applyMeta{ApplyID: id})
		at := base.Add(time.Duration(i) * 24 * time.Hour) // the last 4 are within 7 days
		_ = writeJSON(d, fileOutcome, Outcome{ApplyID: id, Status: statusCommitted, Reason: reasonConfirmed, At: at.UTC().Format(tsFormat)})
	}
	r := h.m.Report() // first call also cleans up
	if len(r.Outcomes) > maxReportedOutcomes {
		t.Fatal(len(r.Outcomes))
	}
	if r.Outcomes[0].ApplyID != "oldn" {
		t.Fatalf("newest first: %+v", r.Outcomes[0])
	}
	left := st.entries()
	if len(left) != 4 {
		t.Fatalf("cleanup kept %v", left)
	}
}

func TestInspectNftables(t *testing.T) {
	h := newHarness(t)
	ins, err := h.m.Inspect(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if ins.Backend == nil || *ins.Backend != backendNftables || ins.Ppanel.Present || len(ins.External.Nftables) != 1 ||
		ins.External.Nftables[0].Chains[0].RuleCount != 1 || ins.RawSha256 == "" || ins.Backends.UFW.Active {
		b, _ := json.Marshal(ins)
		t.Fatalf("%s", b)
	}
}
