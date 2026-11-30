package firewall

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// RunWatchdog is the body of `ppanel-agent firewall-watchdog --state-dir … --apply-id …`, started
// DETACHED by firewall.apply (own session: it survives the agent being killed or restarted).
//
//   - holds <applyId>/watchdog.lock for its whole life (a second watchdog for the same apply exits 0);
//   - exits as soon as outcome.json exists (confirmed, rolled back, or restored by someone else);
//   - at the deadline, under apply.lock, re-checks `confirmed` / outcome.json and otherwise restores
//     the snapshot and writes outcome.json (rolled_back, reason WATCHDOG_DEADLINE). Idempotent.
//
// SIGTERM/SIGINT/SIGHUP only wake it up early to re-check (they never cancel the restore): the
// agent sends SIGTERM after confirm/rollback; a stray signal cannot disarm the safety net.
func (m *Manager) RunWatchdog(ctx context.Context, applyID string) error {
	st, err := m.store()
	if err != nil {
		return err
	}
	dir, err := st.dir(applyID)
	if err != nil {
		return err
	}
	if !st.exists(applyID) {
		return errors.New("firewall-watchdog: no such apply")
	}
	// retry briefly: the agent's liveness check (watchdogAlive) holds the lock for an instant; only a
	// lock that stays held means another live watchdog
	var wl *flock
	for i := 0; i < 40 && wl == nil; i++ {
		if wl, err = lockTry(dir, fileWDLock); err != nil {
			return err
		}
		if wl == nil {
			time.Sleep(25 * time.Millisecond)
		}
	}
	if wl == nil {
		m.log().Info("firewall-watchdog: another watchdog holds the lock; exiting", "applyId", applyID)
		return nil
	}
	defer wl.Close()
	meta, err := readMeta(dir)
	if err != nil {
		return err
	}
	wake := make(chan os.Signal, 4)
	signal.Notify(wake, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(wake)
	m.log().Info("firewall-watchdog armed", "applyId", applyID, "deadline", meta.Deadline.UTC().Format(time.RFC3339), "pid", os.Getpid())
	for {
		if o, _ := readOutcome(dir); o != nil {
			m.log().Info("firewall-watchdog: outcome present; exiting", "applyId", applyID, "status", o.Status, "reason", o.Reason)
			return nil
		}
		if fileExists(dir, fileConfirmed) {
			// confirm writes the marker then the outcome under apply.lock; wait for it under the lock
			lk, err := lockWait(dir, fileApplyLock)
			if err == nil {
				o, _ := readOutcome(dir)
				if o == nil {
					_ = writeJSON(dir, fileOutcome, Outcome{ApplyID: applyID, Status: statusCommitted, Reason: reasonConfirmed,
						At: m.now().UTC().Format(tsFormat)})
				}
				lk.Close()
			}
			m.log().Info("firewall-watchdog: confirmed; exiting", "applyId", applyID)
			return nil
		}
		remaining := meta.Deadline.Sub(m.now())
		if remaining <= 0 {
			lk, err := lockWait(dir, fileApplyLock)
			if err != nil {
				return err
			}
			var o Outcome
			if fileExists(dir, fileConfirmed) {
				if prev, _ := readOutcome(dir); prev == nil {
					o = Outcome{ApplyID: applyID, Status: statusCommitted, Reason: reasonConfirmed, At: m.now().UTC().Format(tsFormat)}
					_ = writeJSON(dir, fileOutcome, o)
				}
			} else {
				// re-read meta: the agent may have recorded the applied sha after arming us
				if mm, err := readMeta(dir); err == nil {
					meta = mm
				}
				rctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				o = m.restoreLocked(rctx, dir, meta, reasonWatchdogDeadline)
				cancel()
			}
			lk.Close()
			m.log().Warn("firewall-watchdog: deadline reached", "applyId", applyID, "status", o.Status, "reason", o.Reason, "error", o.Error)
			return nil
		}
		step := time.Second
		if remaining < step {
			step = remaining
		}
		t := time.NewTimer(step)
		select {
		case <-ctx.Done():
			t.Stop()
			// only a cancelled context from the caller (tests) ends the loop without a decision
			return ctx.Err()
		case <-wake:
			t.Stop()
		case <-t.C:
		}
	}
}
