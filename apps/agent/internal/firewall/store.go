package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ppanel/ppanel/apps/agent/internal/safefs"
)

// On-disk layout (contract §6), all directories 0700 and files 0600:
//
//	<stateDir>/firewall/<applyId>/
//	  meta.json        backend, deadline, previous sha, watchdog pid, ...
//	  previous.nft     `nft -s list table inet ppanel` before the apply (nftables; absent table = no file)
//	  user.rules.prev / user6.rules.prev   UFW snapshot
//	  desired.nft / restore.nft            the exact nft input used (evidence)
//	  result.json      the apply job result (idempotent re-delivery)
//	  confirmed        marker written by firewall.confirm
//	  outcome.json     committed | rolled_back | failed (+ reason, at) — written exactly once
//	  apply.lock       flock: serializes apply / confirm / rollback / watchdog restore across processes
//	  watchdog.lock    flock held by the live watchdog for its whole life
//	  watchdog.log     the watchdog's JSON log

const (
	fileMeta      = "meta.json"
	filePrevNft   = "previous.nft"
	filePrevUFW4  = "user.rules.prev"
	filePrevUFW6  = "user6.rules.prev"
	fileDesired   = "desired.nft"
	fileRestore   = "restore.nft"
	fileResult    = "result.json"
	fileConfirmed = "confirmed"
	fileOutcome   = "outcome.json"
	fileApplyLock = "apply.lock"
	fileWDLock    = "watchdog.lock"
	fileWDLog     = "watchdog.log"
	maxMetaBytes  = 1 << 20
	// SnapshotRetention: apply directories with an outcome older than this are removed.
	SnapshotRetention = 7 * 24 * time.Hour
)

type applyMeta struct {
	ApplyID          string    `json:"applyId"`
	Backend          string    `json:"backend"`
	CreatedAt        time.Time `json:"createdAt"`
	Deadline         time.Time `json:"deadline"`
	RollbackAfterSec int       `json:"rollbackAfterSec"`
	PreviousSha256   string    `json:"previousSha256"`
	PreviousPresent  bool      `json:"previousPresent"`
	UFWActive        bool      `json:"ufwActive,omitempty"`
	UFWHasV6         bool      `json:"ufwHasV6,omitempty"`
	AppliedSha256    string    `json:"appliedSha256,omitempty"`
	WatchdogPid      int       `json:"watchdogPid,omitempty"`
	WatchdogMode     string    `json:"watchdogMode,omitempty"`
	WatchdogUnit     string    `json:"watchdogUnit,omitempty"`
}

// Outcome is the final state of one apply (outcome.json; heartbeat `firewall.outcomes[]`).
type Outcome struct {
	ApplyID        string `json:"applyId"`
	Status         string `json:"status"` // committed | rolled_back | failed
	Reason         string `json:"reason"`
	At             string `json:"at"`
	RestoredSha256 string `json:"restoredSha256,omitempty"`
	Verified       *bool  `json:"verified,omitempty"`
	Error          string `json:"error,omitempty"`
}

// store is the firewall state directory.
type store struct{ root string }

func newStore(stateDir string) (*store, error) {
	if !filepath.IsAbs(stateDir) {
		return nil, fmt.Errorf("firewall: state dir must be absolute")
	}
	base := filepath.Clean(stateDir)
	// safefs refuses symlinked components: bind the store to the RESOLVED state dir once
	if r, err := filepath.EvalSymlinks(base); err == nil {
		base = r
	}
	root := filepath.Join(base, "firewall")
	if fi, err := os.Lstat(root); err == nil {
		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("firewall: %s is not a directory", root)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(root, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	} else {
		return nil, err
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return nil, err
	}
	return &store{root: root}, nil
}

func (s *store) dir(applyID string) (string, error) {
	if !ApplyIDRe.MatchString(applyID) {
		return "", fmt.Errorf("invalid applyId")
	}
	return filepath.Join(s.root, applyID), nil
}

func (s *store) exists(applyID string) bool {
	d, err := s.dir(applyID)
	if err != nil {
		return false
	}
	fi, err := os.Lstat(d)
	return err == nil && fi.IsDir()
}

func (s *store) create(applyID string) (string, error) {
	d, err := s.dir(applyID)
	if err != nil {
		return "", err
	}
	if err := os.Mkdir(d, 0o700); err != nil {
		return "", err
	}
	return d, nil
}

func writeFile(dir, name string, data []byte) error {
	d, err := safefs.OpenDir(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.WriteFileAtomic(name, data, 0o600, 0, 0, false)
}

func writeJSON(dir, name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(dir, name, append(b, '\n'))
}

func readFile(dir, name string) ([]byte, error) {
	b, _, err := safefs.ReadFileNoFollow(filepath.Join(dir, name), maxMetaBytes*4)
	return b, err
}

func readJSON(dir, name string, v any) error {
	b, err := readFile(dir, name)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func fileExists(dir, name string) bool {
	_, err := os.Lstat(filepath.Join(dir, name))
	return err == nil
}

func readMeta(dir string) (applyMeta, error) {
	var m applyMeta
	err := readJSON(dir, fileMeta, &m)
	return m, err
}

func readOutcome(dir string) (*Outcome, error) {
	var o Outcome
	if err := readJSON(dir, fileOutcome, &o); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return &o, nil
}

// flock is an exclusive advisory lock on <dir>/<name> (released on Close or process death).
type flock struct{ f *os.File }

func openLockFile(dir, name string) (*os.File, error) {
	return os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
}

func lockWait(dir, name string) (*flock, error) {
	f, err := openLockFile(dir, name)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return &flock{f}, nil
}

// lockTry returns (nil, nil) when someone else holds the lock.
func lockTry(dir, name string) (*flock, error) {
	f, err := openLockFile(dir, name)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, nil
		}
		return nil, err
	}
	return &flock{f}, nil
}

func (l *flock) Close() {
	if l != nil && l.f != nil {
		_ = unix.Flock(int(l.f.Fd()), unix.LOCK_UN)
		l.f.Close()
	}
}

// watchdogAlive reports whether a watchdog holds <dir>/watchdog.lock.
func watchdogAlive(dir string) bool {
	l, err := lockTry(dir, fileWDLock)
	if err != nil {
		return false
	}
	if l == nil {
		return true
	}
	l.Close()
	return false
}

// entries lists apply directories (name order).
func (s *store) entries() []string {
	des, err := os.ReadDir(s.root)
	if err != nil {
		return nil
	}
	var out []string
	for _, de := range des {
		if de.IsDir() && ApplyIDRe.MatchString(de.Name()) {
			out = append(out, de.Name())
		}
	}
	sort.Strings(out)
	return out
}

// PendingEntry is one apply awaiting confirm (heartbeat `firewall.pending[]`).
type PendingEntry struct {
	ApplyID  string `json:"applyId"`
	Deadline string `json:"deadline"`
}

// Report is the heartbeat `firewall` block.
type Report struct {
	// Backends is the detection (cached ≤ 5 min; omitted inside firewall.inspect).
	Backends *Backends      `json:"backends,omitempty"`
	Pending  []PendingEntry `json:"pending"`
	Outcomes []Outcome      `json:"outcomes"`
}

const maxReportedOutcomes = 10

func (s *store) report() Report {
	r := Report{Pending: []PendingEntry{}, Outcomes: []Outcome{}}
	for _, id := range s.entries() {
		d := filepath.Join(s.root, id)
		o, err := readOutcome(d)
		if err != nil {
			continue
		}
		if o != nil {
			r.Outcomes = append(r.Outcomes, Outcome{ApplyID: o.ApplyID, Status: o.Status, Reason: o.Reason, At: o.At})
			continue
		}
		m, err := readMeta(d)
		if err != nil {
			continue // a directory without meta never armed a watchdog and never touched the firewall
		}
		r.Pending = append(r.Pending, PendingEntry{ApplyID: m.ApplyID, Deadline: m.Deadline.UTC().Format(time.RFC3339)})
	}
	sort.Slice(r.Outcomes, func(i, j int) bool { return r.Outcomes[i].At > r.Outcomes[j].At })
	if len(r.Outcomes) > maxReportedOutcomes {
		r.Outcomes = r.Outcomes[:maxReportedOutcomes]
	}
	return r
}

// cleanup removes apply directories whose outcome (or, without meta, whose mtime) is older than the
// retention. Pending applies are NEVER removed.
func (s *store) cleanup(now time.Time) []string {
	var removed []string
	for _, id := range s.entries() {
		d := filepath.Join(s.root, id)
		o, err := readOutcome(d)
		var at time.Time
		switch {
		case err == nil && o != nil:
			at, _ = time.Parse(time.RFC3339Nano, o.At)
		case !fileExists(d, fileMeta):
			if fi, err := os.Lstat(d); err == nil {
				at = fi.ModTime()
			}
		default:
			continue
		}
		if at.IsZero() || now.Sub(at) <= SnapshotRetention {
			continue
		}
		if strings.Contains(id, "/") || strings.Contains(id, "..") {
			continue
		}
		if os.RemoveAll(d) == nil {
			removed = append(removed, id)
		}
	}
	return removed
}
