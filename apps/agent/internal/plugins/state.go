package plugins

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

// Installation is what this agent installed (state dir, written by adapter-exec).
type Installation struct {
	PluginID          string   `json:"pluginId"`
	Adapter           string   `json:"adapter"`
	VersionID         string   `json:"versionId,omitempty"`
	Version           string   `json:"version"`
	Options           Options  `json:"options"`
	PackagesInstalled []string `json:"packagesInstalled"`
	Services          []string `json:"services"`
	Files             []string `json:"files,omitempty"`
	Path              string   `json:"path,omitempty"` // nodejs-app runtime directory
	OperationID       string   `json:"operationId,omitempty"`
	InstalledAt       string   `json:"installedAt"`
}

// Store is the plugin state under <stateDir>/plugins.
type Store struct {
	Dir string // <stateDir>/plugins
}

// NewStore returns the store of a state dir.
func NewStore(stateDir string) *Store { return &Store{Dir: filepath.Join(stateDir, "plugins")} }

func (s *Store) ensure() error {
	for _, d := range []string{s.Dir, filepath.Join(s.Dir, "ops"), filepath.Join(s.Dir, "run")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Installations returns the recorded installations (empty when none).
func (s *Store) Installations() []Installation {
	b, err := os.ReadFile(filepath.Join(s.Dir, "installed.json"))
	if err != nil {
		return nil
	}
	var doc struct {
		Installations []Installation `json:"installations"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	return doc.Installations
}

// Find returns the installation of adapter (and path for app-scoped runtimes).
func (s *Store) Find(adapter, path string) (Installation, bool) {
	for _, in := range s.Installations() {
		if in.Adapter == adapter && (path == "" || in.Path == path) {
			return in, true
		}
	}
	return Installation{}, false
}

func (s *Store) save(list []Installation) error {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Adapter != list[j].Adapter {
			return list[i].Adapter < list[j].Adapter
		}
		return list[i].Path < list[j].Path
	})
	b, err := json.MarshalIndent(map[string]any{"installations": list}, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.Dir, "installed.json"), b)
}

// Put records (or replaces) an installation.
func (s *Store) Put(in Installation) error {
	if err := s.ensure(); err != nil {
		return err
	}
	list := s.Installations()
	out := list[:0]
	for _, x := range list {
		if !(x.Adapter == in.Adapter && x.Path == in.Path) {
			out = append(out, x)
		}
	}
	return s.save(append(out, in))
}

// Remove deletes an installation record.
func (s *Store) Remove(adapter, path string) error {
	list := s.Installations()
	out := list[:0]
	for _, x := range list {
		if !(x.Adapter == adapter && (path == "" || x.Path == path)) {
			out = append(out, x)
		}
	}
	return s.save(out)
}

// OpResult returns the stored result of a completed mutating operation (idempotent re-delivery).
func (s *Store) OpResult(kind, opID string) (json.RawMessage, bool) {
	if opID == "" {
		return nil, false
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, "ops", opFile(kind, opID)))
	if err != nil || !json.Valid(b) {
		return nil, false
	}
	return b, true
}

// SaveOpResult stores a completed operation's result.
func (s *Store) SaveOpResult(kind, opID string, v any) error {
	if opID == "" {
		return nil
	}
	if err := s.ensure(); err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.Dir, "ops", opFile(kind, opID)), b)
}

func opFile(kind, opID string) string { return kind + "." + opID + ".json" }

// Lock takes the host-wide plugin lock (one package operation at a time), waiting up to wait.
func (s *Store) Lock(ctx context.Context, wait time.Duration) (func(), error) {
	if err := s.ensure(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.Dir, "lock"), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); f.Close() }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(deadline) || ctx.Err() != nil {
			f.Close()
			return nil, fmt.Errorf("another plugin operation holds the lock: %w", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func atomicWrite(path string, b []byte) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	f.Close()
	return os.Rename(tmp, path)
}
