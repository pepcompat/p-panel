package plugins

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
)

// Bounds of a Node.js tarball download and extraction.
const (
	MaxTarballBytes   = 256 << 20
	MaxExtractBytes   = 768 << 20
	MaxExtractEntries = 30000
	runtimeMarker     = ".ppanel-runtime.json"
)

// ErrUnsafeArchive is returned for tarball entries that could escape the target directory.
var ErrUnsafeArchive = errors.New("unsafe archive entry")

// RuntimeMarker is written into every app-scoped runtime directory (facts + uninstall ownership).
type RuntimeMarker struct {
	Runtime     string `json:"runtime"`
	Version     string `json:"version"`
	URL         string `json:"url"`
	Sha256      string `json:"sha256"`
	PluginID    string `json:"pluginId"`
	OperationID string `json:"operationId,omitempty"`
	InstalledAt string `json:"installedAt"`
}

func (e *Env) httpClient() *http.Client {
	if e.HTTP != nil {
		return e.HTTP
	}
	return &http.Client{Timeout: 10 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// download fetches a trusted artifact into dst (0600) and returns its sha256.
func (e *Env) download(ctx context.Context, url, dst string) (string, int64, error) {
	if _, err := artifactArch(url); err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "ppanel-agent")
	resp, err := e.httpClient().Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("download: HTTP %d (redirects are not followed)", resp.StatusCode)
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, MaxTarballBytes+1))
	if err != nil {
		return "", n, err
	}
	if n > MaxTarballBytes {
		return "", n, fmt.Errorf("download larger than %d MiB", MaxTarballBytes>>20)
	}
	return hex.EncodeToString(h.Sum(nil)), n, f.Sync()
}

// ExtractTarGz safely extracts a gzip tarball (see ExtractTar).
func ExtractTarGz(r io.Reader, dest, strip string) (int, int64, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, 0, err
	}
	defer gz.Close()
	return ExtractTar(gz, dest, strip)
}

// ExtractTar safely extracts an uncompressed tar stream into dest (an existing, empty directory we created).
// Every entry must sit under strip+"/" (the tarball's top directory, removed); absolute names, ".."
// segments, device/fifo entries and links that resolve outside dest are refused; symlinks are created
// last so no entry is ever written through one; setuid/setgid/sticky bits are dropped.
func ExtractTar(r io.Reader, dest, strip string) (files int, bytes int64, err error) {
	tr := tar.NewReader(r)
	dest = filepath.Clean(dest)
	type link struct{ at, target string }
	var symlinks []link
	entries := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return files, bytes, err
		}
		entries++
		if entries > MaxExtractEntries {
			return files, bytes, fmt.Errorf("%w: more than %d entries", ErrUnsafeArchive, MaxExtractEntries)
		}
		rel, skip, err := archiveRel(h.Name, strip)
		if err != nil {
			return files, bytes, err
		}
		if skip {
			continue
		}
		target := filepath.Join(dest, filepath.FromSlash(rel))
		if !within(dest, target) {
			return files, bytes, fmt.Errorf("%w: %q escapes the target", ErrUnsafeArchive, h.Name)
		}
		if err := noSymlinkParents(dest, target); err != nil {
			return files, bytes, err
		}
		mode := os.FileMode(h.Mode).Perm() & 0o755
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return files, bytes, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return files, bytes, err
			}
			if h.Size < 0 || bytes+h.Size > MaxExtractBytes {
				return files, bytes, fmt.Errorf("%w: archive expands beyond %d MiB", ErrUnsafeArchive, MaxExtractBytes>>20)
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, mode|0o400)
			if err != nil {
				return files, bytes, err
			}
			n, err := io.Copy(f, io.LimitReader(tr, h.Size))
			f.Close()
			if err != nil {
				return files, bytes, err
			}
			bytes += n
			files++
		case tar.TypeSymlink:
			lt := h.Linkname
			if lt == "" || strings.HasPrefix(lt, "/") || strings.ContainsRune(lt, 0) {
				return files, bytes, fmt.Errorf("%w: symlink %q -> %q", ErrUnsafeArchive, h.Name, lt)
			}
			resolved := filepath.Join(filepath.Dir(target), filepath.FromSlash(lt))
			if !within(dest, resolved) {
				return files, bytes, fmt.Errorf("%w: symlink %q -> %q leaves the target", ErrUnsafeArchive, h.Name, lt)
			}
			symlinks = append(symlinks, link{at: target, target: lt})
		case tar.TypeLink:
			lrel, _, err := archiveRel(h.Linkname, strip)
			if err != nil {
				return files, bytes, err
			}
			src := filepath.Join(dest, filepath.FromSlash(lrel))
			if !within(dest, src) {
				return files, bytes, fmt.Errorf("%w: hardlink %q leaves the target", ErrUnsafeArchive, h.Name)
			}
			if fi, err := os.Lstat(src); err != nil || !fi.Mode().IsRegular() {
				return files, bytes, fmt.Errorf("%w: hardlink %q to a non-regular or missing file", ErrUnsafeArchive, h.Name)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return files, bytes, err
			}
			if err := os.Link(src, target); err != nil {
				return files, bytes, err
			}
		case tar.TypeXGlobalHeader, tar.TypeXHeader:
		default:
			return files, bytes, fmt.Errorf("%w: entry type %q of %q not allowed", ErrUnsafeArchive, h.Typeflag, h.Name)
		}
	}
	sort.Slice(symlinks, func(i, j int) bool { return symlinks[i].at < symlinks[j].at })
	for _, l := range symlinks {
		if err := os.MkdirAll(filepath.Dir(l.at), 0o755); err != nil {
			return files, bytes, err
		}
		if err := noSymlinkParents(dest, l.at); err != nil {
			return files, bytes, err
		}
		if err := os.Symlink(l.target, l.at); err != nil {
			return files, bytes, err
		}
	}
	return files, bytes, nil
}

// archiveRel maps a tar name under strip/ to a clean relative path ("" + skip for the top dir itself).
func archiveRel(name, strip string) (string, bool, error) {
	if name == "" || strings.ContainsRune(name, 0) || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
		return "", false, fmt.Errorf("%w: %q", ErrUnsafeArchive, name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", false, fmt.Errorf("%w: %q has a .. segment", ErrUnsafeArchive, name)
		}
	}
	c := path.Clean(name)
	if c == strip {
		return "", true, nil
	}
	if !strings.HasPrefix(c, strip+"/") {
		return "", false, fmt.Errorf("%w: %q is outside %s/", ErrUnsafeArchive, name, strip)
	}
	rel := strings.TrimPrefix(c, strip+"/")
	if rel == "" || rel == "." {
		return "", true, nil
	}
	return rel, false, nil
}

func within(root, p string) bool {
	p = filepath.Clean(p)
	return p != root && strings.HasPrefix(p, root+string(filepath.Separator))
}

// noSymlinkParents refuses a target whose parent directories (inside root) include a symlink.
func noSymlinkParents(root, target string) error {
	rel, err := filepath.Rel(root, filepath.Dir(target))
	if err != nil || rel == "." {
		return err
	}
	cur := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: path goes through a symlink (%s)", ErrUnsafeArchive, cur)
		}
	}
	return nil
}

func randSuffix() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// nodeVersionOf runs <bin> -v (absolute path; argv only).
func (e *Env) nodeVersionOf(ctx context.Context, bin string) (string, error) {
	res, err := e.Run.RunCmd(ctx, execx.Cmd{Binary: bin, Args: []string{"-v"}, Timeout: 30 * time.Second, MaxOut: 4 << 10})
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", &ExitError{Name: filepath.Base(bin), Code: res.ExitCode, Stderr: tail(string(res.Stderr), 200)}
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

// hostNode returns the host's `node -v` (empty when no host node).
func (e *Env) hostNode(ctx context.Context) string {
	for _, p := range []string{"/usr/bin/node", "/usr/local/bin/node"} {
		if fi, err := os.Stat(e.path(p)); err == nil && fi.Mode().IsRegular() {
			if v, err := e.nodeVersionOf(ctx, e.path(p)); err == nil {
				return p + "=" + v
			}
		}
	}
	return ""
}

func (f *Flow) installNodeApp(ctx context.Context, req Request, r *Result) *Result {
	osf := f.Env.os()
	pf, _ := RunPreflight(ctx, f.Env, f.Store, req, true, false)
	r.Findings = pf.Findings
	if !pf.OK {
		return fail(r, CodePreflightFailed, "preflight failed: "+codes(pf.blocking()))
	}
	art := req.Artifacts[osf.Arch]
	version := ArtifactVersion(art.URL)
	dir := filepath.Join(NodeRuntimesDir, version)
	r.Version, r.Path = version, dir
	root := f.Env.path(NodeRuntimesDir)
	if err := os.MkdirAll(root, 0o755); err != nil {
		return fail(r, CodeInstallFailed, "create "+NodeRuntimesDir+": "+err.Error())
	}
	hostBefore := f.Env.hostNode(ctx)
	ext := ".tar.gz"
	if strings.HasSuffix(art.URL, ".tar.xz") {
		ext = ".tar.xz"
	}
	tmp := filepath.Join(root, ".download-"+randSuffix()+ext)
	defer os.Remove(tmp)
	defer os.Remove(strings.TrimSuffix(tmp, ".xz"))
	sum, size, err := f.Env.download(ctx, art.URL, tmp)
	if err != nil {
		return fail(r, CodeInstallFailed, "download "+art.URL+": "+truncate(err.Error(), 300))
	}
	if sum != art.Sha256 {
		r.Verify = Verify{OK: false, Checks: []Check{{Name: "sha256", OK: false,
			Detail: fmt.Sprintf("expected %s (signed manifest), got %s (%d bytes); nothing extracted", art.Sha256, sum, size)}}}
		return fail(r, CodeUntrustedSource, "sha256 mismatch for "+art.URL+": the tarball does not match the signed manifest; nothing was installed")
	}
	staging := filepath.Join(root, ".staging-"+version+"-"+randSuffix())
	if err := os.Mkdir(staging, 0o755); err != nil {
		return fail(r, CodeInstallFailed, err.Error())
	}
	cleanupStaging := true
	defer func() {
		if cleanupStaging {
			_ = os.RemoveAll(staging)
		}
	}()
	strip := strings.TrimSuffix(strings.TrimSuffix(path.Base(art.URL), ".gz"), ".xz")
	strip = strings.TrimSuffix(strip, ".tar")
	var nfiles int
	var nbytes int64
	if ext == ".tar.xz" {
		// xz (xz-utils, Ubuntu archive) only decompresses the VERIFIED file next to itself; the tar is
		// still read and checked entry by entry here (argv, no shell, no tar binary)
		if _, err := f.Env.exec(ctx, runOpts{timeout: 5 * time.Minute}, "xz", "--decompress", "--keep", "--force", "--", tmp); err != nil {
			return fail(r, CodeInstallFailed, "xz: "+truncate(err.Error(), 300))
		}
		tf, err := os.Open(strings.TrimSuffix(tmp, ".xz"))
		if err != nil {
			return fail(r, CodeInstallFailed, err.Error())
		}
		nfiles, nbytes, err = ExtractTar(tf, staging, strip)
		tf.Close()
		if err != nil {
			return fail(r, CodeInstallFailed, "extract: "+truncate(err.Error(), 300))
		}
	} else {
		tf, err := os.Open(tmp)
		if err != nil {
			return fail(r, CodeInstallFailed, err.Error())
		}
		nfiles, nbytes, err = ExtractTarGz(tf, staging, strip)
		tf.Close()
		if err != nil {
			return fail(r, CodeInstallFailed, "extract: "+truncate(err.Error(), 300))
		}
	}
	checks := []Check{{Name: "sha256", OK: true, Detail: sum}, {Name: "extract", OK: true, Detail: fmt.Sprintf("%d files, %d bytes", nfiles, nbytes)}}
	final := f.Env.path(dir)
	if err := os.Rename(staging, final); err != nil {
		return fail(r, CodeInstallFailed, "move into place: "+err.Error())
	}
	cleanupStaging = false
	m := RuntimeMarker{Runtime: "node", Version: version, URL: art.URL, Sha256: sum, PluginID: req.PluginID,
		OperationID: req.OperationID, InstalledAt: f.Env.now().UTC().Format(time.RFC3339)}
	mb, _ := json.MarshalIndent(m, "", "  ")
	_ = atomicWrite(filepath.Join(final, runtimeMarker), mb)
	got, verr := f.Env.nodeVersionOf(ctx, filepath.Join(final, "bin", "node"))
	checks = append(checks, Check{Name: "node_version", OK: verr == nil && got == "v"+version, Detail: firstLine(got, verr)})
	hostAfter := f.Env.hostNode(ctx)
	checks = append(checks, Check{Name: "host_node_untouched", OK: hostAfter == hostBefore,
		Detail: fmt.Sprintf("before %q, after %q", hostBefore, hostAfter)})
	if f.Hooks.ForceVerifyFailure {
		checks = append(checks, Check{Name: "lab_forced_failure", OK: false,
			Detail: "LAB ONLY: plugins.labTestHooks.forceVerifyFailure is set for this adapter in the agent config"})
	}
	ok := true
	for _, c := range checks {
		ok = ok && c.OK
	}
	r.Verify = Verify{OK: ok, Checks: checks}
	if !ok {
		err := os.RemoveAll(final)
		gone := err == nil
		r.DpkgRestored = &gone
		if gone {
			r.Status = StatusRolledBack
			r.Error = &ErrorInfo{Code: CodeVerifyFailed, Message: "verification failed (" + failedChecks(r.Verify) + "); runtime directory removed"}
			r.Recovery = []string{"The Node.js " + version + " runtime did not pass verification (" + failedChecks(r.Verify) + ").",
				"pPanel removed " + dir + "; the host's node was not touched.", "Fix the cause and install again."}
			return r
		}
		r.Status = StatusManualRecovery
		r.Error = &ErrorInfo{Code: CodeManualRecovery, Message: "could not remove " + dir + ": " + err.Error()}
		r.Recovery = []string{"On the server, as root: rm -rf -- " + dir, "Then verify the plugin again in the Center."}
		return r
	}
	_ = f.Store.Put(Installation{PluginID: req.PluginID, Adapter: req.Adapter, VersionID: req.VersionID, Version: version,
		Options: req.Options, PackagesInstalled: []string{}, Services: []string{}, Path: dir, OperationID: req.OperationID,
		InstalledAt: m.InstalledAt})
	r.Status = StatusInstalled
	return r
}

// nodeAppDir resolves the runtime directory of a verify/uninstall request.
func nodeAppDir(req Request, arch string) (string, error) {
	if a, ok := req.Artifacts[arch]; ok {
		return filepath.Join(NodeRuntimesDir, ArtifactVersion(a.URL)), nil
	}
	v, err := NodeVersionDir(req.VersionID)
	if err != nil {
		return "", err
	}
	return filepath.Join(NodeRuntimesDir, v), nil
}

func readMarker(e *Env, dir string) (RuntimeMarker, bool) {
	var m RuntimeMarker
	b, err := os.ReadFile(filepath.Join(e.path(dir), runtimeMarker))
	if err != nil || json.Unmarshal(b, &m) != nil || m.Runtime != "node" {
		return m, false
	}
	return m, true
}

func (f *Flow) verifyNodeApp(ctx context.Context, req Request, r *Result) *Result {
	dir, err := nodeAppDir(req, f.Env.os().Arch)
	if err != nil {
		return fail(r, CodeInvalidOption, err.Error())
	}
	r.Path = dir
	m, ok := readMarker(f.Env, dir)
	if !ok {
		return fail(r, CodeNotInstalled, "no pPanel-managed Node.js runtime at "+dir)
	}
	r.Version = m.Version
	got, verr := f.Env.nodeVersionOf(ctx, filepath.Join(f.Env.path(dir), "bin", "node"))
	c := Check{Name: "node_version", OK: verr == nil && got == "v"+m.Version, Detail: firstLine(got, verr)}
	r.Verify = Verify{OK: c.OK, Checks: []Check{c}}
	drift := !c.OK
	r.Drift = &drift
	if c.OK {
		r.Status = StatusVerified
		if r.Action == "restart" {
			r.Status = StatusRestarted // nothing to restart for a runtime
		}
	} else {
		r.Status = StatusVerifyFailed
		r.Error = &ErrorInfo{Code: CodeVerifyFailed, Message: failedChecks(r.Verify)}
	}
	return r
}

func (f *Flow) uninstallNodeApp(_ context.Context, req Request, r *Result) *Result {
	dir, err := nodeAppDir(req, f.Env.os().Arch)
	if err != nil {
		return fail(r, CodeInvalidOption, err.Error())
	}
	r.Path = dir
	m, ok := readMarker(f.Env, dir)
	if !ok {
		return fail(r, CodeNotManaged, "no pPanel-managed Node.js runtime at "+dir+" (marker missing); refusing to delete")
	}
	r.Version = m.Version
	if err := os.RemoveAll(f.Env.path(dir)); err != nil {
		r.Status = StatusManualRecovery
		r.Error = &ErrorInfo{Code: CodeManualRecovery, Message: err.Error()}
		r.Recovery = []string{"On the server, as root: rm -rf -- " + dir}
		return r
	}
	_ = f.Store.Remove(req.Adapter, dir)
	r.Status = StatusUninstalled
	r.Verify = Verify{OK: true, Checks: []Check{{Name: "runtime_removed", OK: true, Detail: dir}}}
	return r
}
