package plugins

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
)

type entry struct {
	name, body, link string
	typ              byte
	mode             int64
}

func tarGz(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Linkname: e.link, Size: int64(len(e.body))}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

const top = "node-v22.11.0-linux-arm64"

func TestExtractGood(t *testing.T) {
	dest := t.TempDir()
	b := tarGz(t, []entry{
		{name: top + "/", typ: tar.TypeDir, mode: 0o755},
		{name: top + "/bin/", typ: tar.TypeDir, mode: 0o755},
		{name: top + "/bin/node", typ: tar.TypeReg, body: "ELF", mode: 0o4755},
		{name: top + "/lib/node_modules/npm/bin/npm-cli.js", typ: tar.TypeReg, body: "js"},
		{name: top + "/bin/npm", typ: tar.TypeSymlink, link: "../lib/node_modules/npm/bin/npm-cli.js"},
		{name: top + "/bin/node2", typ: tar.TypeLink, link: top + "/bin/node"},
	})
	n, _, err := ExtractTarGz(bytes.NewReader(b), dest, top)
	if err != nil || n != 2 {
		t.Fatalf("extract: %d %v", n, err)
	}
	fi, err := os.Stat(filepath.Join(dest, "bin/node"))
	if err != nil || fi.Mode()&os.ModeSetuid != 0 || fi.Mode().Perm() != 0o755 {
		t.Fatalf("node mode (setuid must be dropped): %v %v", fi.Mode(), err)
	}
	if l, err := os.Readlink(filepath.Join(dest, "bin/npm")); err != nil || l != "../lib/node_modules/npm/bin/npm-cli.js" {
		t.Fatalf("symlink: %s %v", l, err)
	}
}

func TestExtractHostile(t *testing.T) {
	cases := map[string][]entry{
		"dotdot":            {{name: top + "/../../etc/passwd", typ: tar.TypeReg, body: "x"}},
		"absolute":          {{name: "/etc/passwd", typ: tar.TypeReg, body: "x"}},
		"outside top":       {{name: "other/x", typ: tar.TypeReg, body: "x"}},
		"symlink abs":       {{name: top + "/bin/evil", typ: tar.TypeSymlink, link: "/etc/shadow"}},
		"symlink escape":    {{name: top + "/bin/evil", typ: tar.TypeSymlink, link: "../../../../etc"}},
		"through a symlink": {{name: top + "/lib", typ: tar.TypeSymlink, link: "share"}, {name: top + "/share/", typ: tar.TypeDir}, {name: top + "/lib", typ: tar.TypeDir}, {name: top + "/x", typ: tar.TypeReg}},
		"hardlink outside":  {{name: top + "/bin/h", typ: tar.TypeLink, link: "/etc/passwd"}},
		"hardlink dotdot":   {{name: top + "/bin/h", typ: tar.TypeLink, link: top + "/../x"}},
		"char device":       {{name: top + "/dev/null", typ: tar.TypeChar}},
		"fifo":              {{name: top + "/p", typ: tar.TypeFifo}},
		"backslash":         {{name: top + "\\..\\x", typ: tar.TypeReg}},
		"duplicate file":    {{name: top + "/a", typ: tar.TypeReg, body: "1"}, {name: top + "/a", typ: tar.TypeReg, body: "2"}},
	}
	for name, es := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "rt")
			if err := os.Mkdir(dest, 0o755); err != nil {
				t.Fatal(err)
			}
			_, _, err := ExtractTarGz(bytes.NewReader(tarGz(t, es)), dest, top)
			if err == nil {
				t.Fatal("hostile archive extracted")
			}
			// nothing may appear outside dest
			ents, _ := os.ReadDir(parent)
			if len(ents) != 1 {
				t.Fatalf("written outside the target: %v", ents)
			}
		})
	}
	// symlink placed first, then a file "through" it — the file write must not follow it
	parent := t.TempDir()
	outside := filepath.Join(parent, "outside")
	_ = os.Mkdir(outside, 0o755)
	dest := filepath.Join(parent, "rt")
	_ = os.Mkdir(dest, 0o755)
	_, _, err := ExtractTarGz(bytes.NewReader(tarGz(t, []entry{
		{name: top + "/d", typ: tar.TypeSymlink, link: "e"},
		{name: top + "/d/x", typ: tar.TypeReg, body: "pwn"},
	})), dest, top)
	if _, serr := os.Stat(filepath.Join(outside, "x")); serr == nil {
		t.Fatal("file written through a symlink")
	}
	_ = err
}

func TestArchiveRel(t *testing.T) {
	for in, ok := range map[string]bool{top + "/bin/node": true, top + "/./bin/node": true, top: true, top + "/": true,
		top + "/a/../b": false, "../" + top: false, top + "x/y": false, "": false} {
		_, _, err := archiveRel(in, top)
		if (err == nil) != ok {
			t.Errorf("%q: err=%v", in, err)
		}
	}
}

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type nodeRunner struct{ fh *fakeHost }

func (n nodeRunner) RunCmd(ctx context.Context, c execx.Cmd) (execx.Result, error) {
	if strings.HasSuffix(c.Binary, "/bin/node") && !strings.HasPrefix(c.Binary, "/usr/") {
		return execx.Result{Stdout: []byte("v22.11.0\n")}, nil
	}
	return n.fh.RunCmd(ctx, c)
}

func nodeEnv(t *testing.T, body []byte) (*Env, *int) {
	h := newFakeHost()
	e := h.env()
	e.Root = t.TempDir()
	e.Run = nodeRunner{h}
	hits := 0
	e.HTTP = &http.Client{Transport: rt(func(r *http.Request) (*http.Response, error) {
		hits++
		if r.URL.Host != "nodejs.org" || r.URL.Scheme != "https" {
			return nil, errors.New("unexpected host " + r.URL.Host)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, nil
	}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return e, &hits
}

func nodeInstallReq(t *testing.T, sha string) Request {
	return mustReq(t, KindInstall, `{"operationId":"`+opID+`","pluginId":"nodejs-app","adapter":"nodejs-app","versionId":"22.11.0","options":{},"artifacts":{"arm64":{"url":"https://nodejs.org/dist/v22.11.0/node-v22.11.0-linux-arm64.tar.gz","sha256":"`+sha+`"}}}`)
}

func TestNodeAppInstallAndShaMismatch(t *testing.T) {
	body := tarGz(t, []entry{{name: top + "/bin/node", typ: tar.TypeReg, body: "ELF", mode: 0o755},
		{name: top + "/bin/npm", typ: tar.TypeSymlink, link: "node"}})
	sum := sha256.Sum256(body)
	good := hex.EncodeToString(sum[:])

	e, _ := nodeEnv(t, body)
	st := NewStore(t.TempDir())
	r := (&Flow{Env: e, Store: st}).Run(t.Context(), KindInstall, nodeInstallReq(t, strings.Repeat("0", 64)))
	if r.Status != StatusFailed || r.Error.Code != CodeUntrustedSource {
		t.Fatalf("sha mismatch: %+v", r)
	}
	ents, _ := os.ReadDir(e.path(NodeRuntimesDir))
	if len(ents) != 0 {
		t.Fatalf("something left after a sha mismatch: %v", ents)
	}

	r = (&Flow{Env: e, Store: st}).Run(t.Context(), KindInstall, nodeInstallReq(t, good))
	if r.Status != StatusInstalled || r.Path != "/opt/ppanel/runtimes/node/22.11.0" {
		t.Fatalf("install: %+v", r)
	}
	if _, ok := readMarker(e, r.Path); !ok {
		t.Fatal("marker missing")
	}
	// forced failure removes only the new directory
	e2, _ := nodeEnv(t, body)
	r = (&Flow{Env: e2, Store: NewStore(t.TempDir()), Hooks: Hooks{ForceVerifyFailure: true}}).Run(t.Context(), KindInstall, nodeInstallReq(t, good))
	if r.Status != StatusRolledBack {
		t.Fatalf("hook: %+v", r)
	}
	if _, err := os.Stat(e2.path("/opt/ppanel/runtimes/node/22.11.0")); err == nil {
		t.Fatal("runtime dir left after rollback")
	}
	// uninstall refuses a directory without the marker
	_ = os.MkdirAll(e2.path("/opt/ppanel/runtimes/node/20.1.0"), 0o755)
	ur := (&Flow{Env: e2, Store: NewStore(t.TempDir())}).Run(t.Context(), KindUninstall,
		mustReq(t, KindUninstall, `{"operationId":"`+opID+`","pluginId":"nodejs-app","adapter":"nodejs-app","versionId":"20.1.0","options":{}}`))
	if ur.Status != StatusFailed || ur.Error.Code != CodeNotManaged {
		t.Fatalf("unmanaged uninstall: %+v", ur)
	}
}
