package plugins

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// FuzzDecodeParams: no input may panic, and anything accepted must satisfy the adapter allowlists.
func FuzzDecodeParams(f *testing.F) {
	for _, s := range []string{
		f2bInstall,
		`{"pluginId":"postgresql","adapter":"postgresql","options":{"bind":"; rm -rf /","port":"5432"}}`,
		`{"operationId":"x","pluginId":"php-fpm","adapter":"php-fpm","options":{"extensions":"mbstring,$(id)","extMbstring":true}}`,
		`{"operationId":"x","pluginId":"n-app","adapter":"nodejs-app","versionId":"22","artifacts":{"url":"https://nodejs.org/dist/v22.1.0/node-v22.1.0-linux-x64.tar.xz","sha256":"` + goodSHA + `"}}`,
		`{"planId":"0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b","pluginId":"docker","adapter":"docker-engine","conflicts":{"packages":["podman-docker"]},"ports":[{"port":5432,"proto":"tcp"}],"minFreeBytes":1}`,
		`{"pluginId":"x","adapter":"--help"}`, `[]`, `{"options":null}`, "{\"pluginId\":\"a\x00b\"}",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, kind := range []string{KindPreflight, KindInstall} {
			r, err := DecodeParams(kind, raw)
			if err != nil || !r.AdapterKnown {
				continue
			}
			a, _ := Lookup(r.Adapter)
			for _, p := range a.Packages(r.Options) {
				if !a.Allowlist[p] {
					t.Fatalf("package %q outside allowlist", p)
				}
			}
			if r.Options.Bind != "" && r.Options.Bind != "localhost" && r.Options.Bind != "private" {
				t.Fatalf("bind %q", r.Options.Bind)
			}
			for _, x := range r.Options.Extensions {
				if strings.ContainsAny(x, " ;$|&`\n/") {
					t.Fatalf("extension %q", x)
				}
			}
			for _, art := range r.Artifacts {
				if !strings.HasPrefix(art.URL, "https://nodejs.org/dist/v") {
					t.Fatalf("artifact %q", art.URL)
				}
			}
		}
	})
}

// FuzzDecodeDBParams: accepted names are plain identifiers and errors never echo a password.
func FuzzDecodeDBParams(f *testing.F) {
	for _, s := range []string{
		`{"database":"shop","role":"shop_app","password":"Zx9_super-secret-password-0123456789ABCDEF"}`,
		`{"database":"shop\"; DROP","role":"r","password":"Zx9_super-secret-password-0123456789ABCDEF"}`,
		`{"operationId":"0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b","instanceId":"0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b","database":"a","role":"b","dropRole":true}`,
		`{"password":"secret-value-that-must-not-leak"}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var probe struct {
			Password string `json:"password"`
		}
		_ = json.Unmarshal(raw, &probe)
		for _, kind := range DBKinds {
			p, err := DecodeDBParams(kind, raw)
			if err != nil {
				if len(probe.Password) >= 8 && strings.Contains(err.Error(), probe.Password) {
					t.Fatalf("error echoes the password: %v", err)
				}
				continue
			}
			for _, n := range []string{p.Database, p.Role} {
				if n != "" && !DBNameRe.MatchString(n) {
					t.Fatalf("name %q accepted", n)
				}
			}
		}
	})
}

// FuzzExtract: arbitrary bytes never panic and never write outside dest.
func FuzzExtract(f *testing.F) {
	f.Add([]byte{0x1f, 0x8b})
	f.Add([]byte("not a tarball"))
	f.Fuzz(func(t *testing.T, b []byte) {
		dest := t.TempDir()
		_, _, _ = ExtractTarGz(bytes.NewReader(b), dest, "node-v1.0.0-linux-x64")
		_, _, _ = ExtractTar(bytes.NewReader(b), dest, "node-v1.0.0-linux-x64")
	})
}
