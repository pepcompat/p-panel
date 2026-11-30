package backupops

import (
	"strings"
	"testing"
)

const mdbID = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"

func managedTarget(over map[string]any) map[string]any {
	t := map[string]any{"type": "postgres", "source": "managed_database", "managedDatabaseId": mdbID, "credentialRefId": mdbID,
		"host": "127.0.0.1", "port": 5432, "database": "shop", "user": "shop_app", "passwordSecretKey": "PPANEL_DB_PASSWORD"}
	for k, v := range over {
		if v == nil {
			delete(t, k)
		} else {
			t[k] = v
		}
	}
	return t
}

func TestManagedDatabaseBackupTarget(t *testing.T) {
	p, err := DecodeBackup(mustJSON(backupRaw(managedTarget(nil))))
	if err != nil {
		t.Fatal(err)
	}
	tg := p.Targets[0]
	if !tg.IsHostDB() || tg.Host != "127.0.0.1" || tg.Port != 5432 || tg.App != "" {
		t.Fatalf("target: %+v", tg)
	}
	if _, err := DecodeBackup(mustJSON(backupRaw(managedTarget(map[string]any{"host": "10.110.0.5"})))); err != nil {
		t.Fatalf("private host: %v", err)
	}
	bad := map[string]map[string]any{
		"public host":   {"host": "203.0.113.7"},
		"wildcard":      {"host": "0.0.0.0"},
		"hostname":      {"host": "db.example.com"},
		"ipv6":          {"host": "::1"},
		"with app":      {"app": "shop"},
		"with service":  {"service": "db"},
		"mysql":         {"type": "mysql"},
		"bad source":    {"source": "app"},
		"no port":       {"port": nil},
		"bad uuid":      {"credentialRefId": "x"},
		"db injection":  {"database": "shop;drop"},
		"user dash":     {"user": "-U"},
		"unknown field": {"command": "id"},
	}
	for name, over := range bad {
		if _, err := DecodeBackup(mustJSON(backupRaw(managedTarget(over)))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestManagedDatabaseRestoreScratchOnly(t *testing.T) {
	rt := func(over map[string]any) map[string]any {
		m := managedTarget(over)
		if _, ok := over["mode"]; !ok {
			m["mode"] = "scratch"
		}
		return map[string]any{"restoreId": runID, "repo": repo(), "snapshotId": "abcdef12", "target": m, "verify": true}
	}
	p, err := DecodeRestore(mustJSON(rt(nil)))
	if err != nil || !p.Target.IsHostDB() || p.Target.Mode != "scratch" {
		t.Fatalf("scratch: %v %+v", err, p.Target)
	}
	if _, err := DecodeRestore(mustJSON(rt(map[string]any{"mode": "in_place"}))); err == nil {
		t.Fatal("in_place restore of a managed database accepted")
	}
	if _, err := DecodeRestore(mustJSON(rt(map[string]any{"scratchImage": "postgres:16"}))); err == nil {
		t.Fatal("unpinned scratch image accepted")
	}
}

func TestManagedDatabaseConnAndHelper(t *testing.T) {
	p, _ := DecodeBackup(mustJSON(backupRaw(managedTarget(map[string]any{"host": "10.110.0.5", "port": 5433}))))
	s := &session{env: map[string]string{"PPANEL_DB_PASSWORD": "pw-value"}}
	c, err := s.appConn(p.Targets[0], "label")
	if err != nil || c.Network != "host" || c.Host != "10.110.0.5" || c.Port != 5433 || c.App != "" {
		t.Fatalf("conn: %+v %v", c, err)
	}
	argv := strings.Join(DumpCommand(c), " ")
	if strings.Contains(argv, "pw-value") || !strings.Contains(argv, "--host=10.110.0.5 --port=5433 --username=shop_app --dbname=shop") {
		t.Fatalf("dump argv: %s", argv)
	}
	body := HelperCreateBody(HelperSpec{Image: "x@sha256:" + strings.Repeat("a", 64), Network: "host", Hostname: "node", Env: []string{c.passwordEnv()}})
	if _, ok := body["Hostname"]; ok {
		t.Fatal("hostname set with the host network (docker refuses it)")
	}
	if body["HostConfig"].(map[string]any)["Privileged"] != false {
		t.Fatal("helper privileged")
	}
	if _, err := (&session{env: map[string]string{}}).appConn(p.Targets[0], "l"); err == nil {
		t.Fatal("missing secret accepted")
	}
}

func TestManagedScratchImageDefault(t *testing.T) {
	p, err := DecodeRestore(mustJSON(map[string]any{"restoreId": runID, "repo": repo(), "snapshotId": "abcdef12", "verify": true,
		"target": func() map[string]any { m := managedTarget(nil); m["mode"] = "scratch"; return m }()}))
	if err != nil || p.Target.ScratchImage != ManagedScratchImage {
		t.Fatalf("default scratch image: %v %q", err, p.Target.ScratchImage)
	}
}
