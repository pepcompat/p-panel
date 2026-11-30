package handlers

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
	"github.com/ppanel/ppanel/apps/agent/internal/plugins"
)

// ---------------- P12 plugin.* and db.postgres.* (docs/P12_PLUGINS_CONTRACT.md §2, §4) ----------------
//
// The agent validates every param (adapter id, typed options, artifact trust list, DB names) before
// ack, then runs `ppanel-agent adapter-exec` with a 0600 params file — as a transient systemd unit
// (ppanel-plugin-<operationId>) when the agent itself runs under systemd, directly otherwise.

// PluginDeps wires the P12 jobs.
type PluginDeps struct {
	Runner *plugins.Runner
	Facts  *plugins.Cache
	// Redact registers secret values for log redaction for the job's lifetime.
	Redact func(values ...string) (release func())
}

func pluginDeps(d *Deps) (*PluginDeps, error) {
	if d.Plugins == nil || d.Plugins.Runner == nil {
		return nil, jobs.Errorf(plugins.CodePluginsDisabled, "plugin and database jobs are disabled on this agent (local config plugins.disabled)")
	}
	return d.Plugins, nil
}

// PluginJob implements plugin.preflight / install / verify / restart / uninstall / update.
type PluginJob struct {
	d    *Deps
	kind string
}

func (h *PluginJob) Type() string { return h.kind }
func (h *PluginJob) Mutating() bool {
	return h.kind != plugins.KindPreflight && h.kind != plugins.KindVerify
}
func (h *PluginJob) Timeout() time.Duration {
	switch h.kind {
	case plugins.KindInstall, plugins.KindUpdate:
		return 40 * time.Minute
	case plugins.KindUninstall:
		return 25 * time.Minute
	case plugins.KindPreflight:
		return 10 * time.Minute
	}
	return 5 * time.Minute
}
func (h *PluginJob) Decode(raw json.RawMessage) (any, error) {
	return plugins.DecodeParams(h.kind, raw)
}
func (h *PluginJob) Preflight(any) error { _, err := pluginDeps(h.d); return err }

func unitName(prefix, id string) string {
	return prefix + "-" + id
}

func (h *PluginJob) Run(ctx context.Context, params any) (any, error) {
	pd, err := pluginDeps(h.d)
	if err != nil {
		return nil, err
	}
	req := params.(plugins.Request)
	id := req.OperationID
	if id == "" {
		id = safeID(jobs.JobID(ctx))
	}
	verb := strings.TrimPrefix(h.kind, "plugin.")
	unit := unitName("ppanel-plugin", id)
	if h.kind == plugins.KindPreflight || h.kind == plugins.KindVerify || h.kind == plugins.KindRestart {
		unit = unitName("ppanel-plugin-"+verb, id)
	}
	// the strictly decoded params go to adapter-exec unchanged; it validates them again
	p := req.Raw
	res, out, err := pd.Runner.Run(ctx, unit, plugins.ExecRequest{Kind: h.kind, Plugin: &p}, h.Timeout()-time.Minute)
	if h.Mutating() && pd.Facts != nil {
		refreshFacts(pd.Facts)
	}
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(res, &m); err != nil {
		return nil, jobs.Errorf(plugins.CodeAdapterExecFailed, "adapter-exec result: %v", err)
	}
	m["execMode"] = out.Mode
	if out.Unit != "" {
		m["unit"] = out.Unit
	}
	if h.kind != plugins.KindPreflight && m["status"] == plugins.StatusFailed {
		code, msg := plugins.CodeOperationFailed, "plugin operation failed"
		if e, ok := m["error"].(map[string]any); ok {
			if c, ok := e["code"].(string); ok && c != "" {
				code = c
			}
			if s, ok := e["message"].(string); ok {
				msg = s
			}
		}
		return nil, &jobs.Error{Code: code, Message: msg, Details: m}
	}
	return m, nil
}

// refreshFacts re-collects the P12 facts right after a mutating job, so the next heartbeat already carries the
// new state (the Center derives instance/drift status from it; a stale cache read as "inactive").
func refreshFacts(c *plugins.Cache) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c.Now(ctx)
}

func safeID(s string) string {
	if plugins.OperationIDRe.MatchString(s) && len(s) <= 64 {
		return s
	}
	return "job"
}

// DBJob implements db.postgres.status / create / rotate / drop.
type DBJob struct {
	d    *Deps
	kind string
}

func (h *DBJob) Type() string           { return h.kind }
func (h *DBJob) Mutating() bool         { return h.kind != plugins.KindDBStatus }
func (h *DBJob) Timeout() time.Duration { return 5 * time.Minute }
func (h *DBJob) Decode(raw json.RawMessage) (any, error) {
	return plugins.DecodeDBParams(h.kind, raw)
}
func (h *DBJob) Preflight(any) error { _, err := pluginDeps(h.d); return err }

func (h *DBJob) Run(ctx context.Context, params any) (any, error) {
	pd, err := pluginDeps(h.d)
	if err != nil {
		return nil, err
	}
	p := params.(plugins.DBParams)
	if p.Password != "" && pd.Redact != nil {
		release := pd.Redact(p.Password)
		defer release()
	}
	id := p.OperationID
	if id == "" {
		id = safeID(jobs.JobID(ctx))
	}
	unit := unitName("ppanel-db-"+strings.TrimPrefix(h.kind, "db.postgres."), id)
	res, out, err := pd.Runner.Run(ctx, unit, plugins.ExecRequest{Kind: h.kind, DB: &p}, h.Timeout()-time.Minute)
	if h.Mutating() && pd.Facts != nil {
		refreshFacts(pd.Facts)
	}
	if err != nil {
		return nil, err
	}
	var r plugins.DBResult
	if err := json.Unmarshal(res, &r); err != nil {
		return nil, jobs.Errorf(plugins.CodeAdapterExecFailed, "adapter-exec result: %v", err)
	}
	r.ExecMode, r.Unit = out.Mode, out.Unit
	if r.Status == "failed" {
		code, msg := plugins.CodeDBFailed, "database operation failed"
		if r.Error != nil {
			code, msg = r.Error.Code, r.Error.Message
		}
		return nil, &jobs.Error{Code: code, Message: msg, Details: r}
	}
	return r, nil
}
