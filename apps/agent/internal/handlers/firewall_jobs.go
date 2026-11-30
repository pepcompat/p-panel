package handlers

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/firewall"
	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
)

// ---------------- P11 firewall.* (docs/P11_FIREWALL_CONTRACT.md §4, §6) ----------------
//
// Structured rules only: the params carry resolved rules (literal CIDRs), never nft/ufw text. The
// agent renders from fixed templates, snapshots pPanel's own objects, arms a detached watchdog that
// restores them at the deadline unless confirmed, applies, and probes the Center.

func fwManager(d *Deps) (*firewall.Manager, error) {
	if d.Firewall == nil {
		return nil, jobs.Errorf(firewall.CodeFirewallDisabled, "firewall jobs are disabled on this agent (local config firewall.disabled or no state dir)")
	}
	return d.Firewall, nil
}

// FirewallInspect implements firewall.inspect { backend? } (read-only).
type FirewallInspect struct{ d *Deps }

func (*FirewallInspect) Type() string           { return "firewall.inspect" }
func (*FirewallInspect) Mutating() bool         { return false }
func (*FirewallInspect) Timeout() time.Duration { return 2 * time.Minute }
func (*FirewallInspect) Decode(raw json.RawMessage) (any, error) {
	return firewall.DecodeInspect(raw)
}
func (h *FirewallInspect) Preflight(any) error { _, err := fwManager(h.d); return err }
func (h *FirewallInspect) Run(ctx context.Context, params any) (any, error) {
	m, err := fwManager(h.d)
	if err != nil {
		return nil, err
	}
	return m.Inspect(ctx, params.(firewall.InspectParams).Backend)
}

// FirewallApply implements firewall.apply (and, with restore=true, firewall.restore).
type FirewallApply struct {
	d       *Deps
	restore bool
}

func (h *FirewallApply) Type() string {
	if h.restore {
		return "firewall.restore"
	}
	return "firewall.apply"
}
func (*FirewallApply) Mutating() bool { return true }

// Timeout: UFW applies run one ufw invocation per rendered rule (each reloads the firewall).
func (*FirewallApply) Timeout() time.Duration { return 10 * time.Minute }
func (h *FirewallApply) Decode(raw json.RawMessage) (any, error) {
	return firewall.DecodeApply(raw, h.restore)
}
func (h *FirewallApply) Preflight(any) error { _, err := fwManager(h.d); return err }
func (h *FirewallApply) Run(ctx context.Context, params any) (any, error) {
	m, err := fwManager(h.d)
	if err != nil {
		return nil, err
	}
	return m.Apply(ctx, params.(firewall.ApplyParams))
}

// FirewallConfirm implements firewall.confirm { applyId }.
type FirewallConfirm struct{ d *Deps }

func (*FirewallConfirm) Type() string           { return "firewall.confirm" }
func (*FirewallConfirm) Mutating() bool         { return true }
func (*FirewallConfirm) Timeout() time.Duration { return 2 * time.Minute }
func (*FirewallConfirm) Decode(raw json.RawMessage) (any, error) {
	return firewall.DecodeID(raw)
}
func (h *FirewallConfirm) Preflight(any) error { _, err := fwManager(h.d); return err }
func (h *FirewallConfirm) Run(ctx context.Context, params any) (any, error) {
	m, err := fwManager(h.d)
	if err != nil {
		return nil, err
	}
	return m.Confirm(ctx, params.(firewall.IDParams).ApplyID)
}

// FirewallRollback implements firewall.rollback { applyId }.
type FirewallRollback struct{ d *Deps }

func (*FirewallRollback) Type() string           { return "firewall.rollback" }
func (*FirewallRollback) Mutating() bool         { return true }
func (*FirewallRollback) Timeout() time.Duration { return 5 * time.Minute }
func (*FirewallRollback) Decode(raw json.RawMessage) (any, error) {
	return firewall.DecodeID(raw)
}
func (h *FirewallRollback) Preflight(any) error { _, err := fwManager(h.d); return err }
func (h *FirewallRollback) Run(ctx context.Context, params any) (any, error) {
	m, err := fwManager(h.d)
	if err != nil {
		return nil, err
	}
	return m.Rollback(ctx, params.(firewall.IDParams).ApplyID)
}
