package firewall

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/ppanel/ppanel/apps/agent/internal/execx"
)

// TestLabFirewall drives the REAL Manager on a P11 lab node (lab-node-f1 / f2) as root, with the REAL
// detached watchdog (`<agent binary> firewall-watchdog`). Opt-in, run INSIDE the node:
//
//	PPANEL_LAB_FW=1 PPANEL_LAB_FW_ACTION=apply|confirm|rollback|inspect|reconcile \
//	PPANEL_LAB_FW_PARAMS='<firewall.apply params JSON>' PPANEL_LAB_FW_APPLY_ID=<id> \
//	PPANEL_LAB_FW_PROBE=ok|fail PPANEL_LAB_AGENT_BIN=/opt/ppanel-agent/ppanel-agent-linux-arm64 \
//	PPANEL_LAB_STATE_DIR=/var/lib/ppanel-agent ./firewall.test -test.run TestLabFirewall -test.v
//
// Prints `RESULT <json>`. The test process exits right after the action: for `apply`, that is exactly
// "the agent is gone" — only the detached watchdog remains to restore at the deadline.
func TestLabFirewall(t *testing.T) {
	if os.Getenv("PPANEL_LAB_FW") != "1" {
		t.Skip("set PPANEL_LAB_FW=1 to run on a P11 lab node")
	}
	bin := os.Getenv("PPANEL_LAB_AGENT_BIN")
	stateDir := os.Getenv("PPANEL_LAB_STATE_DIR")
	if stateDir == "" {
		stateDir = "/var/lib/ppanel-agent"
	}
	m := &Manager{StateDir: stateDir, Host: &Host{Exec: execx.System{}},
		Probe: func(context.Context, string) ProbeOutcome {
			if os.Getenv("PPANEL_LAB_FW_PROBE") == "fail" {
				return ProbeOutcome{Error: "LAB_PROBE_FORCED_FAILURE"}
			}
			return ProbeOutcome{OK: true, URL: "lab://forced-ok"}
		},
		SpawnWatchdog: (&Spawner{Self: bin, Exec: execx.System{}}).Spawn}
	ctx := context.Background()
	var out any
	var err error
	switch os.Getenv("PPANEL_LAB_FW_ACTION") {
	case "apply", "restore":
		var p ApplyParams
		p, err = DecodeApply(json.RawMessage(os.Getenv("PPANEL_LAB_FW_PARAMS")), os.Getenv("PPANEL_LAB_FW_ACTION") == "restore")
		if err == nil {
			out, err = m.Apply(ctx, p)
		}
	case "confirm":
		out, err = m.Confirm(ctx, os.Getenv("PPANEL_LAB_FW_APPLY_ID"))
	case "rollback":
		out, err = m.Rollback(ctx, os.Getenv("PPANEL_LAB_FW_APPLY_ID"))
	case "inspect":
		out, err = m.Inspect(ctx, os.Getenv("PPANEL_LAB_FW_BACKEND"))
	case "reconcile":
		out = map[string]any{"actions": m.Reconcile(ctx), "report": m.Report()}
	default:
		t.Fatal("PPANEL_LAB_FW_ACTION?")
	}
	if err != nil {
		b, _ := json.Marshal(map[string]any{"error": err.Error()})
		t.Logf("RESULT %s", b)
		return
	}
	b, _ := json.Marshal(out)
	t.Logf("RESULT %s", b)
}
