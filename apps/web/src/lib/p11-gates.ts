/**
 * Pure P11 UI rules: status → tone mapping (a rollout is green only when every target is committed),
 * wizard gating from the server's preflight verdict (blocking findings hard-block; high findings need
 * explicit acknowledgement), rollout actions and 422 detail parsing. The Center enforces all of this;
 * the UI only mirrors it and never computes its own lockout verdict.
 */
import type { Tone } from '@/components/ui/badge';
import type { MessageKey } from '@/i18n/en';
import { isApiError } from './api/errors';
import type {
  FirewallRollout,
  FirewallRolloutTarget,
  PlanFinding,
  PlanRisk,
  RolloutAction,
  RolloutStatus,
  TargetStatus,
  ValidateResult,
} from './api/p11-types';

export interface BlockedTargetDetail {
  serverId?: string | null;
  serverName?: string | null;
  findings: PlanFinding[];
}

// ---------------------------------------------------------------- status mapping

export const TARGET_TONE: Record<TargetStatus, Tone> = {
  pending: 'off',
  applying: 'info',
  verifying: 'info',
  committed: 'ok',
  rolled_back: 'warn',
  failed: 'crit',
  skipped: 'off',
  restoring: 'info',
  restored: 'off',
};

const ROLLOUT_TONE: Record<RolloutStatus, Tone> = {
  blocked: 'crit',
  awaiting_approval: 'warn',
  ready: 'info',
  running: 'info',
  paused: 'warn',
  partially_applied: 'warn',
  completed: 'ok',
  failed: 'crit',
  cancelled: 'off',
  restoring: 'info',
  restored: 'off',
};

export type TargetCounts = Record<TargetStatus, number>;
export function targetCounts(targets: readonly Pick<FirewallRolloutTarget, 'status'>[]) {
  const c = {
    pending: 0,
    applying: 0,
    verifying: 0,
    committed: 0,
    rolled_back: 0,
    failed: 0,
    skipped: 0,
    restoring: 0,
    restored: 0,
  } satisfies TargetCounts;
  for (const t of targets) c[t.status]++;
  return c;
}

export interface RolloutDisplay {
  /** the status we show (may be stricter than the row's own status) */
  status: RolloutStatus;
  tone: Tone;
  /** some targets committed, others not, and the rollout has stopped */
  partial: boolean;
  counts: TargetCounts;
  total: number;
}

export type RolloutLike = { status: RolloutStatus } & (
  | { targets: readonly Pick<FirewallRolloutTarget, 'status'>[]; counts?: unknown }
  | { counts: Partial<TargetCounts> & { total?: number }; targets?: undefined }
);

function countsOf(r: RolloutLike): { counts: TargetCounts; total: number } {
  if (r.targets) return { counts: targetCounts(r.targets), total: r.targets.length };
  const base = targetCounts([]);
  const c = (r.counts ?? {}) as Partial<TargetCounts> & { total?: number };
  for (const k of Object.keys(base) as TargetStatus[]) base[k] = Number(c[k] ?? 0);
  const sum = Object.values(base).reduce((a, b) => a + b, 0);
  return { counts: base, total: Math.max(sum, Number(c.total ?? 0)) };
}

/**
 * Honest status: `completed`/green only when there is at least one target and every target is
 * `committed`. A rollout row that claims `completed` with any other target is downgraded to
 * `partially_applied` (some committed) or `failed` (none), never shown green.
 */
export function rolloutDisplay(r: RolloutLike): RolloutDisplay {
  const { counts, total } = countsOf(r);
  const allCommitted = total > 0 && counts.committed === total;
  let status = r.status;
  if (status === 'completed' && !allCommitted)
    status = counts.committed > 0 ? 'partially_applied' : 'failed';
  const stopped = !['running', 'restoring'].includes(status);
  const partial =
    status === 'partially_applied' ||
    (stopped && counts.committed > 0 && counts.committed < total && status !== 'restored');
  let tone = ROLLOUT_TONE[status];
  if (tone === 'ok' && !allCommitted) tone = 'warn';
  return { status, tone, partial, counts, total };
}

export const targetTone = (s: TargetStatus): Tone => TARGET_TONE[s];
export const isTargetLive = (s: TargetStatus) =>
  s === 'applying' || s === 'verifying' || s === 'restoring';
export const isRolloutLive = (s: RolloutStatus) => s === 'running' || s === 'restoring';

export const RISK_TONE: Record<PlanRisk, Tone> = {
  low: 'ok',
  medium: 'info',
  high: 'warn',
  critical: 'crit',
};
export const SEVERITY_TONE: Record<PlanFinding['severity'], Tone> = {
  blocking: 'crit',
  high: 'warn',
  medium: 'info',
  low: 'off',
};

// ---------------------------------------------------------------- findings

/** The two protected management paths (§5). */
export const MANAGEMENT_CODES = ['LOCKOUT_SSH', 'LOCKOUT_CENTER_PATH'] as const;
export const isManagementCode = (c: string) => (MANAGEMENT_CODES as readonly string[]).includes(c);

const KNOWN_CODES = [
  'LOCKOUT_SSH',
  'LOCKOUT_CENTER_PATH',
  'WEB_PORT_BLOCKED',
  'CAPABILITY_UNSUPPORTED',
  'DRIFT_UNREVIEWED',
  'BACKEND_UNAVAILABLE',
  'ADDRESS_UNRESOLVED',
  'DB_PORT_PUBLIC',
  'DEFAULT_DENY_NO_ALLOW',
  'RULE_SHADOWED',
  'BROAD_SOURCE',
  'NO_CHANGE',
] as const;
/** Human explanation for a finding code, or null (then the server's message is shown alone). */
export function findingExplainKey(code: string): MessageKey | null {
  return (KNOWN_CODES as readonly string[]).includes(code)
    ? (`p11.finding.${code}` as MessageKey)
    : null;
}

export interface TargetFindings {
  serverName: string;
  serverId?: string | null;
  findings: PlanFinding[];
}

export interface WizardGate {
  blocking: Array<PlanFinding & { serverName: string }>;
  high: Array<PlanFinding & { serverName: string }>;
  /** unique high codes to acknowledge (sent as acknowledgedRisks) */
  highCodes: string[];
  unacknowledged: string[];
  /** a management path (SSH / Center) would be cut */
  lockout: boolean;
  canProceed: boolean;
}

/** Wizard gating from the server's validate result (never from a local re-computation). */
export function wizardGate(
  targets: readonly TargetFindings[] | null | undefined,
  acknowledged: readonly string[],
): WizardGate {
  const blocking: WizardGate['blocking'] = [];
  const high: WizardGate['high'] = [];
  for (const t of targets ?? [])
    for (const f of t.findings) {
      if (f.severity === 'blocking') blocking.push({ ...f, serverName: t.serverName });
      else if (f.severity === 'high') high.push({ ...f, serverName: t.serverName });
    }
  const highCodes = [...new Set(high.map((f) => f.code))].sort();
  const unacknowledged = highCodes.filter((c) => !acknowledged.includes(c));
  return {
    blocking,
    high,
    highCodes,
    unacknowledged,
    lockout: blocking.some((f) => isManagementCode(f.code)),
    canProceed: !!targets && blocking.length === 0 && unacknowledged.length === 0,
  };
}

export const targetLabel = (t: { serverName: string | null; cloudFirewallName?: string | null }) =>
  t.serverName ?? t.cloudFirewallName ?? '?';

export const validateTargets = (v: ValidateResult | null | undefined): TargetFindings[] | null =>
  v
    ? v.targets.map((t) => ({
        serverName: targetLabel(t),
        serverId: t.serverId,
        findings: t.preflight.findings,
      }))
    : null;

/** Per-target findings from a 422 (MANAGEMENT_LOCKOUT, DRIFT_UNREVIEWED, …) error body. */
export function blockedDetails(e: unknown): BlockedTargetDetail[] | null {
  if (!isApiError(e) || e.status !== 422) return null;
  const d = e.details as unknown;
  const list = Array.isArray(d)
    ? d
    : d && typeof d === 'object' && Array.isArray((d as { targets?: unknown }).targets)
      ? (d as { targets: unknown[] }).targets
      : null;
  if (!list) return null;
  const out: BlockedTargetDetail[] = [];
  for (const x of list) {
    if (!x || typeof x !== 'object') continue;
    const o = x as Record<string, unknown>;
    if (!Array.isArray(o.findings)) continue;
    out.push({
      serverId: typeof o.serverId === 'string' ? o.serverId : null,
      serverName: typeof o.serverName === 'string' ? o.serverName : null,
      findings: o.findings as PlanFinding[],
    });
  }
  return out.length ? out : null;
}

// ---------------------------------------------------------------- rollout actions

export interface RolloutActions {
  /** what the Center allows this caller to do now (`allowedActions`) */
  available: RolloutAction[];
  /** creator looking at their own awaiting rollout: approve is impossible for them */
  selfApproval: boolean;
  /** production rollouts need a fresh 2FA code for every write */
  stepUp: boolean;
}

export function rolloutActions(
  r: Pick<FirewallRollout, 'status' | 'createdBy' | 'allowedActions' | 'approvalRequired'>,
  meId: string | undefined,
): RolloutActions {
  const selfApproval = r.status === 'awaiting_approval' && r.createdBy === meId;
  const available = (r.allowedActions ?? []).filter((a) => !(a === 'approve' && selfApproval));
  return { available, selfApproval, stepUp: r.approvalRequired };
}

export const isProductionRollout = (
  r: Pick<FirewallRollout, 'approvalRequired'> & {
    targets?: readonly Pick<FirewallRolloutTarget, 'environment'>[];
  },
) => r.approvalRequired || !!r.targets?.some((t) => t.environment === 'production');

/** High findings of a rollout plan (to acknowledge at start). */
export const rolloutHighCodes = (r: Pick<FirewallRollout, 'requiredAcknowledgements'>) =>
  [...new Set(r.requiredAcknowledgements ?? [])].sort() as string[];

export function secondsLeft(iso: string | null | undefined, now = Date.now()): number | null {
  if (!iso) return null;
  return Math.max(0, Math.round((Date.parse(iso) - now) / 1000));
}

export const shortSha = (s: string | null | undefined) => (s ? s.slice(0, 12) : '—');

export const firewallHref = (tab?: string, extra: Record<string, string> = {}) => {
  const p = new URLSearchParams({ ...(tab ? { tab } : {}), ...extra });
  const q = p.toString();
  return q ? `/firewall?${q}` : '/firewall';
};
