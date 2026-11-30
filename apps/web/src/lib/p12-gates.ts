/**
 * Pure P12 UI rules: installation / operation / plan state → tone (a failure state is never green,
 * and an "installed" row is green only when its verification passed and there is no drift),
 * manifest-typed option validation (only values the manifest allows can leave the form), wizard
 * gating from the Center's preflight verdict, and database name validation. The Center and the
 * agent enforce all of this again; the UI only mirrors it.
 */
import type { Server } from '@ppanel/shared-contracts';
import type { Tone } from '@/components/ui/badge';
import type { MessageKey } from '@/i18n/en';
import { isApiError } from './api/errors';
import {
  DB_IDENT_RE,
  PLUGIN_BLOCKING_FINDINGS,
  PLUGIN_WARNING_FINDINGS,
  RESERVED_DB_NAMES,
  SAFE_OPTION_VALUE_RE,
  type CatalogEntry,
  type InstallationState,
  type OperationStatus,
  type PlanStatus,
  type PlanTarget,
  type PluginInstallationView,
  type PluginManifest,
  type PluginOperationView,
  type PluginOption,
  type PluginOptionValue,
  type PluginPlanView,
  type PluginRisk,
} from './api/p12-types';

// ---------------------------------------------------------------- tones

export const INSTALL_STATE_TONE: Record<InstallationState, Tone> = {
  installing: 'info',
  installed: 'ok',
  verify_failed: 'crit',
  rolled_back: 'warn',
  requires_manual_recovery: 'crit',
  uninstalling: 'info',
  uninstalled: 'off',
  failed: 'crit',
};
export const FAILURE_STATES: readonly InstallationState[] = [
  'verify_failed',
  'rolled_back',
  'requires_manual_recovery',
  'failed',
];
export const RISK_TONE: Record<PluginRisk, Tone> = { low: 'off', medium: 'warn', high: 'crit' };

export interface InstallDisplay {
  state: InstallationState;
  tone: Tone;
  /** installed + verification passed + no drift */
  healthy: boolean;
  verifyFailed: boolean;
  drift: boolean;
}

/** Never green unless verification passed: installed + failed checks → crit, + drift → warn. */
export function installDisplay(
  i: Pick<PluginInstallationView, 'state' | 'drift' | 'verify'>,
): InstallDisplay {
  const verifyFailed = i.state === 'installed' && i.verify?.ok === false;
  const unverified = i.state === 'installed' && !i.verify;
  let tone = INSTALL_STATE_TONE[i.state];
  if (verifyFailed) tone = 'crit';
  else if (i.state === 'installed' && (i.drift || unverified)) tone = 'warn';
  return {
    state: verifyFailed ? 'verify_failed' : i.state,
    tone,
    healthy: i.state === 'installed' && i.verify?.ok === true && !i.drift,
    verifyFailed,
    drift: i.drift,
  };
}

const OP_TONE: Record<OperationStatus, Tone> = {
  queued: 'off',
  running: 'info',
  succeeded: 'ok',
  rolled_back: 'warn',
  requires_manual_recovery: 'crit',
  failed: 'crit',
};
export const isOpLive = (s: OperationStatus) => s === 'queued' || s === 'running';

/**
 * A finished operation is green only when it succeeded AND the agent's result does not report a
 * failed verification (`verify_failed` / `verify.ok === false`).
 */
export function operationTone(op: Pick<PluginOperationView, 'status' | 'result'>): Tone {
  if (op.status === 'succeeded') {
    const r = op.result;
    if (r?.status === 'verify_failed' || r?.status === 'failed' || r?.verify?.ok === false)
      return 'crit';
    if (r?.status === 'rolled_back') return 'warn';
    if (r?.status === 'requires_manual_recovery') return 'crit';
    return 'ok';
  }
  return OP_TONE[op.status];
}

const PLAN_TONE: Record<PlanStatus, Tone> = {
  preflighting: 'info',
  blocked: 'crit',
  awaiting_approval: 'warn',
  ready: 'info',
  executing: 'info',
  completed: 'ok',
  partially_failed: 'warn',
  failed: 'crit',
  stale: 'off',
};
export const PLAN_STARTED: readonly PlanStatus[] = [
  'executing',
  'completed',
  'partially_failed',
  'failed',
];

/** Plan tone: "completed" is green only when every operation we know of ended healthy. */
export function planDisplay(
  p: Pick<PluginPlanView, 'status'>,
  ops: ReadonlyArray<Pick<PluginOperationView, 'status' | 'result'>> = [],
): { status: PlanStatus; tone: Tone } {
  if (p.status === 'completed' && ops.some((o) => !isOpLive(o.status) && operationTone(o) !== 'ok'))
    return {
      status: ops.every((o) => operationTone(o) !== 'ok') ? 'failed' : 'partially_failed',
      tone: ops.every((o) => operationTone(o) !== 'ok') ? 'crit' : 'warn',
    };
  return { status: p.status, tone: PLAN_TONE[p.status] };
}

// ---------------------------------------------------------------- options

export type OptionError = 'required' | 'notAllowed' | 'port' | 'pattern' | 'type';

const PORT_RE = /^\d{1,5}$/;

/**
 * Validate one form value against its manifest option, mirroring shared `validatePluginOptions`
 * (enum ∈ values, port integer in min..max, string matches the anchored manifest pattern AND
 * SAFE_OPTION_VALUE_RE). Returns the normalised value (ports as numbers) or an error.
 */
export function validateOption(
  o: PluginOption,
  raw: unknown,
): { ok: true; value: PluginOptionValue } | { ok: false; error: OptionError } {
  if (raw === undefined || raw === null || raw === '') return { ok: false, error: 'required' };
  switch (o.type) {
    case 'boolean':
      return typeof raw === 'boolean' ? { ok: true, value: raw } : { ok: false, error: 'type' };
    case 'enum':
      return typeof raw === 'string' && o.values.includes(raw) && SAFE_OPTION_VALUE_RE.test(raw)
        ? { ok: true, value: raw }
        : { ok: false, error: 'notAllowed' };
    case 'port': {
      if (typeof raw !== 'number' && typeof raw !== 'string') return { ok: false, error: 'port' };
      const s = String(raw);
      if (!PORT_RE.test(s)) return { ok: false, error: 'port' };
      const n = Number(s);
      return n >= (o.min ?? 1) && n <= (o.max ?? 65535)
        ? { ok: true, value: n }
        : { ok: false, error: 'port' };
    }
    case 'string': {
      if (typeof raw !== 'string') return { ok: false, error: 'type' };
      let re: RegExp;
      try {
        re = new RegExp(o.pattern);
      } catch {
        return { ok: false, error: 'pattern' };
      }
      return SAFE_OPTION_VALUE_RE.test(raw) && re.test(raw)
        ? { ok: true, value: raw }
        : { ok: false, error: 'pattern' };
    }
    default:
      return { ok: false, error: 'type' };
  }
}

/** Manifest defaults (first enum value / false when no default is declared). */
export function defaultOptions(
  m: Pick<PluginManifest, 'options'>,
): Record<string, PluginOptionValue> {
  const out: Record<string, PluginOptionValue> = {};
  for (const o of m.options) {
    if (o.default !== undefined) out[o.key] = o.default;
    else if (o.type === 'enum') out[o.key] = o.values[0]!;
    else if (o.type === 'boolean') out[o.key] = false;
  }
  return out;
}

/**
 * Validate a whole option form. Keys the manifest doesn't declare are dropped (never sent); the
 * returned `values` only ever contain manifest-valid values.
 */
export function validateOptions(
  m: Pick<PluginManifest, 'options'>,
  raw: Record<string, unknown>,
): {
  values: Record<string, PluginOptionValue>;
  errors: Record<string, OptionError>;
  ok: boolean;
} {
  const values: Record<string, PluginOptionValue> = {};
  const errors: Record<string, OptionError> = {};
  for (const o of m.options) {
    const r = validateOption(o, raw[o.key]);
    if (r.ok) values[o.key] = r.value;
    else errors[o.key] = r.error;
  }
  return { values, errors, ok: Object.keys(errors).length === 0 };
}

export function defaultVersion(m: Pick<PluginManifest, 'versions'>): string {
  return (m.versions.find((v) => v.default) ?? m.versions[0])?.id ?? '';
}

// ---------------------------------------------------------------- catalog / compatibility

/** Why a catalog entry can't be installed at all (null = installable). */
export function notInstallableReason(
  e: Pick<CatalogEntry, 'installable' | 'support' | 'trust' | 'adapter'> & {
    notInstallableReason?: CatalogEntry['notInstallableReason'];
  },
): MessageKey | null {
  if (e.trust === 'untrusted' || e.notInstallableReason === 'PLUGIN_UNTRUSTED')
    return 'p12.why.untrusted';
  if (e.support === 'unsupported' || e.notInstallableReason === 'PLUGIN_UNSUPPORTED')
    return 'p12.why.unsupported';
  if (!e.adapter || e.notInstallableReason === 'ADAPTER_MISSING') return 'p12.why.noAdapter';
  if (!e.installable) return 'p12.why.notInstallable';
  return null;
}

/** Client-side hint only; the agent preflight is authoritative (UNSUPPORTED_OS). */
export function osCompatible(m: Pick<PluginManifest, 'os'>, s: Pick<Server, 'os'>): boolean | null {
  if (!s.os) return null;
  const os = s.os;
  return m.os.some(
    (x) =>
      x.id === os.id &&
      x.versions.includes(os.version) &&
      (!os.arch || (x.arch as readonly string[]).includes(os.arch)),
  );
}

/** Target selection: servers whose agent can't run a preflight are not selectable. */
export function targetBlockedKey(s: Pick<Server, 'status'>): MessageKey | null {
  if (s.status === 'online' || s.status === 'degraded') return null;
  return 'p12.wizard.targetOffline';
}

// ---------------------------------------------------------------- plan gating

export const BLOCKING_CODES: readonly string[] = PLUGIN_BLOCKING_FINDINGS;
export const WARNING_CODES: readonly string[] = PLUGIN_WARNING_FINDINGS;

export const targetBlocked = (t: Pick<PlanTarget, 'status' | 'preflight'>) =>
  t.status === 'blocked' ||
  (t.preflight.done && !t.preflight.ok) ||
  t.preflight.findings.some((f) => f.severity === 'blocking');

export const warningKey = (serverId: string, code: string) => `${serverId}:${code}`;

/** Acknowledged per-target warning keys → the plan-level finding codes the API expects. */
export const acknowledgedCodes = (acked: string[]) => [
  ...new Set(acked.map((k) => k.slice(k.lastIndexOf(':') + 1)).filter(Boolean)),
];

export interface PlanGate {
  /** preflight still running on at least one target */
  pending: boolean;
  /** targets that preflight stopped (with their blocking findings) */
  blocked: PlanTarget[];
  runnable: PlanTarget[];
  /** `${serverId}:${code}` for every warning on a runnable target */
  warnings: string[];
  unacked: string[];
  /** preflight done, ≥1 runnable target and every warning acknowledged */
  canProceed: boolean;
}

export function planGate(p: Pick<PluginPlanView, 'targets'> | null, acked: string[]): PlanGate {
  const targets = p?.targets ?? [];
  const pending = targets.some((t) => t.status === 'preflighting' || !t.preflight.done);
  const blocked = targets.filter(targetBlocked);
  const runnable = targets.filter((t) => !targetBlocked(t) && t.status === 'ok');
  const warnings = runnable.flatMap((t) =>
    t.preflight.findings
      .filter((f) => f.severity === 'warning')
      .map((f) => warningKey(t.serverId, f.code)),
  );
  const unacked = warnings.filter((w) => !acked.includes(w));
  return {
    pending,
    blocked,
    runnable,
    warnings,
    unacked,
    canProceed: !pending && runnable.length > 0 && unacked.length === 0,
  };
}

export const planIsProduction = (p: Pick<PluginPlanView, 'targets'>) =>
  p.targets.some((t) => t.environment === 'production');

export interface PlanActions {
  selfApproval: boolean;
  canApprove: boolean;
  canExecute: boolean;
}

/**
 * Approve/execute availability: the server's `allowedActions` decide; self-approval is never
 * offered (SELF_APPROVAL_FORBIDDEN) even if the list were to contain it.
 */
export function planActions(
  p: Pick<PluginPlanView, 'status' | 'createdBy' | 'allowedActions'>,
  meId: string | undefined,
): PlanActions {
  const waiting = p.status === 'awaiting_approval';
  const selfApproval = waiting && !!meId && p.createdBy === meId;
  return {
    selfApproval,
    canApprove: waiting && !selfApproval && p.allowedActions.includes('approve'),
    canExecute: p.status === 'ready' && p.allowedActions.includes('execute'),
  };
}

export const planLive = (p: Pick<PluginPlanView, 'status'>) =>
  p.status === 'preflighting' || p.status === 'executing';

// ---------------------------------------------------------------- findings / errors

const KNOWN_FINDINGS = new Set<string>([...BLOCKING_CODES, ...WARNING_CODES]);
export const findingTitleKey = (code: string): MessageKey =>
  (KNOWN_FINDINGS.has(code) ? `p12.finding.${code}` : 'p12.finding.other') as MessageKey;

/** RUNTIME_IN_USE details: the apps that still use the runtime. */
export function runtimeInUseApps(e: unknown): string[] | null {
  if (!isApiError(e) || e.code !== 'RUNTIME_IN_USE') return null;
  type App = { name?: string; id?: string; applicationId?: string };
  const d = e.details as { applications?: App[] } | undefined;
  return (d?.applications ?? []).map((a) => a.name ?? a.applicationId ?? a.id ?? '?');
}

// ---------------------------------------------------------------- databases

export type DbNameError = 'empty' | 'pattern' | 'reserved' | 'exists';

export function validateDbName(name: string, existing: readonly string[] = []): DbNameError | null {
  if (!name) return 'empty';
  if (!DB_IDENT_RE.test(name)) return 'pattern';
  if (
    (RESERVED_DB_NAMES as readonly string[]).includes(name) ||
    name.startsWith('pg_') ||
    name.startsWith('ppanel_')
  )
    return 'reserved';
  if (existing.includes(name)) return 'exists';
  return null;
}

export const ENV_KEY_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
export const defaultEnvKey = (name: string) =>
  `${name.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}_DB_PASSWORD`;
