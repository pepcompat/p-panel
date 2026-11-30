/** P12 pure helpers: Center-side preflight, plan actions + hash, result → state mapping, drift. */
import {
  type AgentPluginFact,
  effectivePluginPorts,
  normalizeArch,
  type PluginAction,
  type PluginFinding,
  type PluginInstallationState,
  type PluginManifest,
  type PluginOperationResult,
  type PluginOperationStatus,
  type PluginOptionValues,
  type ServerPluginFacts,
} from '@ppanel/shared-contracts';
import type { Prisma } from '@prisma/client';
import { sha256Hex, stableStringify } from '../common/crypto';

export const json = (v: unknown) => v as Prisma.InputJsonValue;

/** Plans expire (→ PLAN_STALE on execute) after this long. */
export const PLAN_TTL_MS = 60 * 60 * 1000;
export const PREFLIGHT_TTL_SEC = 600;
export const OPERATION_TTL_SEC = 3600;
/** DISK_LOW threshold the agent checks on `/` and `/var`. */
export const MIN_FREE_BYTES = 1024 * 1024 * 1024;

export interface InstallationLike {
  pluginId: string;
  slot: string;
  versionId: string;
  state: string;
}

export interface ServerLike {
  id: string;
  environment: string;
  os: unknown;
  pluginFacts: unknown;
}

export function slotFor(m: Pick<PluginManifest, 'scope'>, versionId: string): string {
  return m.scope === 'app' ? versionId : '';
}

export function factsOf(server: { pluginFacts: unknown }): ServerPluginFacts | null {
  const f = server.pluginFacts as ServerPluginFacts | null;
  return f && typeof f === 'object' ? f : null;
}

export function serverOs(server: { os: unknown }): {
  id: string | null;
  version: string | null;
  arch: string | null;
} {
  const o = (server.os ?? {}) as { id?: unknown; version?: unknown; arch?: unknown };
  const s = (v: unknown) => (typeof v === 'string' ? v : null);
  return { id: s(o.id), version: s(o.version), arch: s(o.arch) };
}

const blocking = (code: string, message: string, detail?: unknown): PluginFinding => ({
  code,
  severity: 'blocking',
  message,
  ...(detail !== undefined ? { detail } : {}),
});

const ACTIVE_STATES = ['installed', 'verify_failed'];
const IN_FLIGHT = ['installing', 'uninstalling'];

/**
 * Center-side preflight of one target (§2): OS / arch, adapter availability, installed state,
 * dependencies and plugin conflicts. Package / port / disk / source checks are the agent's.
 */
export function centerFindings(input: {
  manifest: PluginManifest;
  action: PluginAction;
  versionId: string;
  options: PluginOptionValues;
  server: ServerLike;
  installations: InstallationLike[];
}): PluginFinding[] {
  const { manifest: m, action, versionId, server } = input;
  const out: PluginFinding[] = [];
  const os = serverOs(server);
  const arch = normalizeArch(os.arch);
  const osOk = m.os.some(
    (o) =>
      o.id === os.id &&
      os.version !== null &&
      o.versions.includes(os.version) &&
      !!arch &&
      o.arch.includes(arch),
  );
  if (!osOk)
    out.push(
      blocking(
        'UNSUPPORTED_OS',
        os.id
          ? `${os.id} ${os.version ?? '?'} (${os.arch ?? '?'}) is not supported by ${m.name}`
          : 'the agent has not reported its OS',
        { os, supported: m.os },
      ),
    );
  else if (m.scope === 'app') {
    const v = m.versions.find((x) => x.id === versionId);
    if (!v?.artifacts?.[arch!])
      out.push(blocking('UNSUPPORTED_OS', `no ${arch} artifact for version ${versionId}`));
  }
  const facts = factsOf(server);
  if (!facts?.adapters)
    out.push(blocking('ADAPTER_MISSING', 'the agent has not reported its plugin adapters'));
  else if (!m.adapter || !facts.adapters.includes(m.adapter))
    out.push(
      blocking('ADAPTER_MISSING', `the agent has no built-in ${m.adapter ?? '?'} adapter`, {
        adapters: facts.adapters,
      }),
    );
  const slot = slotFor(m, versionId);
  const mine = input.installations.find((i) => i.pluginId === m.id && i.slot === slot);
  if (mine && IN_FLIGHT.includes(mine.state))
    out.push(blocking('OPERATION_IN_PROGRESS', `${m.name} is ${mine.state} on this server`));
  else if (mine?.state === 'requires_manual_recovery' && action !== 'verify')
    out.push(
      blocking(
        'REQUIRES_MANUAL_RECOVERY',
        `${m.name} needs manual recovery on this server before another operation`,
      ),
    );
  else if (action === 'install') {
    if (mine && ACTIVE_STATES.includes(mine.state))
      out.push(
        blocking(
          'ALREADY_INSTALLED',
          mine.versionId === versionId
            ? `${m.name} ${versionId} is already installed`
            : `${m.name} ${mine.versionId} is installed; use update`,
          { installedVersion: mine.versionId },
        ),
      );
  } else if (
    !mine ||
    !ACTIVE_STATES.concat(action === 'uninstall' ? ['failed'] : []).includes(mine.state)
  )
    out.push(blocking('NOT_INSTALLED', `${m.name} is not installed on this server`));
  if (action === 'install' || action === 'update') {
    const installed = (id: string) =>
      input.installations.some((i) => i.pluginId === id && ACTIVE_STATES.includes(i.state));
    const missing = m.dependsOn.filter((d) => !installed(d));
    if (missing.length)
      out.push(blocking('DEPENDENCY_MISSING', `requires ${missing.join(', ')} first`, { missing }));
    const conflicting = m.conflicts.plugins.filter(installed);
    if (conflicting.length)
      out.push(
        blocking('PACKAGE_CONFLICT', `conflicts with installed ${conflicting.join(', ')}`, {
          plugins: conflicting,
        }),
      );
    const pub = effectivePluginPorts(m, input.options).filter((p) => p.bind === 'any');
    if (pub.length)
      out.push({
        code: 'PUBLIC_BIND',
        severity: 'warning',
        message: `binds ${pub.map((p) => `${p.port}/${p.proto}`).join(', ')} on every interface`,
      });
  }
  return out;
}

export function hasBlocking(f: PluginFinding[]): boolean {
  return f.some((x) => x.severity === 'blocking');
}

/** Human-readable steps of one target (no commands: the adapter decides). */
export function planActions(
  m: PluginManifest,
  action: PluginAction,
  versionId: string,
  options: PluginOptionValues,
): string[] {
  const v = m.versions.find((x) => x.id === versionId);
  const label = v?.label ?? versionId;
  const opts = Object.entries(options)
    .map(([k, x]) => `${k}=${String(x)}`)
    .join(', ');
  const units = m.services.join(', ');
  switch (action) {
    case 'install':
      return [
        'Record the dpkg state (installed packages) before the operation',
        'Re-run the preflight checks on the host',
        m.scope === 'app'
          ? `Download the pinned nodejs.org tarball for ${label}, check its sha256 and extract it under /opt/ppanel/runtimes/node/${versionId}`
          : `Install ${m.name} (${label}) with the ${m.adapter} adapter from the Ubuntu archive`,
        ...(opts ? [`Apply options: ${opts}`] : []),
        ...(units ? [`Enable and start ${units}`] : []),
        `Verify: ${m.verification}`,
        `On failure roll back: ${m.rollback}`,
      ];
    case 'update':
      return [
        'Record the dpkg state before the operation',
        `Update ${m.name} to the current archive candidate (${label})`,
        ...(units ? [`Restart ${units}`] : []),
        `Verify: ${m.verification}`,
        `On failure roll back: ${m.rollback}`,
      ];
    case 'restart':
      return [`Restart ${units || m.name}`, `Verify: ${m.verification}`];
    case 'verify':
      return [`Verify (read-only): ${m.verification}`];
    case 'uninstall':
      return [
        ...(units ? [`Stop and disable ${units}`] : []),
        m.scope === 'app'
          ? `Remove /opt/ppanel/runtimes/node/${versionId}`
          : `Remove the packages ${m.name} installed (configuration kept)`,
      ];
  }
}

export interface PlanHashInput {
  pluginId: string;
  manifestSha256: string;
  action: string;
  versionId: string;
  options: PluginOptionValues;
  targets: Array<{ serverId: string; findings: PluginFinding[] }>;
}

/** sha256 over manifest sha + action + version + options + per-target preflight (sorted). */
export function pluginPlanHash(p: PlanHashInput): string {
  return sha256Hex(
    stableStringify({
      pluginId: p.pluginId,
      manifestSha256: p.manifestSha256,
      action: p.action,
      versionId: p.versionId,
      options: p.options,
      targets: [...p.targets]
        .sort((a, b) => a.serverId.localeCompare(b.serverId))
        .map((t) => ({
          serverId: t.serverId,
          ok: !hasBlocking(t.findings),
          findings: t.findings
            .map((f) => ({ code: f.code, severity: f.severity }))
            .sort((a, b) => `${a.code}${a.severity}`.localeCompare(`${b.code}${b.severity}`)),
        })),
    }),
  );
}

/** Generic recovery text when the agent sent none (manifest rollback text + dpkg steps). */
export function defaultRecovery(
  m: Pick<PluginManifest, 'name' | 'rollback' | 'services'> | null,
  status: 'rolled_back' | 'requires_manual_recovery' | 'failed',
  packages: string[] = [],
): string[] {
  const out: string[] = [];
  if (status === 'rolled_back')
    out.push(
      `The operation was rolled back: ${m?.rollback ?? 'packages this operation installed were purged'}`,
      'Check the operation result and the preflight findings, then plan again.',
    );
  else if (status === 'requires_manual_recovery')
    out.push(
      'The automatic rollback did not complete. On the server, as root:',
      'dpkg --configure -a',
      'apt-get -f install',
      ...(packages.length ? [`apt-get purge -- ${packages.join(' ')}`] : []),
      ...(m?.services.length ? [`systemctl status -- ${m.services.join(' ')}`] : []),
      'Then run a verify plan; the installation stays blocked until it is recovered.',
    );
  else
    out.push(
      'The operation did not report a result (failed, expired or cancelled); the host state is unknown.',
      'Run a verify plan, and check `dpkg --audit` on the server before retrying.',
    );
  return out;
}

/** Operation status + installation state for a finished job (§2). */
export function outcomeFor(
  action: PluginAction,
  jobStatus: string,
  result: PluginOperationResult | null,
): {
  op: PluginOperationStatus;
  state: PluginInstallationState | null;
  audit: 'succeeded' | 'failed' | 'rolled_back';
} {
  if (jobStatus !== 'succeeded' || !result) {
    if (action === 'verify') return { op: 'failed', state: null, audit: 'failed' };
    return { op: 'failed', state: 'failed', audit: 'failed' };
  }
  switch (result.status) {
    case 'rolled_back':
      return {
        op: 'rolled_back',
        state:
          action === 'install'
            ? 'rolled_back'
            : action === 'update'
              ? 'installed'
              : 'verify_failed',
        audit: 'rolled_back',
      };
    case 'requires_manual_recovery':
      return { op: 'requires_manual_recovery', state: 'requires_manual_recovery', audit: 'failed' };
    case 'verify_failed':
      return { op: 'failed', state: 'verify_failed', audit: 'failed' };
    case 'failed':
      return { op: 'failed', state: action === 'verify' ? null : 'failed', audit: 'failed' };
    case 'uninstalled':
      return action === 'uninstall'
        ? { op: 'succeeded', state: 'uninstalled', audit: 'succeeded' }
        : { op: 'failed', state: 'failed', audit: 'failed' };
    default: {
      // installed | restarted | verified | updated
      const verifyOk = result.verify ? result.verify.ok : true;
      if (action === 'uninstall') return { op: 'failed', state: 'failed', audit: 'failed' };
      if (!verifyOk) return { op: 'failed', state: 'verify_failed', audit: 'failed' };
      return { op: 'succeeded', state: 'installed', audit: 'succeeded' };
    }
  }
}

export type DriftItem = {
  kind: 'plugin_missing' | 'package_missing' | 'service_inactive';
  ref: string;
};

/** Drift of an installed plugin vs the agent's `plugins` fact (null = facts not reported). */
export function driftOf(
  inst: { pluginId: string; slot: string; services: unknown },
  facts: AgentPluginFact[] | null,
): DriftItem[] | null {
  if (!facts) return null;
  const f = facts.find((p) => p.id === inst.pluginId && (p.slot ?? '') === inst.slot);
  if (!f) return [{ kind: 'plugin_missing', ref: inst.pluginId }];
  const out: DriftItem[] = [];
  for (const p of f.packages) if (!p.installed) out.push({ kind: 'package_missing', ref: p.name });
  for (const s of f.services) if (!s.active) out.push({ kind: 'service_inactive', ref: s.unit });
  return out;
}
