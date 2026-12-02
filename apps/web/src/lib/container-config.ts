/**
 * 0.9.0-rc.2 (§16): edit a container app's configuration via PATCH /applications/:id/container.
 * Pure helpers: app → form, form → minimal validated patch (only changed fields), error mapping.
 */
import { updateContainerAppSchema, type UpdateContainerAppInput } from '@ppanel/shared-contracts';
import type { MessageKey } from '@/i18n/en';
import type { Application } from './api/p3-types';
import { hostnameError, isEnvKey, tlsPathError, volumeError } from './p4-gates';
import { uuid } from './utils';

export interface ContainerConfigForm {
  domains: Array<{ id: string; value: string }>;
  containerPort: string;
  hcPath: string;
  /** comma separated, e.g. "200, 204" */
  hcStatus: string;
  hcTimeoutSec: string;
  hcStartPeriodSec: string;
  memoryMb: string;
  cpus: string;
  env: Array<{ id: string; key: string; value: string }>;
  secretKeys: Array<{ id: string; key: string }>;
  volumes: Array<{ id: string; name: string; mountPath: string }>;
  tls: { enabled: boolean; certPath: string; keyPath: string };
}

export type ConfigField =
  | 'domains'
  | 'containerPort'
  | 'healthcheck'
  | 'resources'
  | 'env'
  | 'secretKeys'
  | 'volumes'
  | 'tls';

export function formFromApp(app: Pick<Application, 'domains' | 'container'>): ContainerConfigForm {
  const c = app.container;
  return {
    domains: app.domains.map((value) => ({ id: uuid(), value })),
    containerPort: String(c?.containerPort ?? ''),
    hcPath: c?.healthcheck.path ?? '/',
    hcStatus: (c?.healthcheck.expectStatus ?? [200]).join(', '),
    hcTimeoutSec: String(c?.healthcheck.timeoutSec ?? 3),
    hcStartPeriodSec: String(c?.healthcheck.startPeriodSec ?? 60),
    memoryMb: String(c?.resources.memoryMb ?? 512),
    cpus: String(c?.resources.cpus ?? 1),
    env: Object.entries(c?.env ?? {}).map(([key, value]) => ({ id: uuid(), key, value })),
    secretKeys: (c?.secretKeys ?? []).map((key) => ({ id: uuid(), key })),
    volumes: (c?.volumes ?? []).map((v) => ({ id: uuid(), ...v })),
    tls: {
      enabled: !!c?.tls,
      certPath: c?.tls?.certPath ?? '',
      keyPath: c?.tls?.keyPath ?? '',
    },
  };
}

const int = (s: string) => (/^\d+$/.test(s.trim()) ? Number(s.trim()) : NaN);
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

export type BuildResult =
  | { ok: true; body: UpdateContainerAppInput; changed: ConfigField[] }
  | { ok: false; errors: Partial<Record<ConfigField, MessageKey>> };

/**
 * Validate the form and build the PATCH body with only the fields that differ from `app`. The
 * shared `updateContainerAppSchema` is the final gate (same rules as the Center).
 */
export function buildContainerPatch(
  app: Pick<Application, 'domains' | 'container'>,
  f: ContainerConfigForm,
): BuildResult {
  const c = app.container;
  const errors: Partial<Record<ConfigField, MessageKey>> = {};

  const domains = f.domains.map((d) => d.value.trim()).filter(Boolean);
  if (!domains.length) errors.domains = 'wiz.dom.issue.none';
  else if (new Set(domains).size !== domains.length) errors.domains = 'wiz.dom.issue.duplicate';
  else {
    const bad = domains.map(hostnameError).find(Boolean);
    if (bad) errors.domains = bad;
  }

  const containerPort = int(f.containerPort);
  if (!(containerPort >= 1 && containerPort <= 65535)) errors.containerPort = 'wiz.cfg.issue.port';

  const statuses = f.hcStatus
    .split(/[\s,]+/)
    .filter(Boolean)
    .map(int);
  const timeoutSec = int(f.hcTimeoutSec);
  const startPeriodSec = int(f.hcStartPeriodSec);
  if (!/^\/[A-Za-z0-9._~/?=&%-]{0,200}$/.test(f.hcPath.trim()))
    errors.healthcheck = 'wiz.cfg.issue.hcPath';
  else if (!statuses.length || statuses.some((s) => !(s >= 100 && s <= 599)))
    errors.healthcheck = 'wiz.cfg.issue.hcStatus';
  else if (
    !(timeoutSec >= 1 && timeoutSec <= 30) ||
    !(startPeriodSec >= 1 && startPeriodSec <= 600)
  )
    errors.healthcheck = 'wiz.cfg.issue.hcTimes';

  const memoryMb = int(f.memoryMb);
  const cpus = Number(f.cpus.trim());
  if (
    !(memoryMb >= 32 && memoryMb <= 65536) ||
    !/^\d+(\.\d+)?$/.test(f.cpus.trim()) ||
    !(cpus >= 0.1 && cpus <= 64)
  )
    errors.resources = 'wiz.cfg.issue.resources';

  const envRows = f.env.filter((r) => r.key.trim() || r.value);
  const envKeys = envRows.map((r) => r.key.trim());
  if (envKeys.some((k) => !isEnvKey(k)) || new Set(envKeys).size !== envKeys.length)
    errors.env = 'wiz.cfg.issue.envKeys';

  const secretKeys = f.secretKeys.map((r) => r.key.trim()).filter(Boolean);
  if (secretKeys.some((k) => !isEnvKey(k)) || new Set(secretKeys).size !== secretKeys.length)
    errors.secretKeys = 'wiz.cfg.issue.envKeys';
  else if (secretKeys.some((k) => envKeys.includes(k))) errors.secretKeys = 'p14b.cfg.err.overlap';

  const volumes = f.volumes
    .filter((v) => v.name.trim() || v.mountPath.trim())
    .map((v) => ({ name: v.name.trim(), mountPath: v.mountPath.trim() }));
  const volErr = volumes.map(volumeError).find(Boolean);
  if (volErr) errors.volumes = volErr;
  else if (new Set(volumes.map((v) => v.name)).size !== volumes.length)
    errors.volumes = 'wiz.cfg.issue.volumes';

  let tls: { certPath: string; keyPath: string } | null = null;
  if (f.tls.enabled) {
    const e = tlsPathError(f.tls.certPath) ?? tlsPathError(f.tls.keyPath);
    if (e) errors.tls = e;
    else tls = { certPath: f.tls.certPath.trim(), keyPath: f.tls.keyPath.trim() };
  }

  if (Object.keys(errors).length) return { ok: false, errors };

  const healthcheck = {
    path: f.hcPath.trim(),
    expectStatus: statuses,
    intervalSec: c?.healthcheck.intervalSec ?? 2,
    timeoutSec,
    startPeriodSec,
  };
  const resources = { memoryMb, cpus, pids: c?.resources.pids ?? 512 };
  const env = Object.fromEntries(envRows.map((r) => [r.key.trim(), r.value]));

  const body: UpdateContainerAppInput = {};
  const changed: ConfigField[] = [];
  const put = <K extends ConfigField>(k: K, v: UpdateContainerAppInput[K], cur: unknown) => {
    if (!same(v, cur)) {
      (body as Record<string, unknown>)[k] = v;
      changed.push(k);
    }
  };
  put('domains', domains, app.domains);
  put('containerPort', containerPort, c?.containerPort);
  put('healthcheck', healthcheck, c?.healthcheck);
  put('resources', resources, c?.resources);
  put('env', env, c?.env ?? {});
  put('secretKeys', secretKeys, c?.secretKeys ?? []);
  put('volumes', volumes, c?.volumes ?? []);
  put('tls', tls, c?.tls ?? null);

  const parsed = updateContainerAppSchema.safeParse(body);
  if (!parsed.success) {
    const out: Partial<Record<ConfigField, MessageKey>> = {};
    for (const i of parsed.error.issues) {
      const k = String(i.path[0]) as ConfigField;
      out[k] ??= 'p14b.cfg.err.invalid';
    }
    return { ok: false, errors: out };
  }
  return { ok: true, body, changed };
}

/** API 422 `details` paths (e.g. `healthcheck.path`, `domains.0`) → the form section. */
export function fieldOfPath(path: string): ConfigField | null {
  const k = path.split('.')[0] as ConfigField;
  return (
    [
      'domains',
      'containerPort',
      'healthcheck',
      'resources',
      'env',
      'secretKeys',
      'volumes',
      'tls',
    ] as const
  ).includes(k)
    ? k
    : null;
}
