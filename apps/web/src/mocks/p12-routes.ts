/**
 * Mock routes for docs/P12_PLUGINS_CONTRACT.md, returning the @ppanel/shared-contracts `plugins.ts`
 * views: signed catalog (verified / unsupported / untrusted), plans with asynchronous per-target
 * preflight, approval (self-approval forbidden, plan-hash compare-and-set), execution with one
 * operation per target, installations, runtimes + bindings and PostgreSQL databases with their
 * operations. A database password is never part of any response here.
 *
 * State lives in sessionStorage (reloads and user switches keep it); preflight and operations
 * progress by time and settle lazily on every request (`tick`), like the P3/P11 mocks.
 *
 * Fixtures (superadmin: MFA + all permissions; admin = ops_admin on production + uat, no MFA):
 * - catalog: fail2ban, docker-engine, nodejs-system, nodejs-app, php-fpm, postgresql (verified);
 *   netdata (signature doesn't verify → untrusted); UFW, Nginx, Apache, Python, Composer, Git,
 *   MySQL/MariaDB, Redis, MongoDB, Certbot, Cron manager, systemd services, log viewer (unsupported).
 * - fail2ban installed on app-prod-01 + app-uat-01; ROLLED BACK on dev-01 (sshd jail verify failed,
 *   recovery text); SERVICE_EXISTS warning on app-prod-02.
 * - php-fpm REQUIRES MANUAL RECOVERY on app-uat-01 (rollback failed, concrete steps); app-prod-01's
 *   agent lacks the php-fpm adapter (ADAPTER_MISSING).
 * - postgresql installed on dev-01 (localhost) and app-prod-02 (private); 5432 already bound on
 *   app-uat-01 (PORT_IN_USE); podman-docker on app-uat-01 (docker-engine PACKAGE_CONFLICT).
 * - nodejs-system plan for app-prod-01 (production, host-wide) awaiting approval, created by
 *   superadmin (self-approval blocked).
 * - runtimes: app-scoped Node 22.11.0 side by side with system Node 18 on dev-01 (bound apps →
 *   RUNTIME_IN_USE on removal); PHP 8.1 FPM pools on web-legacy-02 (not managed by pPanel).
 */
import {
  validatePluginOptions,
  type DatabaseInstanceView,
  type DatabaseOperationKind,
  type DatabaseOperationView,
  type ManagedDatabaseView,
  type PluginAction,
  type PluginFinding,
  type PluginImpactItem,
  type PluginInstallationView,
  type PluginManifest,
  type PluginOperationView,
  type PluginPlanTargetView,
  type PluginPlanView,
  type PluginVerify,
  type RuntimeBindingView,
  type Server,
  type ServerRuntimesView,
} from '@ppanel/shared-contracts';
import type { CatalogEntry, PluginDetailView, PluginPlanSummary } from '@/lib/api/p12-types';
import { validateDbName } from '@/lib/p12-gates';
import type { P3Ctx } from './p3-routes';
import { sha } from './p11-routes';

const KEY = 'ppanel.mock.p12';
const PREFLIGHT_MS = 900;
const OP_RUN_MS = 400;
const OP_DONE_MS = 2600;
const DB_MS = 1200;

type InstRec = Omit<PluginInstallationView, 'serverName' | 'lastOperation'> & {
  lastOperationId: string | null;
};
type OpRec = Omit<PluginOperationView, 'serverName' | 'createdByLabel'> & { startMs: number };
type TargetRec = Omit<PluginPlanTargetView, 'serverName' | 'environment'> & {
  readyAt: number;
  /** preflight result, revealed when `readyAt` passes */
  pending?: PluginFinding[];
};
type PlanRec = Omit<
  PluginPlanView,
  'pluginName' | 'createdByLabel' | 'approvedByLabel' | 'allowedActions' | 'targets'
> & { targets: TargetRec[] };
type DbOpRec = Omit<
  DatabaseOperationView,
  'approvedByLabel' | 'createdByLabel' | 'allowedActions'
> & { startMs: number | null };
type DbRec = Omit<ManagedDatabaseView, 'createdByLabel' | 'pendingOperation' | 'lastBackup'> & {
  pendingOpId: string | null;
};
type InstanceRec = Omit<DatabaseInstanceView, 'serverName' | 'databases'>;
type AppRec = { id: string; name: string };
type RuntimeRec = {
  factsReportedAt: string | null;
  php: ServerRuntimesView['php'];
  node: Array<Omit<ServerRuntimesView['node'][number], 'boundApplications'>>;
  python: ServerRuntimesView['python'];
  docker: ServerRuntimesView['docker'];
  apps: AppRec[];
  bindings: Array<Omit<RuntimeBindingView, 'applicationName' | 'serverId' | 'providedBy'>>;
};
interface Trust {
  trust: 'trusted' | 'untrusted';
  trustError: CatalogEntry['trustError'] | null;
  trustDetail: string | null;
}
interface P12State {
  manifests: PluginManifest[];
  trust: Record<string, Trust>;
  installs: InstRec[];
  ops: OpRec[];
  plans: PlanRec[];
  runtimes: Record<string, RuntimeRec>;
  instances: InstanceRec[];
  dbs: DbRec[];
  dbOps: DbOpRec[];
  /** agent facts, keyed by server name */
  adapters: Record<string, string[]>;
  ports: Record<string, Array<{ port: number; process: string }>>;
  packages: Record<string, string[]>;
  units: Record<string, string[]>;
}

let st: P12State | null = null;
let ctx: P3Ctx;

function storage(): Storage | null {
  try {
    return typeof window !== 'undefined' ? window.sessionStorage : null;
  } catch {
    return null;
  }
}
function save() {
  try {
    storage()?.setItem(KEY, JSON.stringify(st));
  } catch {
    /* memory only */
  }
}
export function resetP12State() {
  st = null;
  storage()?.removeItem(KEY);
}

const iso = (ms: number) => new Date(ms).toISOString();
const ago = (sec: number) => iso(Date.now() - sec * 1000);
const byName = (n: string) => ctx.servers().find((x) => x.name === n);
const srvOf = (id: string | null | undefined) => ctx.servers().find((x) => x.id === id);
const userByName = (n: string) => ctx.users().find((x) => x.displayName === n);
const userLabel = (id: string | null | undefined) =>
  ctx.users().find((x) => x.id === id)?.displayName ?? null;
const err = (status: number, code: string, message: string, details?: unknown) =>
  new ctx.HttpError(status, code, message, details);
const invalid = (details: Array<{ path: string; message: string }>) =>
  err(
    422,
    'VALIDATION_FAILED',
    'Validation failed',
    details.map((d) => ({ field: d.path, ...d })),
  );
const need = (u: { id: string }, perm: Parameters<P3Ctx['requirePerm']>[1], srv?: Server) =>
  ctx.requirePerm(u as never, perm, srv);
const can = (u: { id: string }, perm: Parameters<P3Ctx['hasPermFor']>[1], srv?: Server) =>
  ctx.hasPermFor(u as never, perm, srv);
let seq = 0;
/** uuid-shaped ids (the API's ids are uuids). */
const uuid = () => {
  seq += 1;
  const r = Math.random().toString(16).slice(2, 10).padEnd(8, '0');
  const tail = `${String(Date.now() % 1e8).padStart(8, '0')}${String(seq % 1e4).padStart(4, '0')}`;
  return `0193${r.slice(0, 4)}-${r.slice(4, 8)}-7000-8000-${tail}`;
};

// ---------------------------------------------------------------- catalog fixtures

const UBUNTU: PluginManifest['os'] = [
  { id: 'ubuntu', versions: ['24.04'], arch: ['amd64', 'arm64'] },
];
const ALL_ACTIONS: PluginManifest['actions'] = [
  'install',
  'verify',
  'restart',
  'update',
  'uninstall',
];

function m(
  p: Partial<PluginManifest> & Pick<PluginManifest, 'id' | 'name' | 'summary' | 'category'>,
): PluginManifest {
  return {
    schemaVersion: 1,
    description: p.summary,
    publisher: 'ppanel',
    support: 'verified',
    adapter: p.id,
    scope: 'host',
    os: UBUNTU,
    versions: [{ id: 'archive', default: true }],
    options: [],
    ports: [],
    dependsOn: [],
    conflicts: { packages: [], plugins: [] },
    services: [],
    risk: 'low',
    actions: ALL_ACTIONS,
    verification: 'Service active.',
    rollback: 'Purges only the packages this operation newly installed and stops its services.',
    ...p,
  };
}
function unsupported(
  id: string,
  name: string,
  category: PluginManifest['category'],
  summary: string,
  risk: PluginManifest['risk'] = 'medium',
) {
  return m({
    id,
    name,
    category,
    summary,
    description: `${summary} Listed so you can see what is planned. There is no verified adapter yet, so pPanel can't install or manage it.`,
    support: 'unsupported',
    adapter: null,
    os: [],
    versions: [],
    actions: [],
    risk,
    verification: 'No adapter: nothing to verify.',
    rollback: 'No adapter: nothing is installed.',
  });
}

const tarball = (v: string, arch: 'x64' | 'arm64', sha256: string) => ({
  url: `https://nodejs.org/dist/v${v}/node-v${v}-linux-${arch}.tar.xz`,
  sha256,
});

export function seedManifests(): PluginManifest[] {
  return [
    m({
      id: 'fail2ban',
      name: 'Fail2ban',
      category: 'security',
      summary: 'Bans IPs that fail SSH authentication repeatedly.',
      description:
        'Installs fail2ban from the Ubuntu archive with an sshd jail managed by pPanel (/etc/fail2ban/jail.d/ppanel.conf). Works alongside the P11 firewall: bans are added by fail2ban, not by pPanel policies.',
      versions: [{ id: '1.0.2', default: true }],
      options: [
        { key: 'sshJail', type: 'boolean', default: true },
        { key: 'banTime', type: 'enum', values: ['10m', '1h', '1d'], default: '1h' },
        { key: 'maxRetry', type: 'enum', values: ['3', '5', '10'], default: '5' },
      ],
      conflicts: { packages: ['denyhosts'], plugins: [] },
      services: ['fail2ban.service'],
      risk: 'low',
      verification:
        'fail2ban.service is active, `fail2ban-client ping` answers pong and the sshd jail is present.',
    }),
    m({
      id: 'docker-engine',
      name: 'Docker Engine',
      category: 'containers',
      summary: 'docker.io and docker-compose-v2 from the Ubuntu archive.',
      versions: [{ id: '27.5', default: true }],
      options: [
        {
          key: 'logDriver',
          type: 'enum',
          values: ['local', 'json-file', 'journald'],
          default: 'local',
        },
      ],
      conflicts: { packages: ['podman-docker', 'docker-ce'], plugins: [] },
      services: ['docker.service', 'containerd.service'],
      risk: 'medium',
      verification:
        'docker.service is active, `docker info` succeeds and `docker compose version` reports v2.',
    }),
    m({
      id: 'nodejs-system',
      name: 'Node.js (system)',
      category: 'runtimes',
      summary: 'The host-wide node from the Ubuntu archive. Every app on the server may use it.',
      versions: [{ id: '18.19', default: true }],
      risk: 'medium',
      verification: '`node -v` matches the archive version.',
    }),
    m({
      id: 'nodejs-app',
      name: 'Node.js (app-scoped)',
      category: 'runtimes',
      scope: 'app',
      summary:
        'Side-by-side Node.js under /opt/ppanel/runtimes/node/<version>. Never touches the host node.',
      versions: [
        {
          id: '22.11.0',
          default: true,
          artifacts: {
            amd64: tarball(
              '22.11.0',
              'x64',
              '83bf07dd343002a26211cf1fcd46a9d9534219aad42ee02847816940bf610a72',
            ),
            arm64: tarball(
              '22.11.0',
              'arm64',
              '6031d04b98f59ff0f7cb98566f65b115ecd893d3b7870821171708cdbaf7ae6e',
            ),
          },
        },
        {
          id: '20.18.1',
          artifacts: {
            amd64: tarball(
              '20.18.1',
              'x64',
              'c6fa75c841cbffac851678a472f2a5bd612fff8308ef39236190e1f8dbb0e567',
            ),
            arm64: tarball(
              '20.18.1',
              'arm64',
              '44d1ffc5905c005ace4515ca6f8c090c4c7cfce3a9a67df0dba35c727590b8f6',
            ),
          },
        },
      ],
      risk: 'low',
      verification: '<dir>/bin/node -v matches the version; the host `node` is unchanged.',
      rollback: 'Removes the version directory under /opt/ppanel/runtimes/node/.',
    }),
    m({
      id: 'php-fpm',
      name: 'PHP-FPM 8.3',
      category: 'runtimes',
      summary: 'php8.3-fpm with an allowlisted set of extensions. Host-wide.',
      versions: [{ id: '8.3', default: true }],
      options: [
        { key: 'poolName', type: 'string', pattern: '^[a-z][a-z0-9_-]{0,31}$', default: 'www' },
        { key: 'memoryLimit', type: 'enum', values: ['128M', '256M', '512M'], default: '256M' },
        { key: 'opcache', type: 'boolean', default: true },
      ],
      services: ['php8.3-fpm.service'],
      risk: 'medium',
      verification:
        'php8.3-fpm.service is active, the FPM socket exists and the extensions are loaded.',
    }),
    m({
      id: 'postgresql',
      name: 'PostgreSQL 16',
      category: 'databases',
      summary: 'postgresql-16 bound to localhost or the private IPv4 only. Never public.',
      versions: [{ id: '16', default: true }],
      options: [
        { key: 'bind', type: 'enum', values: ['localhost', 'private'], default: 'localhost' },
        { key: 'port', type: 'port', default: 5432, min: 1024, max: 65535 },
      ],
      ports: [{ port: 5432, proto: 'tcp', bind: 'localhost', optionKey: 'port' }],
      services: ['postgresql@16-main.service'],
      risk: 'medium',
      verification:
        'The service is active, `pg_isready` succeeds and `ss` shows it listening only on localhost or the private IPv4 (never 0.0.0.0, :: or a public address).',
    }),
    m({
      id: 'netdata',
      name: 'Netdata',
      category: 'monitoring',
      summary: 'Per-second host metrics agent.',
      adapter: 'netdata',
      versions: [{ id: '1.47', default: true }],
      ports: [{ port: 19999, proto: 'tcp', bind: 'localhost' }],
      services: ['netdata.service'],
      risk: 'medium',
      verification: 'netdata.service is active.',
    }),
    unsupported(
      'ufw',
      'UFW',
      'security',
      'Uncomplicated Firewall. Manage host firewalls from Firewall (P11).',
      'high',
    ),
    unsupported('nginx', 'Nginx', 'web', 'Web server and reverse proxy.'),
    unsupported('apache', 'Apache HTTP Server', 'web', 'Web server.'),
    unsupported('python', 'Python', 'runtimes', 'Python interpreters and virtual environments.'),
    unsupported('composer', 'Composer', 'utilities', 'PHP dependency manager.', 'low'),
    unsupported('git', 'Git', 'utilities', 'Version control client.', 'low'),
    unsupported('mysql', 'MySQL / MariaDB', 'databases', 'Relational database server.', 'high'),
    unsupported('redis', 'Redis', 'databases', 'In-memory data store.', 'high'),
    unsupported('mongodb', 'MongoDB', 'databases', 'Document database.', 'high'),
    unsupported(
      'certbot',
      'Certbot',
      'security',
      'ACME certificates (pPanel issues certificates for apps itself).',
    ),
    unsupported('cron', 'Cron manager', 'utilities', 'Scheduled tasks.'),
    unsupported(
      'systemd-services',
      'systemd service manager',
      'utilities',
      'Start, stop and enable arbitrary units.',
      'high',
    ),
    unsupported(
      'log-viewer',
      'Log viewer',
      'monitoring',
      'Local log browser (central logs are in Logs).',
      'low',
    ),
  ];
}

const PACKAGES: Record<string, string[]> = {
  fail2ban: ['fail2ban'],
  'docker-engine': ['docker.io', 'docker-compose-v2'],
  'nodejs-system': ['nodejs'],
  'nodejs-app': [],
  'php-fpm': ['php8.3-fpm', 'php8.3-cli', 'php8.3-opcache'],
  postgresql: ['postgresql-16'],
};
const KNOWN_ADAPTERS = Object.keys(PACKAGES);
const HOST_RUNTIMES = ['nodejs-system', 'php-fpm'];

function verifyOf(pluginId: string, version: string | null): PluginVerify {
  const c = (name: string, detail: string) => ({ name, ok: true, detail });
  const checks = (() => {
    switch (pluginId) {
      case 'fail2ban':
        return [
          c('fail2ban.service active', 'active (running)'),
          c('fail2ban-client ping', 'Server replied: pong'),
          c('sshd jail present', 'Jail list: sshd'),
        ];
      case 'docker-engine':
        return [
          c('docker.service active', 'active (running)'),
          c('docker info', 'Server Version: 27.5.1'),
          c('docker compose version', 'Docker Compose version 2.33.0'),
        ];
      case 'nodejs-system':
        return [c('node -v', `v${version ?? '18.19'}.1`)];
      case 'nodejs-app':
        return [
          c(`/opt/ppanel/runtimes/node/${version}/bin/node -v`, `v${version}`),
          c('host node unchanged', '/usr/bin/node → v18.19.1 (unchanged)'),
        ];
      case 'php-fpm':
        return [
          c('php8.3-fpm.service active', 'active (running)'),
          c('FPM socket', '/run/php/php8.3-fpm.sock'),
          c('extensions loaded', 'opcache, mbstring, intl'),
        ];
      case 'postgresql':
        return [
          c('postgresql@16-main.service active', 'active (exited)'),
          c('pg_isready', 'accepting connections'),
          c('no public listener (ss)', 'listening on 127.0.0.1:5432 only'),
        ];
      default:
        return [c('service active', 'active')];
    }
  })();
  return { ok: true, checks };
}

// ---------------------------------------------------------------- seed

type AddExtra = Partial<InstRec> & {
  opStatus?: OpRec['status'];
  resultStatus?: NonNullable<OpRec['result']>['status'];
  agoSec?: number;
};

function seed(): P12State {
  const manifests = seedManifests();
  const trust: Record<string, Trust> = {};
  for (const x of manifests)
    trust[x.id] = { trust: 'trusted', trustError: null, trustDetail: null };
  trust.netdata = {
    trust: 'untrusted',
    trustError: 'SIGNATURE_INVALID',
    trustDetail: 'netdata.json.sig does not verify against any key in PPANEL_CATALOG_TRUSTED_KEYS.',
  };
  const now = Date.now();
  const sid = (n: string) => byName(n)?.id ?? n;
  const superadmin = userByName('Super Admin');
  const installs: InstRec[] = [];
  const ops: OpRec[] = [];
  const add = (
    pluginId: string,
    server: string,
    versionId: string,
    state: PluginInstallationView['state'],
    extra: AddExtra = {},
  ) => {
    const { opStatus, resultStatus, agoSec = 86400 * 3, ...rest } = extra;
    const mf = manifests.find((x) => x.id === pluginId)!;
    const verify =
      rest.verify !== undefined
        ? rest.verify
        : state === 'installed'
          ? verifyOf(pluginId, versionId)
          : null;
    const recovery = rest.recovery ?? [];
    const services =
      rest.services ?? mf.services.map((unit) => ({ unit, active: state === 'installed' }));
    const packagesInstalled =
      rest.packagesInstalled ?? (state === 'installed' ? PACKAGES[pluginId]! : []);
    const op: OpRec = {
      id: uuid(),
      planId: null,
      serverId: sid(server),
      pluginId,
      action: 'install',
      versionId,
      status: opStatus ?? 'succeeded',
      jobId: uuid(),
      result: {
        status: resultStatus ?? (state === 'installed' ? 'installed' : 'failed'),
        version: versionId,
        packagesInstalled: state === 'installed' ? PACKAGES[pluginId]! : [],
        services,
        verify,
        recovery,
      },
      error: null,
      recovery,
      createdBy: superadmin?.id ?? null,
      createdAt: iso(now - agoSec * 1000),
      finishedAt: iso(now - agoSec * 1000 + 42_000),
      startMs: now - agoSec * 1000,
    };
    ops.push(op);
    installs.push({
      id: uuid(),
      serverId: sid(server),
      pluginId,
      slot: pluginId === 'nodejs-app' ? versionId : '',
      versionId,
      adapter: mf.adapter!,
      scope: mf.scope,
      options: {},
      state,
      packagesInstalled,
      services,
      verify,
      recovery,
      drift: false,
      driftDetail: [],
      driftCheckedAt: ago(60),
      lastOperationId: op.id,
      installedAt: state === 'installed' ? op.finishedAt : null,
      updatedAt: op.finishedAt!,
      ...rest,
    });
  };
  const f2b = { sshJail: true, banTime: '1h', maxRetry: '5' };
  add('fail2ban', 'app-prod-01', '1.0.2', 'installed', { options: f2b });
  add('fail2ban', 'app-uat-01', '1.0.2', 'installed', { options: f2b });
  add('fail2ban', 'dev-01', '1.0.2', 'rolled_back', {
    options: f2b,
    opStatus: 'rolled_back',
    resultStatus: 'rolled_back',
    agoSec: 3600 * 5,
    verify: {
      ok: false,
      checks: [
        { name: 'fail2ban.service active', ok: true, detail: 'active (running)' },
        { name: 'fail2ban-client ping', ok: true, detail: 'Server replied: pong' },
        {
          name: 'sshd jail present',
          ok: false,
          detail: 'Jail list is empty: sshd failed to start (backend=systemd: no journal files)',
        },
      ],
    },
    recovery: [
      'Nothing is left to undo: pPanel purged fail2ban (installed by this operation) and the dpkg state matches the pre-install snapshot.',
      'Cause: the sshd jail uses backend = systemd, but journald on dev-01 is set to Storage=none, so the jail could not start.',
      'Fix journald storage on the server (Storage=persistent or auto), then plan the install again.',
    ],
    services: [{ unit: 'fail2ban.service', active: false }],
  });
  add('docker-engine', 'app-prod-01', '27.5', 'installed');
  add('docker-engine', 'app-prod-02', '27.5', 'installed');
  add('docker-engine', 'dev-01', '27.5', 'installed');
  add('docker-engine', 'worker-uat-01', '27.5', 'installed', {
    drift: true,
    driftDetail: [{ kind: 'service_inactive', ref: 'docker.service' }],
    services: [
      { unit: 'docker.service', active: false },
      { unit: 'containerd.service', active: true },
    ],
  });
  add('nodejs-system', 'app-prod-02', '18.19', 'installed');
  add('nodejs-app', 'dev-01', '22.11.0', 'installed');
  add('nodejs-app', 'app-uat-01', '22.11.0', 'installed');
  add('php-fpm', 'app-uat-01', '8.3', 'requires_manual_recovery', {
    opStatus: 'requires_manual_recovery',
    resultStatus: 'requires_manual_recovery',
    agoSec: 3600 * 26,
    options: { poolName: 'www', memoryLimit: '256M', opcache: true },
    verify: {
      ok: false,
      checks: [
        {
          name: 'php8.3-fpm.service active',
          ok: false,
          detail: 'failed: unable to bind listening socket for address /run/php/php8.3-fpm.sock',
        },
        { name: 'FPM socket', ok: false, detail: 'missing' },
        { name: 'extensions loaded', ok: true, detail: 'opcache, mbstring' },
      ],
    },
    recovery: [
      'sudo dpkg --configure -a',
      'sudo apt-get -f install',
      'sudo apt-get purge -y -- php8.3-fpm php8.3-cli php8.3-opcache',
      'sudo systemctl reset-failed php8.3-fpm.service',
      'Then run Verify from pPanel to refresh the state.',
    ],
    services: [{ unit: 'php8.3-fpm.service', active: false }],
    packagesInstalled: ['php8.3-fpm', 'php8.3-cli'],
  });
  add('postgresql', 'dev-01', '16', 'installed', { options: { bind: 'localhost', port: 5432 } });
  add('postgresql', 'app-prod-02', '16', 'installed', {
    options: { bind: 'private', port: 5432 },
  });
  const pinOf = (p: string, sname: string) =>
    installs.find((i) => i.pluginId === p && i.serverId === sid(sname))?.id ?? null;

  const app = (name: string): AppRec => ({ id: `app-${name}`, name });
  const bind = (a: AppRec, version: string, scope: 'app' | 'system') => ({
    id: uuid(),
    applicationId: a.id,
    runtime: 'node' as const,
    version,
    scope,
    updatedAt: ago(86400),
  });
  const base = (): RuntimeRec => ({
    factsReportedAt: ago(60),
    php: [],
    node: [],
    python: [{ version: '3.12.3', path: '/usr/bin/python3' }],
    docker: null,
    apps: [],
    bindings: [],
  });
  const dockerOk = { engine: '27.5.1', compose: '2.33.0', active: true };
  const runtimes: Record<string, RuntimeRec> = {};
  runtimes[sid('app-prod-01')] = {
    ...base(),
    docker: dockerOk,
    apps: [app('storefront-web'), app('storefront-api')],
  };
  const ow = app('orders-worker');
  runtimes[sid('app-prod-02')] = {
    ...base(),
    factsReportedAt: ago(75),
    node: [
      { version: '18.19.1', path: '/usr/bin/node', scope: 'system', managedBy: 'nodejs-system' },
    ],
    docker: dockerOk,
    apps: [ow, app('orders-api')],
    bindings: [bind(ow, '18.19.1', 'system')],
  };
  runtimes[sid('web-legacy-02')] = {
    ...base(),
    factsReportedAt: ago(90),
    php: [
      {
        version: '8.1',
        fpm: { unit: 'php8.1-fpm.service', active: true, pools: ['www', 'legacy_api'] },
        extensions: ['curl', 'gd', 'mbstring', 'mysqli', 'opcache', 'xml', 'zip'],
        managedBy: null,
      },
    ],
    python: [{ version: '3.10.12', path: '/usr/bin/python3' }],
    apps: [app('www'), app('legacy_api')],
  };
  runtimes[sid('db-prod-01')] = {
    ...base(),
    factsReportedAt: ago(400),
    python: [{ version: '3.11.2', path: '/usr/bin/python3' }],
  };
  runtimes[sid('worker-uat-01')] = {
    ...base(),
    factsReportedAt: ago(1100),
    docker: { ...dockerOk, active: false },
    apps: [app('jobs-uat')],
  };
  const co = app('checkout-uat');
  runtimes[sid('app-uat-01')] = {
    ...base(),
    factsReportedAt: ago(40),
    php: [
      {
        version: '8.3',
        fpm: { unit: 'php8.3-fpm.service', active: false, pools: ['www'] },
        extensions: ['opcache', 'mbstring'],
        managedBy: 'php-fpm',
      },
    ],
    node: [
      {
        version: '22.11.0',
        path: '/opt/ppanel/runtimes/node/22.11.0/bin/node',
        scope: 'app',
        managedBy: 'nodejs-app',
      },
    ],
    apps: [co],
    bindings: [bind(co, '22.11.0', 'app')],
  };
  const shop = app('shop-web-dev');
  const adm = app('admin-dev');
  runtimes[sid('dev-01')] = {
    ...base(),
    factsReportedAt: ago(30),
    node: [
      { version: '18.19.1', path: '/usr/bin/node', scope: 'system', managedBy: null },
      {
        version: '22.11.0',
        path: '/opt/ppanel/runtimes/node/22.11.0/bin/node',
        scope: 'app',
        managedBy: 'nodejs-app',
      },
    ],
    python: [
      { version: '3.12.3', path: '/usr/bin/python3' },
      { version: '3.12.3', path: '/srv/reports-dev/.venv/bin/python' },
    ],
    docker: dockerOk,
    apps: [shop, adm, app('reports-dev')],
    bindings: [bind(shop, '22.11.0', 'app'), bind(adm, '18.19.1', 'system')],
  };
  runtimes[sid('dev-sandbox-02')] = {
    ...base(),
    python: [{ version: '3.11.2', path: '/usr/bin/python3' }],
  };

  const instances: InstanceRec[] = [
    {
      id: '0193f12a-0000-7000-8000-000000000a01',
      serverId: sid('dev-01'),
      engine: 'postgresql',
      version: '16.4',
      port: 5432,
      bind: 'localhost',
      listenAddress: '127.0.0.1',
      status: 'active',
      pluginInstallationId: pinOf('postgresql', 'dev-01'),
      createdAt: ago(86400 * 3),
    },
    {
      id: '0193f12a-0000-7000-8000-000000000a02',
      serverId: sid('app-prod-02'),
      engine: 'postgresql',
      version: '16.4',
      port: 5432,
      bind: 'private',
      listenAddress: '10.104.0.12',
      status: 'active',
      pluginInstallationId: pinOf('postgresql', 'app-prod-02'),
      createdAt: ago(86400 * 3),
    },
  ];
  const dbRec = (
    inst: InstanceRec,
    name: string,
    backup: boolean,
    agoSec: number,
    appBind?: AppRec,
  ): DbRec => ({
    id: uuid(),
    instanceId: inst.id,
    serverId: inst.serverId,
    name,
    ownerRole: name,
    status: 'ready',
    credential: {
      id: uuid(),
      role: name,
      rotatedAt: agoSec > 86400 ? ago(agoSec - 3600) : null,
      rotationPending: false,
    },
    applicationBinding: appBind
      ? { applicationId: appBind.id, envKey: `${name.toUpperCase()}_DB_PASSWORD` }
      : null,
    backupPolicyId: backup ? uuid() : null,
    createdBy: superadmin?.id ?? 'u-super',
    createdAt: ago(agoSec),
    pendingOpId: null,
  });
  const dbs: DbRec[] = [
    dbRec(instances[0]!, 'shop_dev', true, 86400 * 2, shop),
    dbRec(instances[0]!, 'analytics', false, 86400),
    dbRec(instances[1]!, 'orders', true, 86400 * 2, ow),
  ];

  const adapters: Record<string, string[]> = {};
  for (const x of ctx.servers()) adapters[x.name] = [...KNOWN_ADAPTERS];
  adapters['app-prod-01'] = KNOWN_ADAPTERS.filter((a) => a !== 'php-fpm');

  const state: P12State = {
    manifests,
    trust,
    installs,
    ops,
    plans: [],
    runtimes,
    instances,
    dbs,
    dbOps: [],
    adapters,
    ports: {
      'app-uat-01': [{ port: 5432, process: 'docker-proxy (container checkout-uat-db)' }],
      'app-prod-01': [{ port: 443, process: 'nginx' }],
    },
    packages: { 'app-uat-01': ['podman-docker'] },
    units: { 'app-prod-02': ['fail2ban.service'] },
  };
  st = state;
  // fixture plan: evaluated with the same preflight as live plans, already finished
  const mf = manifests.find((x) => x.id === 'nodejs-system')!;
  const target = buildTarget(mf, 'install', '18.19', {}, byName('app-prod-01')!, 0);
  state.plans.push({
    planId: '0193f12a-0000-7000-8000-000000000f01',
    pluginId: mf.id,
    action: 'install',
    versionId: '18.19',
    options: {},
    status: 'awaiting_approval',
    risk: mf.risk,
    manifestSha256: sha(mf),
    planHash: sha({ p: mf.id, t: [target], v: '18.19' }),
    approvalRequired: true,
    approvalReasons: ['production'],
    approvedBy: null,
    approvedAt: null,
    createdBy: superadmin?.id ?? 'u-super',
    createdAt: ago(1800),
    expiresAt: iso(now + 86400_000),
    targets: [target],
  });
  return state;
}

function s(): P12State {
  if (!st) {
    try {
      const raw = storage()?.getItem(KEY);
      st = raw ? (JSON.parse(raw) as P12State) : seed();
    } catch {
      st = seed();
    }
    save();
  }
  return st;
}

// ---------------------------------------------------------------- preflight / plans

const live = (x: Server) => x.status === 'online' || x.status === 'degraded';
const activeInstall = (pluginId: string, serverId: string, versionId?: string | null) =>
  s().installs.find(
    (i) =>
      i.pluginId === pluginId &&
      i.serverId === serverId &&
      i.state !== 'uninstalled' &&
      (pluginId !== 'nodejs-app' || versionId === undefined || i.versionId === versionId),
  );

function preflight(
  mf: PluginManifest,
  action: PluginAction,
  versionId: string,
  options: Record<string, unknown>,
  x: Server,
): PluginFinding[] {
  const out: PluginFinding[] = [];
  const block = (code: string, message: string, detail?: string) =>
    out.push({ code, severity: 'blocking', message, ...(detail ? { detail } : {}) });
  const warn = (code: string, message: string, detail?: string) =>
    out.push({ code, severity: 'warning', message, ...(detail ? { detail } : {}) });
  const os = x.os;
  if (
    !os ||
    !mf.os.some(
      (o) =>
        o.id === os.id &&
        o.versions.includes(os.version) &&
        (!os.arch || (o.arch as string[]).includes(os.arch)),
    )
  ) {
    block(
      'UNSUPPORTED_OS',
      `${os ? `${os.id} ${os.version} ${os.arch ?? ''}`.trim() : 'unknown OS'} is not in the manifest`,
      `Supported: ${mf.os.map((o) => `${o.id} ${o.versions.join('/')} (${o.arch.join(', ')})`).join('; ')}`,
    );
  }
  if (mf.adapter && !(s().adapters[x.name] ?? []).includes(mf.adapter)) {
    block(
      'ADAPTER_MISSING',
      `The agent on ${x.name} has no built-in "${mf.adapter}" adapter`,
      `Agent ${x.agentVersion ?? '?'}: upgrade the agent to a build that includes it.`,
    );
  }
  const existing = activeInstall(mf.id, x.id, versionId);
  if (action !== 'install') {
    if (!existing) block('NOT_INSTALLED', `${mf.name} is not installed on ${x.name}`);
    else if (existing.state === 'requires_manual_recovery' && action !== 'verify')
      block('REQUIRES_MANUAL_RECOVERY', 'Recover the server manually and run Verify first');
    return out;
  }
  if (existing && existing.state === 'installed' && existing.versionId === versionId)
    block('ALREADY_INSTALLED', `${mf.name} ${versionId} is already installed on ${x.name}`);
  if (existing?.state === 'requires_manual_recovery')
    block('REQUIRES_MANUAL_RECOVERY', 'Recover the server manually and run Verify first');
  for (const pkg of mf.conflicts.packages)
    if ((s().packages[x.name] ?? []).includes(pkg))
      block(
        'PACKAGE_CONFLICT',
        `Conflicting package "${pkg}" is installed`,
        `Remove ${pkg} first or keep the existing setup.`,
      );
  for (const pl of mf.conflicts.plugins)
    if (activeInstall(pl, x.id))
      block('PACKAGE_CONFLICT', `Conflicting plugin "${pl}" is installed`);
  for (const dep of mf.dependsOn)
    if (!activeInstall(dep, x.id))
      block('DEPENDENCY_MISSING', `Requires plugin "${dep}" on this server`);
  for (const p of mf.ports) {
    const port = p.optionKey ? Number(options[p.optionKey] ?? p.port) : p.port;
    const used = (s().ports[x.name] ?? []).find((u) => u.port === port);
    if (used)
      block('PORT_IN_USE', `Port ${port}/${p.proto} is already bound`, `Listener: ${used.process}`);
    if (p.bind === 'any') warn('PUBLIC_BIND', `Port ${port} would listen on all addresses`);
  }
  if ((x.metrics?.diskPct ?? 0) >= 97) block('DISK_LOW', 'Less than 1 GiB free on / or /var');
  for (const unit of mf.services)
    if ((s().units[x.name] ?? []).includes(unit) && !existing)
      warn(
        'SERVICE_EXISTS',
        `A unit named ${unit} already exists and isn't from the package`,
        'The adapter will take over this unit name.',
      );
  return out;
}

function planActionsText(
  mf: PluginManifest,
  action: PluginAction,
  versionId: string,
  options: Record<string, unknown>,
  x: Server,
): string[] {
  const pk = PACKAGES[mf.id] ?? [];
  const opts = Object.entries(options)
    .map(([k, v]) => `${k}=${String(v)}`)
    .join(', ');
  if (action === 'install' || action === 'update') {
    const steps = ['Record the dpkg state (installed packages) as the rollback point'];
    if (mf.id === 'nodejs-app') {
      const arch = x.os?.arch === 'arm64' ? 'arm64' : 'amd64';
      const art = mf.versions.find((v) => v.id === versionId)?.artifacts?.[arch];
      steps.push(
        `Download ${art?.url ?? 'nodejs.org tarball'} and check sha256 ${art?.sha256.slice(0, 16) ?? '?'}…`,
        `Unpack into /opt/ppanel/runtimes/node/${versionId} (host node untouched)`,
      );
    } else {
      steps.push(
        `apt-get ${action === 'update' ? 'install --only-upgrade' : 'install'} -y -- ${pk.join(' ')} (Ubuntu archive, origin checked)`,
      );
    }
    if (opts) steps.push(`Render configuration from options (${opts})`);
    for (const u of mf.services) steps.push(`Enable and start ${u}`);
    steps.push(`Verify: ${mf.verification}`);
    steps.push(`If verification fails: ${mf.rollback}`);
    return steps;
  }
  if (action === 'uninstall')
    return mf.id === 'nodejs-app'
      ? [`Remove /opt/ppanel/runtimes/node/${versionId}`, 'Host node untouched']
      : [...mf.services.map((u) => `Stop and disable ${u}`), `apt-get purge -y -- ${pk.join(' ')}`];
  if (action === 'restart')
    return [...mf.services.map((u) => `systemctl restart ${u}`), `Verify: ${mf.verification}`];
  return [`Verify: ${mf.verification}`];
}

function impactFor(serverId: string): PluginImpactItem[] {
  const rt = s().runtimes[serverId];
  if (!rt) return [];
  return rt.apps.map((a) => {
    const b = rt.bindings.find((x) => x.applicationId === a.id);
    return {
      applicationId: a.id,
      name: a.name,
      kind: 'container',
      binding: b ? { runtime: b.runtime, version: b.version, scope: b.scope } : null,
    };
  });
}

function buildTarget(
  mf: PluginManifest,
  action: PluginAction,
  versionId: string,
  options: Record<string, unknown>,
  x: Server,
  delayMs = PREFLIGHT_MS,
): TargetRec {
  const findings = preflight(mf, action, versionId, options, x);
  const ok = !findings.some((f) => f.severity === 'blocking');
  return {
    serverId: x.id,
    status: delayMs ? 'preflighting' : ok ? 'ok' : 'blocked',
    preflight: { ok: delayMs ? false : ok, done: !delayMs, findings: delayMs ? [] : findings },
    actions: planActionsText(mf, action, versionId, options, x),
    impact: HOST_RUNTIMES.includes(mf.id) ? impactFor(x.id) : [],
    operationId: null,
    readyAt: Date.now() + delayMs,
    ...(delayMs ? { pending: findings } : {}),
  };
}

function allowedFor(u: { id: string }, p: PlanRec): PluginPlanView['allowedActions'] {
  const servers = p.targets.map((t) => srvOf(t.serverId));
  const out: PluginPlanView['allowedActions'] = [];
  if (
    p.status === 'awaiting_approval' &&
    p.createdBy !== u.id &&
    servers.every((x) => x && can(u, 'approvals.decide', x))
  )
    out.push('approve');
  if (p.status === 'ready' && servers.every((x) => x && can(u, 'plugins.install', x)))
    out.push('execute');
  return out;
}

function planView(u: { id: string }, p: PlanRec): PluginPlanView {
  const mf = s().manifests.find((x) => x.id === p.pluginId);
  return {
    ...p,
    pluginName: mf?.name ?? p.pluginId,
    createdByLabel: userLabel(p.createdBy),
    approvedByLabel: userLabel(p.approvedBy),
    allowedActions: allowedFor(u, p),
    targets: p.targets.map(({ readyAt: _r, pending: _p, ...rest }) => {
      void _r;
      void _p;
      const x = srvOf(rest.serverId);
      return { ...rest, serverName: x?.name ?? null, environment: x?.environment ?? null };
    }),
  };
}
function planSummary(p: PlanRec): PluginPlanSummary {
  return {
    planId: p.planId,
    action: p.action,
    versionId: p.versionId,
    status: p.status === 'ready' ? 'ready' : 'awaiting_approval',
    approvalRequired: p.approvalRequired,
    approvalReasons: p.approvalReasons,
    serverIds: p.targets.map((t) => t.serverId),
    createdBy: p.createdBy,
    createdByLabel: userLabel(p.createdBy),
    createdAt: p.createdAt,
    expiresAt: p.expiresAt,
    allowedActions: [],
  };
}

// ---------------------------------------------------------------- operations

function opView(o: OpRec): PluginOperationView {
  const { startMs: _s, ...rest } = o;
  void _s;
  return {
    ...rest,
    serverName: srvOf(o.serverId)?.name ?? null,
    createdByLabel: userLabel(o.createdBy),
  };
}

function newInstall(o: OpRec, mf: PluginManifest, now: number): InstRec {
  const r: InstRec = {
    id: uuid(),
    serverId: o.serverId,
    pluginId: o.pluginId,
    slot: o.pluginId === 'nodejs-app' ? o.versionId : '',
    versionId: o.versionId,
    adapter: mf.adapter!,
    scope: mf.scope,
    options: {},
    state: 'installed',
    packagesInstalled: [],
    services: [],
    verify: null,
    recovery: [],
    drift: false,
    driftDetail: [],
    driftCheckedAt: null,
    lastOperationId: null,
    installedAt: null,
    updatedAt: iso(now),
  };
  s().installs.push(r);
  return r;
}

function settleOp(o: OpRec, now: number): boolean {
  if (o.status !== 'queued' && o.status !== 'running') return false;
  const el = now - o.startMs;
  if (el < OP_RUN_MS) return false;
  if (el < OP_DONE_MS) {
    if (o.status === 'running') return false;
    o.status = 'running';
    return true;
  }
  const mf = s().manifests.find((x) => x.id === o.pluginId)!;
  const inst = activeInstall(o.pluginId, o.serverId, o.versionId);
  o.finishedAt = iso(now);
  o.status = 'succeeded';
  if (o.action === 'uninstall') {
    o.result = {
      status: 'uninstalled',
      version: o.versionId,
      packagesInstalled: [],
      services: [],
      verify: null,
      recovery: [],
    };
    if (inst) {
      inst.state = 'uninstalled';
      inst.services = inst.services.map((x) => ({ ...x, active: false }));
      inst.packagesInstalled = [];
      inst.verify = null;
      inst.recovery = [];
      inst.lastOperationId = o.id;
      inst.updatedAt = iso(now);
    }
    const rt = s().runtimes[o.serverId];
    if (rt && o.pluginId === 'nodejs-app')
      rt.node = rt.node.filter((n) => !(n.scope === 'app' && n.version === o.versionId));
    return true;
  }
  const verify = verifyOf(o.pluginId, o.versionId);
  const services = mf.services.map((unit) => ({ unit, active: true }));
  const resultStatus = {
    install: 'installed',
    update: 'updated',
    restart: 'restarted',
    verify: 'verified',
  } as const;
  o.result = {
    status: resultStatus[o.action as keyof typeof resultStatus],
    version: o.versionId,
    packagesInstalled: o.action === 'install' ? PACKAGES[o.pluginId]! : [],
    services,
    verify,
    recovery: [],
  };
  const rec = inst ?? newInstall(o, mf, now);
  rec.state = 'installed';
  rec.drift = false;
  rec.driftDetail = [];
  rec.verify = verify;
  rec.recovery = [];
  rec.services = services;
  rec.lastOperationId = o.id;
  rec.updatedAt = iso(now);
  if (o.action === 'install' || o.action === 'update') {
    rec.versionId = o.versionId;
    rec.packagesInstalled = PACKAGES[o.pluginId] ?? [];
    rec.installedAt = rec.installedAt ?? iso(now);
    const plan = s().plans.find((p) => p.planId === o.planId);
    if (plan) rec.options = plan.options;
  }
  if (o.pluginId === 'nodejs-app' && o.action === 'install') {
    const rt = s().runtimes[o.serverId];
    if (rt && !rt.node.some((n) => n.scope === 'app' && n.version === o.versionId))
      rt.node.push({
        version: o.versionId,
        path: `/opt/ppanel/runtimes/node/${o.versionId}/bin/node`,
        scope: 'app',
        managedBy: 'nodejs-app',
      });
  }
  return true;
}

function settleDbOp(o: DbOpRec, now: number): boolean {
  if (o.status !== 'queued' && o.status !== 'running') return false;
  if (o.startMs === null) return false;
  const el = now - o.startMs;
  if (el < DB_MS / 3) return false;
  if (el < DB_MS) {
    if (o.status === 'running') return false;
    o.status = 'running';
    return true;
  }
  o.status = 'succeeded';
  o.finishedAt = iso(now);
  const d = s().dbs.find((x) => x.id === o.managedDatabaseId);
  if (d) {
    d.pendingOpId = null;
    if (o.kind === 'create') d.status = 'ready';
    if (o.kind === 'drop') d.status = 'dropped';
    if (o.kind === 'rotate')
      d.credential = { ...d.credential, rotatedAt: iso(now), rotationPending: false };
  }
  return true;
}

function settlePreflight(p: PlanRec, now: number): boolean {
  let changed = false;
  let done = true;
  for (const t of p.targets) {
    if (t.status !== 'preflighting') continue;
    if (t.readyAt > now) {
      done = false;
      continue;
    }
    const f = t.pending ?? [];
    delete t.pending;
    t.preflight = { ok: !f.some((x) => x.severity === 'blocking'), done: true, findings: f };
    t.status = t.preflight.ok ? 'ok' : 'blocked';
    changed = true;
  }
  if (!done) return changed;
  const runnable = p.targets.filter((t) => t.status === 'ok');
  const prod =
    p.action !== 'verify' && runnable.some((t) => srvOf(t.serverId)?.environment === 'production');
  p.approvalReasons = [
    ...(prod ? (['production'] as const) : []),
    ...(p.risk === 'high' && p.action !== 'verify' ? (['high_risk'] as const) : []),
  ];
  p.approvalRequired = p.approvalReasons.length > 0;
  p.planHash = sha({ p: p.pluginId, a: p.action, v: p.versionId, o: p.options, t: p.targets });
  p.status = !runnable.length ? 'blocked' : p.approvalRequired ? 'awaiting_approval' : 'ready';
  return true;
}

function tick() {
  const now = Date.now();
  let changed = false;
  for (const p of s().plans)
    if (p.status === 'preflighting' && settlePreflight(p, now)) changed = true;
  for (const o of s().ops) if (settleOp(o, now)) changed = true;
  for (const p of s().plans) {
    if (p.status !== 'executing') continue;
    const ops = p.targets
      .map((t) => s().ops.find((o) => o.id === t.operationId))
      .filter((o): o is OpRec => !!o);
    if (ops.every((o) => o.status !== 'queued' && o.status !== 'running')) {
      const good = ops.filter((o) => o.status === 'succeeded').length;
      p.status = good === ops.length ? 'completed' : good ? 'partially_failed' : 'failed';
      changed = true;
    }
  }
  for (const o of s().dbOps) if (settleDbOp(o, now)) changed = true;
  if (changed) save();
}

// ---------------------------------------------------------------- views

function installView(i: InstRec): PluginInstallationView {
  const { lastOperationId, ...rest } = i;
  const op = s().ops.find((o) => o.id === lastOperationId);
  return {
    ...rest,
    serverName: srvOf(i.serverId)?.name ?? null,
    lastOperation: op ? opView(op) : null,
  };
}

function catalogEntry(mf: PluginManifest): CatalogEntry {
  const tr = s().trust[mf.id] ?? {
    trust: 'untrusted',
    trustError: 'MANIFEST_INVALID',
    trustDetail: null,
  };
  const installs = s().installs.filter((i) => i.pluginId === mf.id && i.state !== 'uninstalled');
  const reason: CatalogEntry['notInstallableReason'] =
    tr.trust !== 'trusted'
      ? 'PLUGIN_UNTRUSTED'
      : mf.support !== 'verified'
        ? 'PLUGIN_UNSUPPORTED'
        : !mf.adapter || !KNOWN_ADAPTERS.includes(mf.adapter)
          ? 'ADAPTER_MISSING'
          : null;
  return {
    id: mf.id,
    name: mf.name,
    summary: mf.summary,
    category: mf.category,
    publisher: mf.publisher,
    support: mf.support,
    adapter: mf.adapter,
    scope: mf.scope,
    risk: mf.risk,
    versions: mf.versions.map((v) => ({ id: v.id, label: v.label ?? null, default: !!v.default })),
    actions: mf.actions,
    trust: tr.trust,
    ...(tr.trustError ? { trustError: tr.trustError } : {}),
    ...(tr.trustDetail ? { trustDetail: tr.trustDetail } : {}),
    installable: reason === null,
    notInstallableReason: reason,
    manifestSha256: sha(mf),
    installedOn: new Set(installs.map((i) => i.serverId)).size,
    os: mf.os,
    attentionOn: installs.filter(
      (i) => i.state === 'requires_manual_recovery' || i.state === 'verify_failed',
    ).length,
  };
}

function dbOpView(o: DbOpRec, u: { id: string }): DatabaseOperationView {
  const { startMs: _s, ...rest } = o;
  void _s;
  const inst = s().instances.find((i) => i.id === o.instanceId);
  const x = srvOf(inst?.serverId);
  return {
    ...rest,
    approvedByLabel: userLabel(o.approvedBy),
    createdByLabel: userLabel(o.createdBy),
    allowedActions:
      o.status === 'awaiting_approval' && o.createdBy !== u.id && x && can(u, 'approvals.decide', x)
        ? ['approve']
        : [],
  };
}
function dbView(d: DbRec, u: { id: string }): ManagedDatabaseView {
  const { pendingOpId, ...rest } = d;
  const op = s().dbOps.find((o) => o.id === pendingOpId);
  return {
    ...rest,
    createdByLabel: userLabel(d.createdBy),
    pendingOperation: op ? dbOpView(op, u) : null,
    lastBackup: null,
  };
}
function instanceView(i: InstanceRec, u: { id: string }) {
  const dbs = s().dbs.filter((d) => d.instanceId === i.id && d.status !== 'dropped');
  return {
    ...i,
    serverName: srvOf(i.serverId)?.name ?? null,
    databases: dbs.length,
    managedDatabases: dbs.map((d) => dbView(d, u)),
  };
}

function runtimesView(serverId: string, rt: RuntimeRec): ServerRuntimesView {
  const appName = (id: string) => rt.apps.find((a) => a.id === id)?.name ?? null;
  return {
    serverId,
    factsReportedAt: rt.factsReportedAt,
    php: rt.php,
    node: rt.node.map((n) => ({
      ...n,
      boundApplications: rt.bindings
        .filter((b) => b.runtime === 'node' && b.scope === n.scope && b.version === n.version)
        .map((b) => ({ id: b.applicationId, name: appName(b.applicationId) ?? b.applicationId })),
    })),
    python: rt.python,
    docker: rt.docker,
    bindings: rt.bindings.map((b) => {
      const inst =
        b.scope === 'app'
          ? s().installs.find(
              (i) =>
                i.serverId === serverId && i.pluginId === 'nodejs-app' && i.versionId === b.version,
            )
          : s().installs.find((i) => i.serverId === serverId && i.pluginId === 'nodejs-system');
      return {
        ...b,
        applicationName: appName(b.applicationId),
        serverId,
        providedBy: inst ? { installationId: inst.id, pluginId: inst.pluginId } : null,
      };
    }),
    hostWideImpact: impactFor(serverId),
  };
}

// ---------------------------------------------------------------- routes

export function registerP12Routes(c: P3Ctx) {
  ctx = c;
  const { on, ok } = c;
  const visible = (u: { id: string }, x: Server | undefined): x is Server =>
    !!x && can(u, 'fleet.read', x);
  const serverOr404 = (u: { id: string }, id: string) => {
    const x = srvOf(id);
    if (!visible(u, x)) throw err(404, 'NOT_FOUND', 'Server not found');
    return x;
  };
  const manifestOr404 = (id: string) => {
    const mf = s().manifests.find((x) => x.id === id);
    if (!mf) throw err(404, 'NOT_FOUND', 'Plugin not found');
    return mf;
  };
  const auditAny = (
    u: { id: string; displayName: string },
    action: string,
    rid: string,
    x?: Server,
  ) => {
    const srv = x ?? c.servers()[0];
    if (srv) c.audit(u, action, srv, 'success', rid);
  };
  const stepUp = (req: Request, u: Parameters<P3Ctx['checkStepUp']>[1]) => {
    if (!c.checkStepUp(req, u)) throw err(403, 'STEP_UP_REQUIRED', 'Step-up required');
  };

  // ---- catalog
  on('GET', '/plugins', ({ req, url, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    tick();
    const { slice, paginate } = c.paginate(s().manifests.map(catalogEntry), url);
    return ok(requestId, slice, 200, paginate);
  });
  on('POST', '/plugins/reload', ({ req, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'plugins.install');
    stepUp(req, u);
    auditAny(u, 'plugin.catalog.reload', requestId);
    const all = s().manifests.map(catalogEntry);
    return ok(requestId, {
      total: all.length,
      trusted: all.filter((e) => e.trust === 'trusted').length,
      installable: all.filter((e) => e.installable).length,
      loadedAt: iso(Date.now()),
    });
  });
  on('GET', '/plugins/:id', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    tick();
    const mf = manifestOr404(params[0]!);
    const e = catalogEntry(mf);
    const view: PluginDetailView = {
      ...e,
      manifest: e.trust === 'trusted' ? mf : null,
      servers: c
        .servers()
        .filter((x) => visible(u, x))
        .map((x) => ({
          serverId: x.id,
          serverName: x.name,
          environment: x.environment,
          adapterAvailable: mf.adapter ? (s().adapters[x.name] ?? []).includes(mf.adapter) : false,
          installations: s()
            .installs.filter((i) => i.pluginId === mf.id && i.serverId === x.id)
            .map(installView),
        })),
      plans: s()
        .plans.filter(
          (p) => p.pluginId === mf.id && ['awaiting_approval', 'ready'].includes(p.status),
        )
        .map(planSummary),
    };
    return ok(requestId, view);
  });

  // ---- plans
  on('POST', '/plugins/:id/plans', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    const mf = manifestOr404(params[0]!);
    const entry = catalogEntry(mf);
    if (entry.notInstallableReason)
      throw err(422, entry.notInstallableReason, `${mf.name} is not installable`, {
        pluginId: mf.id,
        trustError: entry.trustError ?? null,
      });
    const extra = Object.keys(body).filter(
      (k) => !['serverIds', 'action', 'versionId', 'options'].includes(k),
    );
    if (extra.length) throw invalid(extra.map((k) => ({ path: k, message: 'unknown field' })));
    const action = (body.action ?? 'install') as PluginAction;
    if (!mf.actions.includes(action))
      throw invalid([{ path: 'action', message: `${mf.name} does not support ${action}` }]);
    const ids = Array.isArray(body.serverIds) ? (body.serverIds as unknown[]).map(String) : [];
    if (!ids.length) throw invalid([{ path: 'serverIds', message: 'Pick at least one server' }]);
    const servers = ids.map((id) => serverOr404(u, id));
    for (const x of servers) need(u, 'plugins.install', x);
    const offline = servers.filter((x) => !live(x));
    if (offline.length)
      throw err(
        409,
        'AGENT_UNAVAILABLE',
        `${offline.map((x) => x.name).join(', ')}: agent offline`,
      );
    const version =
      body.versionId !== undefined
        ? mf.versions.find((v) => v.id === body.versionId)
        : (mf.versions.find((v) => v.default) ?? mf.versions[0]);
    if (!version)
      throw err(422, 'INVALID_OPTION', 'Unknown version', [
        {
          field: 'versionId',
          path: 'versionId',
          message: `known: ${mf.versions.map((v) => v.id).join(', ')}`,
        },
      ]);
    let options: Record<string, string | number | boolean> = {};
    if (action === 'install' || action === 'update') {
      const v = validatePluginOptions(mf, (body.options ?? {}) as Record<string, unknown>);
      if (!v.ok)
        throw err(
          422,
          'INVALID_OPTION',
          'Option values are not allowed by the manifest',
          v.issues.map((i) => ({ field: i.path, ...i })),
        );
      options = v.values;
    }
    if (action === 'uninstall' && (mf.id === 'nodejs-app' || mf.id === 'nodejs-system')) {
      for (const x of servers) {
        const rt = s().runtimes[x.id];
        const bound = (rt?.bindings ?? []).filter((b) =>
          mf.id === 'nodejs-app'
            ? b.scope === 'app' && b.version === version.id
            : b.scope === 'system',
        );
        if (bound.length)
          throw err(
            409,
            'RUNTIME_IN_USE',
            `${bound.length} application(s) on ${x.name} use this runtime`,
            {
              serverId: x.id,
              applications: bound.map((b) => ({
                applicationId: b.applicationId,
                name: rt!.apps.find((a) => a.id === b.applicationId)?.name ?? b.applicationId,
                serverId: x.id,
              })),
            },
          );
      }
    }
    const targets = servers.map((x) => buildTarget(mf, action, version.id, options, x));
    const plan: PlanRec = {
      planId: uuid(),
      pluginId: mf.id,
      action,
      versionId: version.id,
      options,
      status: 'preflighting',
      risk: mf.risk,
      manifestSha256: sha(mf),
      planHash: null,
      approvalRequired: servers.some((x) => x.environment === 'production') || mf.risk === 'high',
      approvalReasons: [],
      approvedBy: null,
      approvedAt: null,
      createdBy: u.id,
      createdAt: iso(Date.now()),
      expiresAt: iso(Date.now() + 86400_000),
      targets,
    };
    s().plans.push(plan);
    save();
    auditAny(u, 'plugin.plan.create', requestId, servers[0]);
    return ok(requestId, planView(u, plan), 201);
  });
  const planOr404 = (id: string) => {
    tick();
    const p = s().plans.find((x) => x.planId === id);
    if (!p) throw err(404, 'NOT_FOUND', 'Plan not found');
    return p;
  };
  on('GET', '/plugin-plans/:id', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    return ok(requestId, planView(u, planOr404(params[0]!)));
  });
  on('POST', '/plugin-plans/:id/approve', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    const p = planOr404(params[0]!);
    for (const t of p.targets) need(u, 'approvals.decide', srvOf(t.serverId));
    if (p.createdBy === u.id)
      throw err(403, 'SELF_APPROVAL_FORBIDDEN', 'You cannot approve a plan you created');
    stepUp(req, u);
    if (p.status !== 'awaiting_approval')
      throw err(409, 'PLUGIN_STATE_INVALID', `Plan is ${p.status}`, { status: p.status });
    if (body.planHash !== undefined && body.planHash !== p.planHash)
      throw err(409, 'PLAN_HASH_MISMATCH', 'planHash does not match the plan', {
        planHash: p.planHash,
      });
    p.status = 'ready';
    p.approvedBy = u.id;
    p.approvedAt = iso(Date.now());
    save();
    auditAny(u, 'plugin.plan.approve', requestId, srvOf(p.targets[0]?.serverId));
    return ok(requestId, planView(u, p));
  });
  on('POST', '/plugin-plans/:id/execute', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    const p = planOr404(params[0]!);
    for (const t of p.targets) need(u, 'plugins.install', srvOf(t.serverId));
    if (p.targets.some((t) => srvOf(t.serverId)?.environment === 'production')) stepUp(req, u);
    if (Object.keys(body).some((k) => k !== 'planHash' && k !== 'acknowledgedWarnings'))
      throw invalid([
        { path: 'body', message: 'only planHash and acknowledgedWarnings are accepted' },
      ]);
    if (p.status === 'blocked')
      throw err(422, 'PREFLIGHT_FAILED', 'The plan has blocking findings');
    if (p.status === 'awaiting_approval')
      throw err(409, 'APPROVAL_REQUIRED', 'The plan needs an approval');
    if (p.status !== 'ready')
      throw err(409, 'PLUGIN_STATE_INVALID', `Plan is ${p.status}`, { status: p.status });
    if (body.planHash !== undefined && body.planHash !== p.planHash)
      throw err(409, 'PLAN_HASH_MISMATCH', 'planHash does not match the plan');
    // like the API: every warning finding code must be acknowledged
    const acked = Array.isArray(body.acknowledgedWarnings)
      ? (body.acknowledgedWarnings as string[])
      : [];
    const warnings = [
      ...new Set(
        p.targets.flatMap((t) =>
          (t.preflight?.findings ?? []).filter((f) => f.severity === 'warning').map((f) => f.code),
        ),
      ),
    ];
    const missing = warnings.filter((c) => !acked.includes(c));
    if (missing.length)
      throw err(422, 'RISK_NOT_ACKNOWLEDGED', 'Acknowledge every warning first', {
        missing,
        warnings,
      });
    const now = Date.now();
    for (const t of p.targets.filter((x) => x.status === 'ok')) {
      const op: OpRec = {
        id: uuid(),
        planId: p.planId,
        serverId: t.serverId,
        pluginId: p.pluginId,
        action: p.action,
        versionId: p.versionId,
        status: 'queued',
        jobId: uuid(),
        result: null,
        error: null,
        recovery: [],
        createdBy: u.id,
        createdAt: iso(now),
        finishedAt: null,
        startMs: now,
      };
      s().ops.push(op);
      t.operationId = op.id;
      const inst = activeInstall(p.pluginId, t.serverId, p.versionId);
      if (inst && p.action === 'uninstall') inst.state = 'uninstalling';
      if (inst && p.action === 'install') inst.state = 'installing';
      if (inst) inst.lastOperationId = op.id;
    }
    p.status = 'executing';
    save();
    auditAny(u, 'plugin.plan.execute', requestId, srvOf(p.targets[0]?.serverId));
    return ok(requestId, planView(u, p));
  });
  on('GET', '/plugin-operations/:id', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    tick();
    const o = s().ops.find((x) => x.id === params[0]);
    if (!o || !visible(u, srvOf(o.serverId)))
      throw err(404, 'NOT_FOUND', 'Plugin operation not found');
    return ok(requestId, opView(o));
  });

  // ---- per server
  on('GET', '/servers/:id/plugins', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    const x = serverOr404(u, params[0]!);
    tick();
    return ok(requestId, {
      serverId: x.id,
      adapters: s().adapters[x.name] ?? null,
      factsReportedAt: x.lastHeartbeatAt ?? null,
      installations: s()
        .installs.filter((i) => i.serverId === x.id && i.state !== 'uninstalled')
        .map(installView),
    });
  });
  on('GET', '/servers/:id/runtimes', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    const x = serverOr404(u, params[0]!);
    tick();
    const rt = s().runtimes[x.id] ?? {
      factsReportedAt: null,
      php: [],
      node: [],
      python: [],
      docker: null,
      apps: [],
      bindings: [],
    };
    return ok(requestId, runtimesView(x.id, rt));
  });
  on('POST', '/applications/:id/runtime-binding', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    const appId = params[0]!;
    const entry = Object.entries(s().runtimes).find(([, r]) => r.apps.some((a) => a.id === appId));
    if (!entry) throw err(404, 'NOT_FOUND', 'Application not found');
    const [serverId, rt] = entry;
    const x = serverOr404(u, serverId);
    need(u, 'apps.deploy', x);
    const runtime = body.runtime === 'node' || body.runtime === 'php' ? body.runtime : null;
    const scope = body.scope === 'system' || body.scope === 'app' ? body.scope : null;
    const version = typeof body.version === 'string' ? body.version : '';
    if (!runtime || !scope || !version)
      throw invalid([{ path: 'runtime', message: 'runtime node|php, scope app|system, version' }]);
    if (runtime === 'php' && scope === 'app')
      throw invalid([{ path: 'scope', message: 'php has no app-scoped runtime' }]);
    const exists =
      runtime === 'node'
        ? rt.node.some((n) => n.scope === scope && n.version === version)
        : rt.php.some((p) => p.version === version);
    if (!exists)
      throw err(422, 'VALIDATION_FAILED', `${runtime} ${version} (${scope}) is not on ${x.name}`, [
        { field: 'version', path: 'version', message: 'not installed on this server' },
      ]);
    rt.bindings = [
      ...rt.bindings.filter((y) => y.applicationId !== appId),
      { id: uuid(), applicationId: appId, runtime, version, scope, updatedAt: iso(Date.now()) },
    ];
    save();
    c.audit(u, 'runtime.binding.set', x, 'success', requestId);
    return ok(
      requestId,
      runtimesView(serverId, rt).bindings.find((y) => y.applicationId === appId),
    );
  });

  // ---- databases
  on('GET', '/servers/:id/databases', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    const x = serverOr404(u, params[0]!);
    tick();
    return ok(requestId, {
      serverId: x.id,
      instances: s()
        .instances.filter((i) => i.serverId === x.id)
        .map((i) => instanceView(i, u)),
    });
  });
  const instanceOr404 = (u: { id: string }, id: string) => {
    const i = s().instances.find((x) => x.id === id);
    if (!i || !visible(u, srvOf(i.serverId)))
      throw err(404, 'NOT_FOUND', 'Database instance not found');
    return i;
  };
  const dbOr404 = (u: { id: string }, id: string) => {
    tick();
    const d = s().dbs.find((x) => x.id === id && x.status !== 'dropped');
    if (!d) throw err(404, 'NOT_FOUND', 'Database not found');
    const i = instanceOr404(u, d.instanceId);
    return { d, i, x: srvOf(i.serverId)! };
  };
  const newDbOp = (
    u: { id: string },
    kind: DatabaseOperationKind,
    i: InstanceRec,
    d: DbRec,
    prod: boolean,
  ): DbOpRec => {
    const op: DbOpRec = {
      id: uuid(),
      kind,
      instanceId: i.id,
      managedDatabaseId: d.id,
      status: prod ? 'awaiting_approval' : 'queued',
      planHash: sha({ kind, d: d.id, n: d.name, t: Date.now() }),
      approvalRequired: prod,
      approvedBy: null,
      createdBy: u.id,
      jobId: prod ? null : uuid(),
      error: null,
      createdAt: iso(Date.now()),
      finishedAt: null,
      startMs: prod ? null : Date.now(),
    };
    s().dbOps.push(op);
    d.pendingOpId = op.id;
    return op;
  };
  const accepted = (u: { id: string }, op: DbOpRec, d: DbRec, requestId: string) =>
    ok(requestId, { operation: dbOpView(op, u), database: dbView(d, u) }, 202);
  on('GET', '/database-instances/:id/databases', ({ req, url, params, requestId }) => {
    const u = c.currentUser(req);
    const i = instanceOr404(u, params[0]!);
    tick();
    const { slice, paginate } = c.paginate(instanceView(i, u).managedDatabases, url);
    return ok(requestId, slice, 200, paginate);
  });
  on('POST', '/database-instances/:id/databases', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    const i = instanceOr404(u, params[0]!);
    const x = srvOf(i.serverId)!;
    need(u, 'db.manage', x);
    const extra = Object.keys(body).filter(
      (k) => !['name', 'ownerRole', 'applicationId', 'envKey'].includes(k),
    );
    if (extra.length)
      throw invalid(
        extra.map((k) => ({
          path: k,
          message: 'unknown field (the password is generated by the Center)',
        })),
      );
    const name = typeof body.name === 'string' ? body.name : '';
    const nameErr = validateDbName(name);
    if (nameErr) throw invalid([{ path: 'name', message: `invalid name (${nameErr})` }]);
    if ((body.applicationId === undefined) !== (body.envKey === undefined))
      throw invalid([{ path: 'envKey', message: 'applicationId and envKey go together' }]);
    if (body.envKey !== undefined && !/^[A-Z_][A-Z0-9_]{0,63}$/.test(String(body.envKey)))
      throw invalid([{ path: 'envKey', message: 'UPPER_SNAKE_CASE' }]);
    if (s().dbs.some((d) => d.instanceId === i.id && d.name === name && d.status !== 'dropped'))
      throw err(409, 'DATABASE_EXISTS', `${name} already exists on this instance`);
    const prod = x.environment === 'production';
    if (prod) stepUp(req, u);
    const d: DbRec = {
      id: uuid(),
      instanceId: i.id,
      serverId: i.serverId,
      name,
      ownerRole: typeof body.ownerRole === 'string' ? body.ownerRole : name,
      status: 'creating',
      credential: { id: uuid(), role: name, rotatedAt: null, rotationPending: false },
      applicationBinding:
        typeof body.applicationId === 'string'
          ? { applicationId: body.applicationId, envKey: String(body.envKey) }
          : null,
      backupPolicyId: null,
      createdBy: u.id,
      createdAt: iso(Date.now()),
      pendingOpId: null,
    };
    s().dbs.push(d);
    const op = newDbOp(u, 'create', i, d, prod);
    save();
    c.audit(u, 'database.create', x, 'success', requestId);
    return accepted(u, op, d, requestId);
  });
  on('POST', '/managed-databases/:id/rotate', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    const { d, i, x } = dbOr404(u, params[0]!);
    need(u, 'db.manage', x);
    if (d.status !== 'ready' || d.pendingOpId)
      throw err(409, 'PLUGIN_STATE_INVALID', `Database is ${d.status}`);
    const prod = x.environment === 'production';
    if (prod) stepUp(req, u);
    d.credential = { ...d.credential, rotationPending: true };
    const op = newDbOp(u, 'rotate', i, d, prod);
    save();
    c.audit(u, 'database.rotate', x, 'success', requestId);
    return accepted(u, op, d, requestId);
  });
  on('POST', '/managed-databases/:id/drop', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    const { d, i, x } = dbOr404(u, params[0]!);
    need(u, 'db.manage', x);
    if (body.confirm !== d.name)
      throw invalid([{ path: 'confirm', message: 'Type the database name to confirm' }]);
    if ((d.status !== 'ready' && d.status !== 'failed') || d.pendingOpId)
      throw err(409, 'PLUGIN_STATE_INVALID', `Database is ${d.status}`);
    const prod = x.environment === 'production';
    if (prod) stepUp(req, u);
    if (!prod) d.status = 'dropping';
    const op = newDbOp(u, 'drop', i, d, prod);
    save();
    c.audit(u, 'database.drop', x, 'success', requestId);
    return accepted(u, op, d, requestId);
  });
  on('POST', '/database-operations/:id/approve', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    tick();
    const op = s().dbOps.find((o) => o.id === params[0]);
    if (!op) throw err(404, 'NOT_FOUND', 'Database operation not found');
    const i = instanceOr404(u, op.instanceId);
    const x = srvOf(i.serverId)!;
    need(u, 'approvals.decide', x);
    if (op.createdBy === u.id)
      throw err(403, 'SELF_APPROVAL_FORBIDDEN', 'You cannot approve your own request');
    stepUp(req, u);
    if (op.status !== 'awaiting_approval')
      throw err(409, 'PLUGIN_STATE_INVALID', `Operation is ${op.status}`);
    if (body.planHash !== undefined && body.planHash !== op.planHash)
      throw err(409, 'PLAN_HASH_MISMATCH', 'planHash does not match');
    op.status = 'queued';
    op.approvedBy = u.id;
    op.jobId = uuid();
    op.startMs = Date.now();
    const d = s().dbs.find((y) => y.id === op.managedDatabaseId);
    if (d && op.kind === 'drop') d.status = 'dropping';
    save();
    c.audit(u, `database.${op.kind}`, x, 'success', requestId);
    return ok(requestId, dbOpView(op, u));
  });
  on('POST', '/managed-databases/:id/backup-policy', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    const { d, x } = dbOr404(u, params[0]!);
    need(u, 'db.manage', x);
    need(u, 'backups.create', x);
    const sch = body.schedule as { cron?: unknown } | undefined;
    const ret = body.retention as Record<string, unknown> | undefined;
    if (typeof body.repositoryId !== 'string' || !body.repositoryId)
      throw invalid([{ path: 'repositoryId', message: 'Pick a repository' }]);
    if (typeof sch?.cron !== 'string' || sch.cron.split(' ').length !== 5)
      throw invalid([{ path: 'schedule.cron', message: 'Five-field cron expression' }]);
    for (const k of ['keepDaily', 'keepWeekly', 'keepMonthly']) {
      const n = ret?.[k];
      if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > 365)
        throw invalid([{ path: `retention.${k}`, message: '0–365' }]);
    }
    if (d.backupPolicyId) throw err(409, 'CONFLICT', 'This database already has a backup policy');
    d.backupPolicyId = uuid();
    save();
    c.audit(u, 'database.backup_policy.create', x, 'success', requestId);
    return ok(
      requestId,
      {
        database: dbView(d, u),
        policy: {
          id: d.backupPolicyId,
          name: typeof body.name === 'string' ? body.name : `db-${d.name}`,
          serverId: d.serverId,
          repositoryId: body.repositoryId,
          schedule: body.schedule,
          retention: body.retention,
          targets: [{ type: 'postgres', source: 'managed_database', managedDatabaseId: d.id }],
        },
      },
      201,
    );
  });
}
