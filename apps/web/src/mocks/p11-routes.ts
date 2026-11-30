/**
 * Mock routes for docs/P11_FIREWALL_CONTRACT.md: firewall backends + observations (drift), policies
 * with immutable versions and assignments, dry-run validation, rollouts (approval, canary, timed
 * rollback, partial failure, resume/retry/restore/cancel) and DigitalOcean Cloud Firewalls.
 * Response shapes are the shared-contracts views; plans are evaluated with the shared
 * `evaluateFirewallPlan` (the same function the API uses), never with mock-specific logic.
 *
 * State lives in sessionStorage (reloads and user switches keep it); rollout progress is time based
 * and settled lazily on every request (`tick`), like the P3 mock.
 *
 * Fixtures (superadmin: MFA + all permissions; admin = ops_admin on production + uat, no MFA):
 * - backends: nftables on app-prod-01/02, db-prod-01, worker-uat-01, dev-01; UFW on web-legacy-02 and
 *   app-uat-01; none on dev-sandbox-02 (BACKEND_UNAVAILABLE); DO firewalls fw-prod-edge (managed) and
 *   fw-legacy-default (not managed) on integration do-main, write disabled.
 * - db-prod-01 has unreviewed DRIFT (someone added a rule inside table inet ppanel).
 * - policies: prod-web (group storefront; v3 adds Redis to any → DB_PORT_PUBLIC high),
 *   uat-ssh-lockdown (environment uat; v2 drops SSH from the Center → LOCKOUT_SSH, blocked),
 *   db-private (group data), dev-baseline (server dev-01), do-edge (cloud, fw-prod-edge).
 * - rollouts: prod-web v2 awaiting approval created by superadmin (self-approval blocked);
 *   uat-ssh-lockdown v1 partially applied (worker-uat-01 rolled back POST_PROBE_FAILED; retry succeeds);
 *   completed history for prod-web v1, db-private v1 and dev-baseline v1.
 */
import {
  ENVIRONMENTS,
  FIREWALL_BACKEND_CAPABILITIES,
  buildProtectedFlows,
  canonicalJson,
  diffFirewallRules,
  evaluateFirewallPlan,
  firewallRulesSchema,
  mergeEffectiveRules,
  requiredAcknowledgements,
  resolveFirewallRules,
  type CloudFirewallView,
  type Environment,
  type FirewallAddress,
  type FirewallAddressBook,
  type FirewallAssignmentView,
  type FirewallBackendView,
  type FirewallDefaults,
  type FirewallDetection,
  type FirewallExternalRules,
  type FirewallFinding,
  type FirewallPlanTarget,
  type FirewallPolicyDetail,
  type FirewallPolicyLayer,
  type FirewallPolicyVersionView,
  type FirewallPolicyView,
  type FirewallPreflightResult,
  type FirewallRisk,
  type FirewallRolloutAction,
  type FirewallRolloutDetail,
  type FirewallRolloutTargetView,
  type FirewallRolloutView,
  type FirewallRule,
  type FirewallScopeType,
  type FirewallTargetStatus,
  type FirewallVerification,
  type ResolvedFirewallRule,
  type Server,
  type ServerFirewallView,
  type FirewallServerSummary,
} from '@ppanel/shared-contracts';
import { decorateP9 } from './p9-routes';
import type { P3Ctx } from './p3-routes';

const KEY = 'ppanel.mock.p11';
const APPLY_MS = 1100;
const VERIFY_MS = 1400;
const RESTORE_MS = 1000;
const INSPECT_MS = 900;
const CENTER_SRC = '203.0.113.10/32';
const CENTER_HOST = '203.0.113.10';
const DO_INTEGRATION = '01935e00-0000-7000-8000-000000000001';
const G_STOREFRONT = '01935a00-0000-7000-8000-000000000001';
const G_DATA = '01935a00-0000-7000-8000-000000000002';
const KNOWN_GROUPS: Record<string, string> = {
  [G_STOREFRONT]: 'storefront',
  [G_DATA]: 'data',
  '01935a00-0000-7000-8000-000000000003': 'sandbox',
};
const ACCEPT: FirewallDefaults = { inbound: 'accept', outbound: 'accept' };
const RISK_ORDER: FirewallRisk[] = ['low', 'medium', 'high', 'critical'];

type BackendRec = Omit<FirewallBackendView, 'serverName'>;
type ObsRec = {
  backendId: string;
  serverId: string;
  inspectedAt: string;
  ppanelRules: ResolvedFirewallRule[];
  ppanelDefaults: FirewallDefaults;
  external: FirewallExternalRules;
  externalChanges: { added: string[]; removed: string[] };
  drift: boolean;
  driftReviewedAt: string | null;
  driftReviewedBy: string | null;
  lastAppliedSha256: string | null;
  inspectUntil: number | null;
};
type PolicyRec = {
  id: string;
  name: string;
  description: string | null;
  targetKind: 'host' | 'cloud';
  createdBy: string | null;
  createdAt: string;
  archivedAt: string | null;
};
type VersionRec = Omit<FirewallPolicyVersionView, 'createdByLabel'>;
type AssignRec = {
  id: string;
  policyId: string;
  scopeType: FirewallScopeType;
  scopeId: string;
  priority: number;
  createdBy: string | null;
  createdAt: string;
};
type TargetRec = Omit<FirewallRolloutTargetView, 'serverName' | 'environment'> & {
  until: number | null;
  failOnce: boolean;
  rules: ResolvedFirewallRule[];
  defaults: FirewallDefaults;
  previousRules: ResolvedFirewallRule[] | null;
  previousDefaults: FirewallDefaults | null;
};
type RolloutRec = {
  id: string;
  policyId: string;
  versionId: string;
  version: number;
  status: FirewallRolloutView['status'];
  planHash: string;
  risk: FirewallRisk;
  requiredAcknowledgements: FirewallRolloutView['requiredAcknowledgements'];
  approvalRequired: boolean;
  approvedBy: string | null;
  approvedAt: string | null;
  batchSize: number;
  rollbackAfterSec: number;
  acknowledgedRisks: string[];
  createdBy: string;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  plan: FirewallRolloutDetail['plan'];
  targets: TargetRec[];
};
type CloudRec = {
  backendId: string;
  firewallId: string;
  name: string;
  integrationId: string;
  integrationName: string;
  rules: ResolvedFirewallRule[];
  droplets: string[];
  tags: string[];
};
interface P11State {
  backends: BackendRec[];
  detection: Record<string, FirewallDetection>;
  observations: ObsRec[];
  policies: PolicyRec[];
  versions: VersionRec[];
  assignments: AssignRec[];
  rollouts: RolloutRec[];
  cloud: CloudRec[];
  cloudWrite: Record<string, boolean>;
}

let st: P11State | null = null;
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
export function resetP11State() {
  st = null;
  storage()?.removeItem(KEY);
}

const iso = (ms: number) => new Date(ms).toISOString();
const ago = (sec: number) => iso(Date.now() - sec * 1000);
const byName = (n: string) => ctx.servers().find((x) => x.name === n);
const srvOf = (id: string | null | undefined) => ctx.servers().find((x) => x.id === id);
const userByName = (n: string) => ctx.users().find((x) => x.displayName === n);
const userLabel = (id: string | null) => ctx.users().find((x) => x.id === id)?.displayName ?? null;
const err = (status: number, code: string, message: string, details?: unknown) =>
  new ctx.HttpError(status, code, message, details);
const invalid = (details: Array<{ field: string; message: string }>) =>
  err(422, 'VALIDATION_FAILED', 'Validation failed', details);
const need = (u: { id: string }, perm: Parameters<P3Ctx['requirePerm']>[1], srv?: Server) =>
  ctx.requirePerm(u as never, perm, srv);
const can = (u: { id: string }, perm: Parameters<P3Ctx['hasPermFor']>[1], srv?: Server) =>
  ctx.hasPermFor(u as never, perm, srv);

/** Deterministic 64-hex digest (mock stand-in for sha256 over canonical JSON). */
export function sha(v: unknown): string {
  const s = canonicalJson(v);
  let out = '';
  for (let k = 0; k < 8; k++) {
    let x = (2166136261 ^ Math.imul(k + 1, 16777619)) >>> 0;
    for (let i = 0; i < s.length; i++) {
      x ^= s.charCodeAt(i);
      x = Math.imul(x, 16777619) >>> 0;
    }
    out += x.toString(16).padStart(8, '0');
  }
  return out;
}
const rulesSha = (rules: ResolvedFirewallRule[], d: FirewallDefaults | null) =>
  sha({ rules, defaults: d });

// ---------------------------------------------------------------- address book / flows

const ipv4s = (x: Server) => x.addresses.filter((a) => a.family === 'ipv4').map((a) => a.address);
const groupOf = (x: Server) => decorateP9(x).groupId;
function groupLabel(id: string): string | null {
  for (const x of ctx.servers()) {
    const d = decorateP9(x);
    if (d.groupId === id) return d.groupName;
  }
  return KNOWN_GROUPS[id] ?? null;
}
function addressBook(): FirewallAddressBook {
  const servers: Record<string, string[]> = {};
  const groups: Record<string, string[]> = {};
  for (const x of ctx.servers()) {
    servers[x.id] = ipv4s(x);
    const g = groupOf(x);
    if (g) (groups[g] ??= []).push(...ipv4s(x));
  }
  return { center: [CENTER_SRC], servers, groups };
}
const resolve = (rules: FirewallRule[]) => resolveFirewallRules(rules, addressBook()).rules;

function flowsFor(x: Server) {
  const priv = x.addresses.find((a) => a.scope === 'private' && a.family === 'ipv4')?.address;
  const pub = x.addresses.find((a) => a.scope === 'public' && a.family === 'ipv4')?.address;
  const ssh = [
    ...(priv ? [{ host: priv, port: 22, path: 'private' }] : []),
    ...(pub && x.connectionPolicy !== 'private_only'
      ? [{ host: pub, port: 22, path: 'public' }]
      : []),
  ];
  return buildProtectedFlows({
    gatewayEndpoints: [{ host: CENTER_HOST, port: 4443, path: 'public' }],
    centerDestCidrs: null,
    sshEndpoints: ssh,
    centerSourceCidrs: [CENTER_SRC],
    hasWeb: x.capabilities.includes('nginx'),
  });
}

// ---------------------------------------------------------------- fixtures

const R = (
  id: string,
  direction: FirewallRule['direction'],
  action: FirewallRule['action'],
  protocol: FirewallRule['protocol'],
  ports: string | undefined,
  addrs: FirewallAddress[] | undefined,
  comment?: string,
): FirewallRule => ({
  id,
  direction,
  action,
  protocol,
  ...(ports ? { ports } : {}),
  ...(addrs ? (direction === 'in' ? { sources: addrs } : { destinations: addrs }) : {}),
  ...(comment ? { comment } : {}),
});
const ANY: FirewallAddress[] = [{ kind: 'any' }];
const CENTER: FirewallAddress[] = [{ kind: 'center' }];
const cidr = (value: string): FirewallAddress[] => [{ kind: 'cidr', value }];

const PROD_WEB_V1 = [
  R('ssh-center', 'in', 'allow', 'tcp', '22', CENTER, 'SSH from the Center'),
  R('web', 'in', 'allow', 'tcp', '80,443', ANY, 'public web'),
  R('ssh-deny', 'in', 'deny', 'tcp', '22', ANY, 'no other SSH'),
];
const PROD_WEB_V2 = [
  PROD_WEB_V1[0]!,
  PROD_WEB_V1[1]!,
  R('metrics', 'in', 'allow', 'tcp', '9100', cidr('10.104.0.0/20'), 'node exporter from VPC'),
  PROD_WEB_V1[2]!,
];
const PROD_WEB_V3 = [
  ...PROD_WEB_V2.slice(0, 3),
  R('redis-any', 'in', 'allow', 'tcp', '6379', ANY, 'cache for the edge'),
  PROD_WEB_V2[3]!,
];
const UAT_V1 = [
  R('ssh-center', 'in', 'allow', 'tcp', '22', CENTER, 'SSH from the Center'),
  R('ssh-office', 'in', 'allow', 'tcp', '22', cidr('198.51.100.0/24'), 'office VPN'),
  R('ssh-deny', 'in', 'deny', 'tcp', '22', ANY),
];
const UAT_V2 = [R('ssh-office', 'in', 'allow', 'tcp', '22', cidr('198.51.100.0/24'), 'office VPN')];
const DB_V1 = [
  R('ssh-center', 'in', 'allow', 'tcp', '22', CENTER),
  R(
    'pg-storefront',
    'in',
    'allow',
    'tcp',
    '5432',
    [{ kind: 'group', groupId: G_STOREFRONT }],
    'Postgres from storefront',
  ),
  R('pg-deny', 'in', 'deny', 'tcp', '5432', ANY),
];
const DB_V2 = [
  DB_V1[0]!,
  DB_V1[1]!,
  R('pg-replica', 'in', 'allow', 'tcp', '5432', cidr('10.104.0.31/32'), 'replica'),
  DB_V1[2]!,
];
const DEV_V1 = [
  R('ssh-center', 'in', 'allow', 'tcp', '22', CENTER),
  R('web-dev', 'in', 'allow', 'tcp', '80,443,3000-3010', ANY, 'dev servers'),
];
const DO_V1 = [
  R('ssh-center', 'in', 'allow', 'tcp', '22', CENTER),
  R('web', 'in', 'allow', 'tcp', '80,443', ANY),
  R('egress-all', 'out', 'allow', 'any', undefined, ANY),
];

function seed() {
  const sa = userByName('Super Admin')!;
  const adm = userByName('Ops Admin')!;
  const S = (n: string) => byName(n)!;
  const backends: BackendRec[] = [];
  const detection: Record<string, FirewallDetection> = {};
  const host = (name: string, kind: 'nftables' | 'ufw' | null) => {
    const x = S(name);
    detection[x.id] = {
      nftables: { available: kind !== null, version: kind ? '1.0.9' : null },
      ufw: {
        available: kind === 'ufw',
        active: kind === 'ufw',
        version: kind === 'ufw' ? '0.36.2' : null,
      },
      iptablesMode: kind ? 'nft' : null,
    };
    if (!kind) return;
    backends.push({
      id: `fwb-${name}`,
      kind,
      serverId: x.id,
      providerIntegrationId: null,
      externalId: null,
      name: kind === 'nftables' ? 'inet ppanel' : 'ufw (ppanel: tagged)',
      capabilities: FIREWALL_BACKEND_CAPABILITIES[kind],
      status: 'ok',
      detectedAt: ago(3600 * 5),
    });
  };
  host('app-prod-01', 'nftables');
  host('app-prod-02', 'nftables');
  host('web-legacy-02', 'ufw');
  host('db-prod-01', 'nftables');
  host('worker-uat-01', 'nftables');
  host('app-uat-01', 'ufw');
  host('dev-01', 'nftables');
  host('dev-sandbox-02', null);
  for (const [n, ext] of [
    ['fw-prod-edge', 'f3c1a9e2-7d10-4a51-9d2f-0b1d5a6e9001'],
    ['fw-legacy-default', 'f3c1a9e2-7d10-4a51-9d2f-0b1d5a6e9002'],
  ] as const)
    backends.push({
      id: `fwb-${n}`,
      kind: 'do_cloud',
      serverId: null,
      providerIntegrationId: DO_INTEGRATION,
      externalId: ext,
      name: n,
      capabilities: FIREWALL_BACKEND_CAPABILITIES.do_cloud,
      status: 'ok',
      detectedAt: ago(7200),
    });

  const dockerExt: FirewallExternalRules = {
    nftables: [
      {
        family: 'ip',
        table: 'filter',
        chains: [
          { name: 'DOCKER', hook: null, policy: null, ruleCount: 4 },
          { name: 'FORWARD', hook: 'forward', policy: 'drop', ruleCount: 9 },
        ],
      },
      {
        family: 'ip',
        table: 'nat',
        chains: [{ name: 'DOCKER', hook: null, policy: null, ruleCount: 3 }],
      },
    ],
    ufw: [],
    iptablesSaveSha256: sha('docker-iptables'),
  };
  const ufwExt: FirewallExternalRules = {
    nftables: [
      {
        family: 'ip',
        table: 'filter',
        chains: [{ name: 'ufw-user-input', hook: null, policy: null, ruleCount: 2 }],
      },
    ],
    ufw: [
      {
        number: 1,
        rule: '22/tcp ALLOW IN Anywhere',
        normalized: R('ufw-1', 'in', 'allow', 'tcp', '22', ANY),
      },
      { number: 2, rule: '8080 ALLOW IN 10.130.0.0/16 # legacy admin', normalized: null },
    ],
    iptablesSaveSha256: sha('ufw-iptables'),
  };
  const f2bExt: FirewallExternalRules = {
    nftables: [
      {
        family: 'inet',
        table: 'f2b-table',
        chains: [{ name: 'f2b-chain', hook: 'input', policy: 'accept', ruleCount: 1 }],
      },
    ],
    ufw: [],
    iptablesSaveSha256: sha('f2b'),
  };
  // the address book needs `st` only through ctx, so resolve with a temporary state-free book
  const observations: ObsRec[] = [];
  const obs = (
    name: string,
    rules: FirewallRule[],
    external: FirewallExternalRules,
    extra: Partial<ObsRec> = {},
  ) => {
    const b = backends.find((x) => x.serverId === S(name).id)!;
    const resolved = resolve(rules);
    observations.push({
      backendId: b.id,
      serverId: S(name).id,
      inspectedAt: ago(600),
      ppanelRules: resolved,
      ppanelDefaults: ACCEPT,
      external,
      externalChanges: { added: [], removed: [] },
      drift: false,
      driftReviewedAt: null,
      driftReviewedBy: null,
      lastAppliedSha256: rules.length ? rulesSha(resolved, ACCEPT) : null,
      inspectUntil: null,
      ...extra,
    });
  };
  obs('app-prod-01', PROD_WEB_V1, dockerExt);
  obs('app-prod-02', PROD_WEB_V1, dockerExt);
  obs('web-legacy-02', PROD_WEB_V1, ufwExt, {
    externalChanges: { added: ['ufw: 8080 ALLOW IN 10.130.0.0/16 # legacy admin'], removed: [] },
  });
  obs(
    'db-prod-01',
    [
      DB_V1[0]!,
      DB_V1[1]!,
      R('manual-hotfix', 'in', 'allow', 'tcp', '5432', cidr('10.0.0.0/8')),
      DB_V1[2]!,
    ],
    f2bExt,
    {
      drift: true,
      lastAppliedSha256: rulesSha(resolve(DB_V1), ACCEPT),
      inspectedAt: ago(900),
    },
  );
  obs('worker-uat-01', [], dockerExt);
  obs('app-uat-01', UAT_V1, ufwExt);
  obs('dev-01', DEV_V1, dockerExt);

  const pol = (
    id: string,
    name: string,
    description: string,
    kind: 'host' | 'cloud',
    age: number,
  ): PolicyRec => ({
    id,
    name,
    description,
    targetKind: kind,
    createdBy: sa.id,
    createdAt: ago(age),
    archivedAt: null,
  });
  const policies: PolicyRec[] = [
    pol(
      'fwp-prod-web',
      'prod-web',
      'Storefront web tier: SSH only from the Center, public web',
      'host',
      86400 * 30,
    ),
    pol(
      'fwp-uat-ssh',
      'uat-ssh-lockdown',
      'UAT SSH limited to the Center and the office VPN',
      'host',
      86400 * 20,
    ),
    pol('fwp-db', 'db-private', 'Postgres reachable from storefront only', 'host', 86400 * 25),
    pol('fwp-dev', 'dev-baseline', 'Development box: web + dev ports', 'host', 86400 * 10),
    pol(
      'fwp-do-edge',
      'do-edge',
      'DigitalOcean edge firewall for the storefront droplets',
      'cloud',
      86400 * 8,
    ),
  ];
  const versions: VersionRec[] = [];
  const ver = (
    policyId: string,
    version: number,
    rules: FirewallRule[],
    note: string,
    age: number,
    defaults = ACCEPT,
    by = sa.id,
  ) =>
    versions.push({
      id: `${policyId}-v${version}`,
      policyId,
      version,
      rules,
      defaults,
      sha256: sha({ rules, defaults }),
      note,
      createdBy: by,
      createdAt: ago(age),
    });
  ver('fwp-prod-web', 1, PROD_WEB_V1, 'initial', 86400 * 30);
  ver('fwp-prod-web', 2, PROD_WEB_V2, 'node exporter from the VPC', 86400 * 2);
  ver('fwp-prod-web', 3, PROD_WEB_V3, 'redis for the edge cache', 3600 * 5, ACCEPT, adm.id);
  ver('fwp-uat-ssh', 1, UAT_V1, 'initial', 86400 * 20);
  ver(
    'fwp-uat-ssh',
    2,
    UAT_V2,
    'office VPN only, default drop',
    3600 * 8,
    { inbound: 'drop', outbound: 'accept' },
    adm.id,
  );
  ver('fwp-db', 1, DB_V1, 'initial', 86400 * 25);
  ver('fwp-db', 2, DB_V2, 'replica access', 86400);
  ver('fwp-dev', 1, DEV_V1, 'initial', 86400 * 10);
  ver('fwp-do-edge', 1, DO_V1, 'initial', 86400 * 8);

  const asg = (
    id: string,
    policyId: string,
    scopeType: FirewallScopeType,
    scopeId: string,
    age: number,
  ): AssignRec => ({
    id,
    policyId,
    scopeType,
    scopeId,
    priority: 100,
    createdBy: sa.id,
    createdAt: ago(age),
  });
  const assignments: AssignRec[] = [
    asg('fwa-1', 'fwp-prod-web', 'group', G_STOREFRONT, 86400 * 30),
    asg('fwa-2', 'fwp-uat-ssh', 'environment', 'uat', 86400 * 20),
    asg('fwa-3', 'fwp-db', 'group', G_DATA, 86400 * 25),
    asg('fwa-4', 'fwp-dev', 'server', S('dev-01').id, 86400 * 10),
    asg('fwa-5', 'fwp-do-edge', 'cloud_firewall', 'fwb-fw-prod-edge', 86400 * 8),
  ];

  const okVer = (name: string, at: string): FirewallVerification => ({
    probeOk: true,
    heartbeatAfterApply: true,
    sshTcp: [
      {
        host: S(name).addresses.find((a) => a.scope === 'private')?.address ?? '?',
        port: 22,
        ok: true,
      },
    ],
    checkedAt: at,
    outcome: 'committed',
  });
  const tgt = (
    rolloutId: string,
    name: string,
    stage: 'canary' | 'batch',
    position: number,
    status: FirewallTargetStatus,
    rules: FirewallRule[],
    age: number,
    extra: Partial<TargetRec> = {},
  ): TargetRec => {
    const b = backends.find((x) => x.serverId === S(name).id)!;
    const resolved = resolve(rules);
    const committed = status === 'committed';
    return {
      id: `${rolloutId}-t${position}`,
      rolloutId,
      backendId: b.id,
      backendKind: b.kind,
      serverId: S(name).id,
      stage,
      position,
      status,
      applyId: status === 'pending' ? null : `apl-${rolloutId}-${position}`,
      previousSha256: status === 'pending' ? null : sha(`${name}-prev`),
      appliedSha256: committed ? rulesSha(resolved, ACCEPT) : null,
      deadline: null,
      verification: committed ? okVer(name, ago(age)) : null,
      errorCode: null,
      error: null,
      updatedAt: ago(age),
      until: null,
      failOnce: false,
      rules: resolved,
      defaults: ACCEPT,
      previousRules: [],
      previousDefaults: ACCEPT,
      ...extra,
    };
  };
  const ro = (
    id: string,
    policyId: string,
    version: number,
    status: RolloutRec['status'],
    by: string,
    age: number,
    targets: TargetRec[],
    extra: Partial<RolloutRec> = {},
  ): RolloutRec => ({
    id,
    policyId,
    versionId: `${policyId}-v${version}`,
    version,
    status,
    planHash: sha(`${id}-plan`),
    risk: 'low',
    requiredAcknowledgements: [],
    approvalRequired: targets.some((t) => srvOf(t.serverId)?.environment === 'production'),
    approvedBy: null,
    approvedAt: null,
    batchSize: 5,
    rollbackAfterSec: 120,
    acknowledgedRisks: [],
    createdBy: by,
    createdAt: ago(age),
    startedAt: status === 'awaiting_approval' ? null : ago(age - 60),
    finishedAt: ['completed', 'partially_applied'].includes(status) ? ago(age - 300) : null,
    plan: targets.map((t) => ({
      backendId: t.backendId,
      serverId: t.serverId,
      preflight: { risk: 'low', blocking: false, findings: [] },
      effectiveSha256: rulesSha(t.rules, t.defaults),
    })),
    targets,
    ...extra,
  });
  const rollouts: RolloutRec[] = [
    ro(
      'fwr-hist-web',
      'fwp-prod-web',
      1,
      'completed',
      sa.id,
      86400 * 6,
      [
        tgt('fwr-hist-web', 'app-prod-01', 'canary', 0, 'committed', PROD_WEB_V1, 86400 * 6),
        tgt('fwr-hist-web', 'app-prod-02', 'batch', 1, 'committed', PROD_WEB_V1, 86400 * 6),
        tgt('fwr-hist-web', 'web-legacy-02', 'batch', 2, 'committed', PROD_WEB_V1, 86400 * 6),
      ],
      { approvedBy: adm.id, approvedAt: ago(86400 * 6 + 600) },
    ),
    ro(
      'fwr-hist-db',
      'fwp-db',
      1,
      'completed',
      sa.id,
      86400 * 9,
      [tgt('fwr-hist-db', 'db-prod-01', 'canary', 0, 'committed', DB_V1, 86400 * 9)],
      { approvedBy: adm.id, approvedAt: ago(86400 * 9 + 600) },
    ),
    ro('fwr-hist-dev', 'fwp-dev', 1, 'completed', sa.id, 86400 * 4, [
      tgt('fwr-hist-dev', 'dev-01', 'canary', 0, 'committed', DEV_V1, 86400 * 4),
    ]),
    ro('fwr-uat-partial', 'fwp-uat-ssh', 1, 'partially_applied', adm.id, 3600 * 3, [
      tgt('fwr-uat-partial', 'app-uat-01', 'canary', 0, 'committed', UAT_V1, 3600 * 3),
      tgt('fwr-uat-partial', 'worker-uat-01', 'batch', 1, 'rolled_back', UAT_V1, 3600 * 3 - 200, {
        verification: {
          probeOk: false,
          heartbeatAfterApply: null,
          sshTcp: [],
          checkedAt: ago(3600 * 3 - 200),
          outcome: 'rolled_back',
        },
        errorCode: 'POST_PROBE_FAILED',
        error: 'Post-apply probe to the Center failed; the agent restored the previous ruleset.',
        appliedSha256: null,
      }),
    ]),
    ro('fwr-web-v2', 'fwp-prod-web', 2, 'awaiting_approval', sa.id, 3600 * 2, [
      tgt('fwr-web-v2', 'app-prod-01', 'canary', 0, 'pending', PROD_WEB_V2, 3600 * 2),
      tgt('fwr-web-v2', 'app-prod-02', 'batch', 1, 'pending', PROD_WEB_V2, 3600 * 2),
      tgt('fwr-web-v2', 'web-legacy-02', 'batch', 2, 'pending', PROD_WEB_V2, 3600 * 2),
    ]),
  ];

  const cloud: CloudRec[] = [
    {
      backendId: 'fwb-fw-prod-edge',
      firewallId: 'f3c1a9e2-7d10-4a51-9d2f-0b1d5a6e9001',
      name: 'fw-prod-edge',
      integrationId: DO_INTEGRATION,
      integrationName: 'do-main',
      rules: resolve(DO_V1),
      droplets: ['app-prod-01', 'app-prod-02'],
      tags: ['storefront'],
    },
    {
      backendId: 'fwb-fw-legacy-default',
      firewallId: 'f3c1a9e2-7d10-4a51-9d2f-0b1d5a6e9002',
      name: 'fw-legacy-default',
      integrationId: DO_INTEGRATION,
      integrationName: 'do-main',
      rules: resolve([
        R('do-in-1', 'in', 'allow', 'tcp', '22', ANY),
        R('do-out-1', 'out', 'allow', 'any', undefined, ANY),
      ]),
      droplets: ['web-legacy-02'],
      tags: [],
    },
  ];

  st = {
    backends,
    detection,
    observations,
    policies,
    versions,
    assignments,
    rollouts,
    cloud,
    cloudWrite: { [DO_INTEGRATION]: false },
  };
}

function s(): P11State {
  if (!st) {
    const raw = storage()?.getItem(KEY);
    if (raw)
      try {
        st = JSON.parse(raw) as P11State;
      } catch {
        st = null;
      }
    if (!st) {
      seed();
      save();
    }
  }
  tick();
  return st!;
}

// ---------------------------------------------------------------- planning

const obsOf = (backendId: string | null | undefined) =>
  backendId ? st!.observations.find((o) => o.backendId === backendId) : undefined;
const backendOfServer = (serverId: string) =>
  st!.backends.find((b) => b.serverId === serverId && b.kind !== 'do_cloud');
const latest = (policyId: string) =>
  st!.versions.filter((v) => v.policyId === policyId).sort((a, b) => b.version - a.version)[0];
const policyName = (id: string) => st!.policies.find((p) => p.id === id)?.name ?? null;

function scopeLabel(a: Pick<AssignRec, 'scopeType' | 'scopeId'>): string | null {
  if (a.scopeType === 'environment') return a.scopeId;
  if (a.scopeType === 'group') return groupLabel(a.scopeId);
  if (a.scopeType === 'server') return srvOf(a.scopeId)?.name ?? null;
  return st!.backends.find((b) => b.id === a.scopeId)?.name ?? null;
}
const reaches = (a: AssignRec, x: Server) =>
  (a.scopeType === 'server' && a.scopeId === x.id) ||
  (a.scopeType === 'group' && a.scopeId === groupOf(x)) ||
  (a.scopeType === 'environment' && a.scopeId === x.environment);

function layersFor(
  x: Server,
  override?: { policyId: string; versionId: string },
): FirewallPolicyLayer[] {
  const out: FirewallPolicyLayer[] = [];
  for (const a of st!.assignments) {
    if (!reaches(a, x)) continue;
    const p = st!.policies.find((y) => y.id === a.policyId);
    if (!p || p.archivedAt || p.targetKind !== 'host') continue;
    const v =
      override && override.policyId === p.id
        ? st!.versions.find((y) => y.id === override.versionId)
        : latest(p.id);
    if (!v) continue;
    out.push({
      policyId: p.id,
      policyName: p.name,
      versionId: v.id,
      version: v.version,
      scopeType: a.scopeType,
      scopeId: a.scopeId,
      priority: a.priority,
      rules: v.rules,
      defaults: v.defaults,
    });
  }
  return out;
}

function hostPlan(x: Server, override?: { policyId: string; versionId: string }) {
  const b = backendOfServer(x.id) ?? null;
  const o = obsOf(b?.id);
  const eff = mergeEffectiveRules(layersFor(x, override), { backend: b?.kind ?? null });
  const resolvedRules = resolve(eff.rules.filter((r) => r.origin === 'policy').map((r) => r.rule));
  const protectedFlows = flowsFor(x);
  const preflight = evaluateFirewallPlan({
    effectiveRules: eff.rules,
    defaults: eff.defaults,
    backend: b?.kind ?? null,
    capabilities: b?.capabilities ?? null,
    protectedFlows,
    context: {
      addressBook: addressBook(),
      drift: !!o?.drift,
      driftReviewed: !!o?.driftReviewedAt,
      backendStatus: b?.status ?? null,
      observedRules: o?.ppanelRules ?? null,
      observedDefaults: o?.ppanelDefaults ?? null,
    },
  });
  return { b, o, eff, resolvedRules, protectedFlows, preflight };
}

function hostTarget(x: Server, policyId: string, versionId: string): FirewallPlanTarget {
  const p = hostPlan(x, { policyId, versionId });
  return {
    backendId: p.b?.id ?? null,
    backendKind: p.b?.kind ?? null,
    serverId: x.id,
    serverName: x.name,
    environment: x.environment,
    cloudFirewallName: null,
    effectiveRules: p.eff.rules,
    resolvedRules: p.resolvedRules,
    defaults: p.eff.defaults,
    effectiveSha256: rulesSha(p.resolvedRules, p.eff.defaults),
    observedSha256: p.o ? rulesSha(p.o.ppanelRules, p.o.ppanelDefaults) : null,
    diff: p.o ? diffFirewallRules(p.o.ppanelRules, p.resolvedRules) : null,
    protectedFlows: p.protectedFlows,
    preflight: p.preflight,
  };
}

function cloudTarget(c: CloudRec, versionId: string): FirewallPlanTarget {
  const v = st!.versions.find((y) => y.id === versionId)!;
  const b = st!.backends.find((y) => y.id === c.backendId)!;
  const eff = mergeEffectiveRules(
    [
      {
        policyId: v.policyId,
        policyName: policyName(v.policyId),
        versionId: v.id,
        version: v.version,
        scopeType: 'cloud_firewall',
        scopeId: c.backendId,
        priority: 100,
        rules: v.rules,
        defaults: v.defaults,
      },
    ],
    { backend: 'do_cloud' },
  );
  const resolvedRules = resolve(v.rules);
  const servers = c.droplets.map((n) => byName(n)).filter((x): x is Server => !!x);
  const protectedFlows = servers.flatMap(flowsFor).filter((f) => f.kind !== 'web');
  const preflight = evaluateFirewallPlan({
    effectiveRules: eff.rules,
    defaults: eff.defaults,
    backend: 'do_cloud',
    capabilities: b.capabilities,
    protectedFlows,
    context: {
      addressBook: addressBook(),
      backendStatus: b.status,
      observedRules: c.rules,
      observedDefaults: ACCEPT,
    },
  });
  return {
    backendId: b.id,
    backendKind: 'do_cloud',
    serverId: null,
    serverName: null,
    environment: null,
    cloudFirewallName: c.name,
    effectiveRules: eff.rules,
    resolvedRules,
    defaults: eff.defaults,
    effectiveSha256: rulesSha(resolvedRules, eff.defaults),
    observedSha256: rulesSha(c.rules, ACCEPT),
    diff: diffFirewallRules(c.rules, resolvedRules),
    protectedFlows,
    preflight,
  };
}

function planTargets(
  policyId: string,
  versionId: string,
  serverIds?: string[],
): FirewallPlanTarget[] {
  const p = st!.policies.find((y) => y.id === policyId)!;
  const as = st!.assignments.filter((a) => a.policyId === policyId);
  if (p.targetKind === 'cloud')
    return as
      .map((a) => st!.cloud.find((c) => c.backendId === a.scopeId))
      .filter((c): c is CloudRec => !!c)
      .map((c) => cloudTarget(c, versionId));
  return ctx
    .servers()
    .filter((x) => x.status !== 'revoked' && as.some((a) => reaches(a, x)))
    .filter((x) => !serverIds?.length || serverIds.includes(x.id))
    .map((x) => hostTarget(x, policyId, versionId));
}

const maxRisk = (list: FirewallPreflightResult[]): FirewallRisk =>
  list.reduce<FirewallRisk>(
    (m, p) => (RISK_ORDER.indexOf(p.risk) > RISK_ORDER.indexOf(m) ? p.risk : m),
    'low',
  );

// ---------------------------------------------------------------- rollout worker (lazy)

function ordered(r: RolloutRec) {
  return [...r.targets].sort(
    (a, b) =>
      (a.stage === 'canary' ? 0 : 1) - (b.stage === 'canary' ? 0 : 1) || a.position - b.position,
  );
}

function applyTo(
  t: TargetRec,
  rules: ResolvedFirewallRule[],
  defaults: FirewallDefaults,
  at: number,
) {
  const o = obsOf(t.backendId);
  if (o) {
    o.ppanelRules = rules;
    o.ppanelDefaults = defaults;
    o.drift = false;
    o.driftReviewedAt = null;
    o.driftReviewedBy = null;
    o.lastAppliedSha256 = rulesSha(rules, defaults);
    o.inspectedAt = iso(at);
    return;
  }
  const c = st!.cloud.find((x) => x.backendId === t.backendId);
  if (c) c.rules = rules;
}

function verificationFor(t: TargetRec, at: number, ok: boolean | null): FirewallVerification {
  const x = srvOf(t.serverId);
  const host = x?.addresses.find((a) => a.scope === 'private')?.address ?? '?';
  return {
    probeOk: true,
    heartbeatAfterApply: ok,
    sshTcp: ok === null ? [] : [{ host, port: 22, ok }],
    checkedAt: iso(at),
    outcome: ok ? 'committed' : null,
  };
}

function tick() {
  if (!st) return;
  const now = Date.now();
  let dirty = false;
  for (const o of st.observations)
    if (o.inspectUntil && o.inspectUntil <= now) {
      o.inspectUntil = null;
      o.inspectedAt = iso(now);
      dirty = true;
    }
  for (const r of st.rollouts) {
    if (r.status === 'running') {
      for (let guard = 0; guard < 50; guard++) {
        const list = ordered(r);
        const active = list.find((t) => t.status === 'applying' || t.status === 'verifying');
        if (active) {
          if (!active.until || active.until > now) break;
          const at = active.until;
          dirty = true;
          if (active.status === 'applying') {
            if (active.failOnce) {
              active.failOnce = false;
              active.status = 'rolled_back';
              active.errorCode = 'POST_PROBE_FAILED';
              active.error =
                'Post-apply probe to the Center failed; the agent restored the previous ruleset.';
              active.verification = {
                probeOk: false,
                heartbeatAfterApply: null,
                sshTcp: [],
                checkedAt: iso(at),
                outcome: 'rolled_back',
              };
              active.until = null;
            } else {
              active.status = 'verifying';
              active.deadline = iso(at + r.rollbackAfterSec * 1000);
              active.verification = verificationFor(active, at, null);
              active.until = at + VERIFY_MS;
            }
          } else {
            active.status = 'committed';
            active.verification = verificationFor(active, at, true);
            active.appliedSha256 = rulesSha(active.rules, active.defaults);
            active.deadline = null;
            active.until = null;
            applyTo(active, active.rules, active.defaults, at);
          }
          active.updatedAt = iso(at);
          continue;
        }
        const bad = list.some((t) => t.status === 'failed' || t.status === 'rolled_back');
        const committed = list.filter((t) => t.status === 'committed').length;
        if (bad) {
          r.status = committed > 0 ? 'partially_applied' : 'failed';
          r.finishedAt = iso(now);
          dirty = true;
          break;
        }
        const next = list.find((t) => t.status === 'pending');
        if (!next) {
          r.status =
            committed === list.length
              ? 'completed'
              : list.some((t) => t.status === 'skipped')
                ? 'cancelled'
                : 'partially_applied';
          r.finishedAt = iso(now);
          dirty = true;
          break;
        }
        const o = obsOf(next.backendId);
        const c = st.cloud.find((x) => x.backendId === next.backendId);
        next.status = 'applying';
        next.applyId = `apl-${ctx.rid().slice(0, 8)}`;
        next.previousRules = o ? o.ppanelRules : (c?.rules ?? null);
        next.previousDefaults = o ? o.ppanelDefaults : ACCEPT;
        next.previousSha256 = next.previousRules
          ? rulesSha(next.previousRules, next.previousDefaults)
          : null;
        next.errorCode = null;
        next.error = null;
        next.verification = null;
        next.until = now + APPLY_MS;
        next.updatedAt = iso(now);
        dirty = true;
        break;
      }
    } else if (r.status === 'restoring') {
      const list = ordered(r);
      const active = list.find((t) => t.status === 'restoring');
      if (active && active.until && active.until <= now) {
        active.status = 'restored';
        active.until = null;
        active.updatedAt = iso(now);
        applyTo(active, active.previousRules ?? [], active.previousDefaults ?? ACCEPT, now);
        dirty = true;
        const more = list.find((t) => t.status === 'restoring');
        if (more) more.until = now + RESTORE_MS;
      }
      if (!list.some((t) => t.status === 'restoring')) {
        r.status = 'restored';
        r.finishedAt = iso(now);
        dirty = true;
      }
    }
  }
  if (dirty) save();
}

// ---------------------------------------------------------------- views

function backendView(b: BackendRec): FirewallBackendView {
  return { ...b, serverName: srvOf(b.serverId)?.name ?? null };
}

function targetView(t: TargetRec): FirewallRolloutTargetView {
  const {
    until: _u,
    failOnce: _f,
    rules: _r,
    defaults: _d,
    previousRules: _p,
    previousDefaults: _pd,
    ...rest
  } = t;
  const x = srvOf(t.serverId);
  return {
    ...rest,
    serverName: x?.name ?? st!.backends.find((b) => b.id === t.backendId)?.name ?? null,
    environment: (x?.environment ?? null) as Environment | null,
  };
}

function lastTargetFor(backendId: string | null | undefined): FirewallRolloutTargetView | null {
  if (!backendId) return null;
  const all = st!.rollouts
    .flatMap((r) => r.targets)
    .filter((t) => t.backendId === backendId && t.status !== 'pending' && t.status !== 'skipped')
    .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  return all[0] ? targetView(all[0]) : null;
}

function serverView(x: Server): ServerFirewallView {
  const p = hostPlan(x);
  const o = p.o;
  return {
    serverId: x.id,
    serverName: x.name,
    environment: x.environment,
    detection: st!.detection[x.id] ?? null,
    backend: p.b ? backendView(p.b) : null,
    observation: o
      ? {
          id: `obs-${o.backendId}`,
          backendId: o.backendId,
          serverId: o.serverId,
          inspectedAt: o.inspectedAt,
          ppanelPresent: o.ppanelRules.length > 0,
          ppanelSha256: rulesSha(o.ppanelRules, o.ppanelDefaults),
          ppanelRules: o.ppanelRules,
          ppanelDefaults: o.ppanelDefaults,
          external: o.external,
          externalChanges: o.externalChanges,
          rawSha256: sha(o.external),
          drift: o.drift,
          driftReviewedAt: o.driftReviewedAt,
          driftReviewedBy: o.driftReviewedBy,
          driftReviewedByLabel: userLabel(o.driftReviewedBy),
        }
      : null,
    desired: {
      rules: p.eff.rules,
      resolvedRules: p.resolvedRules,
      defaults: p.eff.defaults,
      layers: p.eff.layers.map((l) => ({
        policyId: l.policyId,
        policyName: l.policyName ?? null,
        versionId: l.versionId,
        version: l.version,
        scopeType: l.scopeType,
        scopeId: l.scopeId,
        priority: l.priority,
      })),
    },
    diff: o ? diffFirewallRules(o.ppanelRules, p.resolvedRules) : null,
    drift: {
      drift: !!o?.drift,
      reviewed: !!o?.driftReviewedAt,
      lastAppliedSha256: o?.lastAppliedSha256 ?? null,
    },
    lastRolloutTarget: lastTargetFor(p.b?.id),
  };
}

function policyView(p: PolicyRec): FirewallPolicyView {
  const v = latest(p.id);
  return {
    ...p,
    createdByLabel: userLabel(p.createdBy),
    latestVersion: v?.version ?? null,
    latestVersionId: v?.id ?? null,
    assignmentCount: st!.assignments.filter((a) => a.policyId === p.id).length,
  };
}
const versionView = (v: VersionRec): FirewallPolicyVersionView => ({
  ...v,
  createdByLabel: userLabel(v.createdBy),
});
const assignmentView = (a: AssignRec): FirewallAssignmentView => ({
  ...a,
  policyName: policyName(a.policyId),
  scopeLabel: scopeLabel(a),
  createdByLabel: userLabel(a.createdBy),
});
function policyDetail(p: PolicyRec): FirewallPolicyDetail {
  return {
    ...policyView(p),
    versions: st!.versions
      .filter((v) => v.policyId === p.id)
      .sort((a, b) => b.version - a.version)
      .map(({ rules, ...v }) => ({
        ...v,
        createdByLabel: userLabel(v.createdBy),
        ruleCount: rules.length,
      })),
    assignments: st!.assignments.filter((a) => a.policyId === p.id).map(assignmentView),
  };
}

const targetServers = (r: RolloutRec) =>
  r.targets.map((t) => srvOf(t.serverId)).filter((x): x is Server => !!x);
const isProd = (r: RolloutRec) =>
  r.approvalRequired || targetServers(r).some((x) => x.environment === 'production');
const canAll = (u: { id: string }, perm: Parameters<P3Ctx['hasPermFor']>[1], r: RolloutRec) => {
  const xs = targetServers(r);
  return xs.length ? xs.every((x) => can(u, perm, x)) : can(u, perm);
};

function allowed(r: RolloutRec, u: { id: string }): FirewallRolloutAction[] {
  const out: FirewallRolloutAction[] = [];
  const n = (st_: FirewallTargetStatus) => r.targets.filter((t) => t.status === st_).length;
  const stopped = ['paused', 'partially_applied', 'failed'].includes(r.status);
  if (r.status === 'awaiting_approval' && r.createdBy !== u.id && canAll(u, 'approvals.decide', r))
    out.push('approve');
  if (canAll(u, 'policies.manage', r)) {
    if (r.status === 'ready') out.push('start');
    if (stopped && n('pending') > 0) out.push('resume');
    if (stopped && n('failed') + n('rolled_back') > 0) out.push('retry');
    if (n('committed') > 0 && !['running', 'restoring', 'restored'].includes(r.status))
      out.push('restore');
    if (['awaiting_approval', 'ready', 'running', 'paused'].includes(r.status)) out.push('cancel');
  }
  return out;
}

function rolloutView(r: RolloutRec, u: { id: string }): FirewallRolloutView {
  const counts = {
    pending: 0,
    applying: 0,
    verifying: 0,
    committed: 0,
    rolled_back: 0,
    failed: 0,
    skipped: 0,
    restoring: 0,
    restored: 0,
    total: r.targets.length,
  };
  for (const t of r.targets) counts[t.status]++;
  const { plan: _p, targets: _t, ...rest } = r;
  return {
    ...rest,
    policyName: policyName(r.policyId),
    approvedByLabel: userLabel(r.approvedBy),
    createdByLabel: userLabel(r.createdBy),
    canaryTargetIds: r.targets.filter((t) => t.stage === 'canary').map((t) => t.id),
    counts,
    allowedActions: allowed(r, u),
  };
}
function rolloutDetail(r: RolloutRec, u: { id: string }): FirewallRolloutDetail {
  return { ...rolloutView(r, u), targets: ordered(r).map(targetView), plan: r.plan };
}

function cloudView(c: CloudRec): CloudFirewallView {
  const servers = c.droplets
    .map((n) => byName(n))
    .filter((x): x is Server => !!x)
    .map((x) => ({ serverId: x.id, serverName: x.name, dropletId: x.provider?.dropletId ?? '?' }));
  return {
    backendId: c.backendId,
    integrationId: c.integrationId,
    integrationName: c.integrationName,
    firewallId: c.firewallId,
    name: c.name,
    status: 'succeeded',
    inboundRuleCount: c.rules.filter((r) => r.direction === 'in').length,
    outboundRuleCount: c.rules.filter((r) => r.direction === 'out').length,
    dropletIds: servers.map((x) => x.dropletId),
    tags: c.tags,
    servers,
    firewallWrite: !!st!.cloudWrite[c.integrationId],
    managed: st!.assignments.some(
      (a) => a.scopeType === 'cloud_firewall' && a.scopeId === c.backendId,
    ),
  };
}

// ---------------------------------------------------------------- routes

function findPolicy(id: string) {
  const p = s().policies.find((x) => x.id === id);
  if (!p) throw err(404, 'NOT_FOUND', 'Policy not found');
  return p;
}
function findRollout(id: string) {
  const r = s().rollouts.find((x) => x.id === id);
  if (!r) throw err(404, 'NOT_FOUND', 'Rollout not found');
  return r;
}
function findServer(id: string) {
  const x = srvOf(id);
  if (!x) throw err(404, 'NOT_FOUND', 'Server not found');
  return x;
}
function stepUp(
  req: Request,
  u: { id: string; displayName: string },
  action: string,
  requestId: string,
  srv?: Server,
) {
  if (!ctx.checkStepUp(req, u)) {
    if (srv) ctx.audit(u, action, srv, 'denied', requestId);
    throw err(403, 'STEP_UP_REQUIRED', 'This action requires a fresh 2FA confirmation');
  }
}

export function registerP11Routes(c: P3Ctx) {
  ctx = c;
  const { on, ok } = c;
  const anyServer = () => c.servers()[0];
  const auditAny = (
    u: { id: string; displayName: string },
    action: string,
    requestId: string,
    x?: Server,
  ) => {
    const srv = x ?? anyServer();
    if (srv) c.audit(u, action, srv, 'success', requestId);
  };

  // ---------- servers / observation / drift ----------
  on('GET', '/firewall/servers', ({ req, url, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    s(); // load state: this can be the first P11 request after a reload (server cards)
    const items: FirewallServerSummary[] = c
      .servers()
      .filter((x) => x.status !== 'revoked' && can(u, 'fleet.read', x))
      .map((x) => {
        const v = serverView(x);
        const o = v.observation;
        const last = v.lastRolloutTarget;
        return {
          serverId: x.id,
          serverName: x.name,
          environment: x.environment,
          backend: v.backend
            ? {
                kind: v.backend.kind,
                capabilities: v.backend.capabilities,
                status: v.backend.status,
              }
            : null,
          ruleCounts: {
            baseline: v.desired.rules.filter((r) => r.origin === 'baseline').length,
            policy: o?.ppanelRules.length ?? 0,
            external: o
              ? o.external.ufw.length +
                o.external.nftables.reduce(
                  (n, tb) => n + tb.chains.reduce((m, ch) => m + (ch.ruleCount ?? 0), 0),
                  0,
                )
              : 0,
          },
          drift: v.drift.drift,
          driftReviewedAt: o?.driftReviewedAt ?? null,
          lastApply: last
            ? { rolloutId: last.rolloutId, status: last.status, at: last.updatedAt }
            : null,
          lastInspectedAt: o?.inspectedAt ?? null,
        };
      });
    const { slice, paginate } = c.paginate(items, url);
    return ok(requestId, slice, 200, paginate);
  });
  on('GET', '/firewall/servers/:id', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    s();
    const x = findServer(params[0]!);
    need(u, 'fleet.read', x);
    return ok(requestId, serverView(x));
  });
  on('POST', '/firewall/servers/:id/inspect', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    s();
    const x = findServer(params[0]!);
    need(u, 'policies.manage', x);
    const o = obsOf(backendOfServer(x.id)?.id);
    if (!o) throw err(409, 'BACKEND_UNAVAILABLE', 'No firewall backend detected on this server');
    o.inspectUntil = Date.now() + INSPECT_MS;
    save();
    return ok(requestId, { jobId: c.rid() }, 202);
  });
  on('POST', '/firewall/servers/:id/drift/review', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    s();
    const x = findServer(params[0]!);
    need(u, 'policies.manage', x);
    const note = typeof body.note === 'string' ? body.note.trim() : '';
    if (note.length < 3 || note.length > 500)
      throw invalid([{ field: 'note', message: 'Describe what you reviewed (3–500 characters)' }]);
    stepUp(req, u, 'firewall.drift.reviewed', requestId, x);
    const o = obsOf(backendOfServer(x.id)?.id);
    if (!o?.drift) throw err(409, 'NO_DRIFT', 'There is no drift to review on this server');
    o.driftReviewedAt = new Date().toISOString();
    o.driftReviewedBy = u.id;
    c.audit(u, 'firewall.drift.reviewed', x, 'success', requestId);
    save();
    return ok(requestId, serverView(x));
  });

  // ---------- policies ----------
  on('GET', '/firewall/policies', ({ req, url, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    const archived = url.searchParams.get('archived') === 'true';
    const items = s()
      .policies.filter((p) => archived || !p.archivedAt)
      .map(policyView)
      .sort((a, b) => a.name.localeCompare(b.name));
    const { slice, paginate } = c.paginate(items, url);
    return ok(requestId, slice, 200, paginate);
  });
  on('POST', '/firewall/policies', ({ req, body, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'policies.manage');
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    const details: Array<{ field: string; message: string }> = [];
    if (!/^[A-Za-z0-9 ._-]{1,64}$/.test(name))
      details.push({ field: 'name', message: 'Letters, digits, space . _ - (max 64)' });
    else if (s().policies.some((p) => p.name === name))
      details.push({ field: 'name', message: 'A policy with this name already exists' });
    if (body.targetKind !== 'host' && body.targetKind !== 'cloud')
      details.push({ field: 'targetKind', message: 'host or cloud' });
    const description = typeof body.description === 'string' ? body.description.trim() : '';
    if (description.length > 500) details.push({ field: 'description', message: 'Max 500' });
    if (details.length) throw invalid(details);
    const p: PolicyRec = {
      id: `fwp-${c.rid().slice(0, 8)}`,
      name,
      description: description || null,
      targetKind: body.targetKind as 'host' | 'cloud',
      createdBy: u.id,
      createdAt: new Date().toISOString(),
      archivedAt: null,
    };
    s().policies.push(p);
    auditAny(u, 'firewall.policy.create', requestId);
    save();
    return ok(requestId, policyView(p), 201);
  });
  on('GET', '/firewall/policies/:id', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    return ok(requestId, policyDetail(findPolicy(params[0]!)));
  });
  on('POST', '/firewall/policies/:id/versions', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'policies.manage');
    const p = findPolicy(params[0]!);
    if (p.archivedAt) throw err(409, 'POLICY_ARCHIVED', 'This policy is archived');
    const parsed = firewallRulesSchema.safeParse(body.rules);
    if (!parsed.success)
      throw invalid(
        parsed.error.issues.map((i) => ({
          field: ['rules', ...i.path].join('.'),
          message: i.message,
        })),
      );
    const d = body.defaults as Record<string, unknown> | undefined;
    const okVerdict = (v: unknown) => v === 'accept' || v === 'drop';
    if (!d || !okVerdict(d.inbound) || !okVerdict(d.outbound))
      throw invalid([{ field: 'defaults', message: 'inbound/outbound: accept or drop' }]);
    const note = typeof body.note === 'string' ? body.note.trim().slice(0, 200) : '';
    const defaults = { inbound: d.inbound, outbound: d.outbound } as FirewallDefaults;
    const n = (latest(p.id)?.version ?? 0) + 1;
    const v: VersionRec = {
      id: `${p.id}-v${n}`,
      policyId: p.id,
      version: n,
      rules: parsed.data,
      defaults,
      sha256: sha({ rules: parsed.data, defaults }),
      note: note || null,
      createdBy: u.id,
      createdAt: new Date().toISOString(),
    };
    s().versions.push(v);
    auditAny(u, 'firewall.policy.version', requestId);
    save();
    return ok(requestId, versionView(v), 201);
  });
  on('GET', '/firewall/policies/:id/versions/:v', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    const p = findPolicy(params[0]!);
    const v = s().versions.find((x) => x.policyId === p.id && x.version === Number(params[1]));
    if (!v) throw err(404, 'NOT_FOUND', 'Version not found');
    return ok(requestId, versionView(v));
  });
  on('GET', '/firewall/policies/:id/diff', ({ req, params, url, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    const p = findPolicy(params[0]!);
    const get = (n: number) => s().versions.find((x) => x.policyId === p.id && x.version === n);
    const from = get(Number(url.searchParams.get('from')));
    const to = get(Number(url.searchParams.get('to')));
    if (!from || !to) throw err(404, 'NOT_FOUND', 'Version not found');
    return ok(requestId, {
      from: from.version,
      to: to.version,
      rules: diffFirewallRules(from.rules, to.rules),
      defaults: {
        from: from.defaults,
        to: to.defaults,
        changed: canonicalJson(from.defaults) !== canonicalJson(to.defaults),
      },
    });
  });
  on('POST', '/firewall/policies/:id/archive', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'policies.manage');
    const p = findPolicy(params[0]!);
    if (
      s().rollouts.some(
        (r) =>
          r.policyId === p.id &&
          ['awaiting_approval', 'ready', 'running', 'restoring'].includes(r.status),
      )
    )
      throw err(409, 'ROLLOUT_ACTIVE', 'Finish or cancel the open rollouts of this policy first');
    p.archivedAt = new Date().toISOString();
    auditAny(u, 'firewall.policy.archive', requestId);
    save();
    return ok(requestId, policyView(p));
  });
  on('POST', '/firewall/policies/:id/assignments', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'policies.manage');
    const p = findPolicy(params[0]!);
    const scopeType = String(body.scopeType ?? '') as FirewallScopeType;
    const scopeId = String(body.scopeId ?? '');
    const priority = body.priority === undefined ? 100 : Number(body.priority);
    const details: Array<{ field: string; message: string }> = [];
    const allowedScopes: FirewallScopeType[] =
      p.targetKind === 'cloud' ? ['cloud_firewall'] : ['environment', 'group', 'server'];
    if (!allowedScopes.includes(scopeType))
      details.push({ field: 'scopeType', message: `One of ${allowedScopes.join(', ')}` });
    else if (
      (scopeType === 'environment' && !ENVIRONMENTS.includes(scopeId as Environment)) ||
      (scopeType === 'server' && !srvOf(scopeId)) ||
      (scopeType === 'group' && !groupLabel(scopeId)) ||
      (scopeType === 'cloud_firewall' && !s().cloud.some((x) => x.backendId === scopeId))
    )
      details.push({ field: 'scopeId', message: 'Unknown scope' });
    if (!Number.isInteger(priority) || priority < 0 || priority > 10_000)
      details.push({ field: 'priority', message: 'Integer 0–10000' });
    if (details.length) throw invalid(details);
    if (
      s().assignments.some(
        (a) => a.policyId === p.id && a.scopeType === scopeType && a.scopeId === scopeId,
      )
    )
      throw err(409, 'CONFLICT', 'This policy is already assigned to that scope');
    const a: AssignRec = {
      id: `fwa-${c.rid().slice(0, 8)}`,
      policyId: p.id,
      scopeType,
      scopeId,
      priority,
      createdBy: u.id,
      createdAt: new Date().toISOString(),
    };
    s().assignments.push(a);
    auditAny(u, 'firewall.assignment.add', requestId);
    save();
    return ok(requestId, assignmentView(a), 201);
  });
  on('DELETE', '/firewall/assignments/:id', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'policies.manage');
    const a = s().assignments.find((x) => x.id === params[0]);
    if (!a) throw err(404, 'NOT_FOUND', 'Assignment not found');
    s().assignments = s().assignments.filter((x) => x.id !== a.id);
    auditAny(u, 'firewall.assignment.remove', requestId);
    save();
    return new Response(null, { status: 204, headers: { 'X-Request-ID': requestId } });
  });

  // ---------- validate / rollouts ----------
  const resolveVersion = (body: Record<string, unknown>) => {
    const p = findPolicy(String(body.policyId ?? ''));
    const v = s().versions.find((x) => x.id === body.versionId && x.policyId === p.id);
    if (!v) throw invalid([{ field: 'versionId', message: 'Unknown version of this policy' }]);
    return { p, v };
  };
  const planView = (p: PolicyRec, v: VersionRec, targets: FirewallPlanTarget[]) => {
    const findings = targets.flatMap((t) => t.preflight.findings);
    const risk = maxRisk(targets.map((t) => t.preflight));
    return {
      policyId: p.id,
      policyName: p.name,
      versionId: v.id,
      version: v.version,
      versionSha256: v.sha256,
      targets,
      risk,
      blocking: targets.some((t) => t.preflight.blocking),
      requiredAcknowledgements: requiredAcknowledgements(findings),
      planHash: sha({ v: v.sha256, t: targets.map((t) => t.effectiveSha256).sort(), f: findings }),
    };
  };
  on('POST', '/firewall/validate', ({ req, body, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    const { p, v } = resolveVersion(body);
    const ids = Array.isArray(body.serverIds) ? (body.serverIds as string[]) : undefined;
    return ok(requestId, planView(p, v, planTargets(p.id, v.id, ids)));
  });
  on('GET', '/firewall/rollouts', ({ req, url, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    const status = url.searchParams.get('status');
    const policyId = url.searchParams.get('policy_id');
    const items = s()
      .rollouts.filter((r) => !status || r.status === status)
      .filter((r) => !policyId || r.policyId === policyId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((r) => rolloutView(r, u));
    const { slice, paginate } = c.paginate(items, url);
    return ok(requestId, slice, 200, paginate);
  });
  on('GET', '/firewall/rollouts/:id', ({ req, params, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    return ok(requestId, rolloutDetail(findRollout(params[0]!), u));
  });
  on('POST', '/firewall/rollouts', ({ req, body, requestId }) => {
    const u = c.currentUser(req);
    const { p, v } = resolveVersion(body);
    const plan = planTargets(p.id, v.id);
    for (const t of plan) need(u, 'policies.manage', srvOf(t.serverId));
    if (!plan.length)
      throw err(422, 'NO_TARGETS', 'This policy is not assigned to any server or cloud firewall');
    const batchSize = body.batchSize === undefined ? 5 : Number(body.batchSize);
    const rollbackAfterSec =
      body.rollbackAfterSec === undefined ? 120 : Number(body.rollbackAfterSec);
    const details: Array<{ field: string; message: string }> = [];
    if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 20)
      details.push({ field: 'batchSize', message: '1–20' });
    if (!Number.isInteger(rollbackAfterSec) || rollbackAfterSec < 30 || rollbackAfterSec > 900)
      details.push({ field: 'rollbackAfterSec', message: '30–900 seconds' });
    if (details.length) throw invalid(details);
    const blocked = plan.filter((t) => t.preflight.blocking);
    if (blocked.length) {
      const codes = blocked.flatMap((t) =>
        t.preflight.findings.filter((f) => f.severity === 'blocking').map((f) => f.code),
      );
      const lock = codes.find((x) => x.startsWith('LOCKOUT_'));
      const x = srvOf(blocked[0]!.serverId) ?? anyServer();
      if (x) c.audit(u, 'firewall.plan.blocked', x, 'denied', requestId);
      throw err(
        422,
        lock ? 'MANAGEMENT_LOCKOUT' : codes[0]!,
        lock
          ? 'This plan would cut a protected management path; nothing was queued.'
          : 'This plan has blocking findings; nothing was queued.',
        {
          targets: blocked.map((t) => ({
            backendId: t.backendId,
            serverId: t.serverId,
            serverName: t.serverName ?? t.cloudFirewallName,
            findings: t.preflight.findings.filter((f) => f.severity === 'blocking'),
          })),
        },
      );
    }
    if (p.targetKind === 'cloud') {
      const cl = plan
        .map((t) => s().cloud.find((y) => y.backendId === t.backendId))
        .find((y) => y && !s().cloudWrite[y.integrationId]);
      if (cl)
        throw err(
          409,
          'CLOUD_WRITE_DISABLED',
          `DigitalOcean firewall writes are disabled for ${cl.integrationName}`,
        );
    }
    const id = `fwr-${c.rid().slice(0, 8)}`;
    const canaryIds = Array.isArray(body.canaryServerIds) ? (body.canaryServerIds as string[]) : [];
    const pref = [...plan].sort(
      (a, b) => (a.environment === 'production' ? 1 : 0) - (b.environment === 'production' ? 1 : 0),
    );
    const canary =
      (canaryIds.length && pref.find((t) => t.serverId && canaryIds.includes(t.serverId))) ||
      pref[0]!;
    const list = [canary, ...plan.filter((t) => t !== canary)];
    const targets: TargetRec[] = list.map((t, i) => ({
      id: `${id}-t${i}`,
      rolloutId: id,
      backendId: t.backendId ?? '',
      backendKind: t.backendKind ?? 'nftables',
      serverId: t.serverId,
      stage: i === 0 && plan.length > 1 ? 'canary' : 'batch',
      position: i,
      status: 'pending',
      applyId: null,
      previousSha256: null,
      appliedSha256: null,
      deadline: null,
      verification: null,
      errorCode: null,
      error: null,
      updatedAt: new Date().toISOString(),
      until: null,
      failOnce: false,
      rules: t.resolvedRules,
      defaults: t.defaults,
      previousRules: null,
      previousDefaults: null,
    }));
    const view = planView(p, v, plan);
    const prod = plan.some((t) => t.environment === 'production');
    const r: RolloutRec = {
      id,
      policyId: p.id,
      versionId: v.id,
      version: v.version,
      status: prod ? 'awaiting_approval' : 'ready',
      planHash: view.planHash,
      risk: view.risk,
      requiredAcknowledgements: view.requiredAcknowledgements,
      approvalRequired: prod,
      approvedBy: null,
      approvedAt: null,
      batchSize,
      rollbackAfterSec,
      acknowledgedRisks: [],
      createdBy: u.id,
      createdAt: new Date().toISOString(),
      startedAt: null,
      finishedAt: null,
      plan: list.map((t) => ({
        backendId: t.backendId,
        serverId: t.serverId,
        preflight: t.preflight,
        effectiveSha256: t.effectiveSha256,
      })),
      targets,
    };
    s().rollouts.push(r);
    auditAny(u, 'firewall.rollout.create', requestId, targetServers(r)[0]);
    save();
    return ok(requestId, rolloutDetail(r, u), 201);
  });
  on('POST', '/firewall/rollouts/:id/approve', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    const r = findRollout(params[0]!);
    if (!canAll(u, 'approvals.decide', r)) need(u, 'approvals.decide', targetServers(r)[0]);
    if (r.status !== 'awaiting_approval')
      throw err(409, 'INVALID_STATE', 'This rollout is not waiting for approval');
    if (r.createdBy === u.id)
      throw err(403, 'SELF_APPROVAL_FORBIDDEN', 'A second person must approve this rollout');
    stepUp(req, u, 'firewall.rollout.approve', requestId, targetServers(r)[0]);
    if (body.planHash !== undefined && body.planHash !== r.planHash)
      throw err(409, 'PLAN_STALE', 'The plan changed since it was reviewed; create a new rollout');
    r.status = 'ready';
    r.approvedBy = u.id;
    r.approvedAt = new Date().toISOString();
    auditAny(u, 'firewall.rollout.approve', requestId, targetServers(r)[0]);
    save();
    return ok(requestId, rolloutDetail(r, u));
  });
  on('POST', '/firewall/rollouts/:id/start', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    const r = findRollout(params[0]!);
    if (!canAll(u, 'policies.manage', r)) need(u, 'policies.manage', targetServers(r)[0]);
    if (r.status !== 'ready')
      throw err(
        409,
        r.status === 'awaiting_approval' ? 'APPROVAL_REQUIRED' : 'INVALID_STATE',
        r.status === 'awaiting_approval'
          ? 'A second person must approve this production rollout first'
          : 'This rollout cannot be started',
      );
    if (isProd(r)) stepUp(req, u, 'firewall.rollout.start', requestId, targetServers(r)[0]);
    const acked = Array.isArray(body.acknowledgedRisks) ? (body.acknowledgedRisks as string[]) : [];
    const missing = r.requiredAcknowledgements.filter((x) => !acked.includes(x));
    if (missing.length)
      throw err(422, 'RISK_NOT_ACKNOWLEDGED', 'Acknowledge every high-risk finding to start', {
        missing,
      });
    r.acknowledgedRisks = acked;
    r.status = 'running';
    r.startedAt = new Date().toISOString();
    auditAny(u, 'firewall.rollout.start', requestId, targetServers(r)[0]);
    save();
    tick();
    return ok(requestId, rolloutDetail(r, u));
  });
  for (const action of ['resume', 'retry', 'restore', 'cancel'] as const)
    on('POST', `/firewall/rollouts/:id/${action}`, ({ req, params, requestId }) => {
      const u = c.currentUser(req);
      const r = findRollout(params[0]!);
      if (!canAll(u, 'policies.manage', r)) need(u, 'policies.manage', targetServers(r)[0]);
      if (isProd(r)) stepUp(req, u, `firewall.rollout.${action}`, requestId, targetServers(r)[0]);
      const stopped = ['paused', 'partially_applied', 'failed'].includes(r.status);
      const now = new Date().toISOString();
      if (action === 'resume') {
        if (!stopped || !r.targets.some((t) => t.status === 'pending'))
          throw err(409, 'INVALID_STATE', 'Nothing to resume');
        r.status = 'running';
      } else if (action === 'retry') {
        const again = r.targets.filter((t) => t.status === 'failed' || t.status === 'rolled_back');
        if (!stopped || !again.length) throw err(409, 'INVALID_STATE', 'Nothing to retry');
        for (const t of again) {
          t.status = 'pending';
          t.errorCode = null;
          t.error = null;
          t.verification = null;
          t.updatedAt = now;
        }
        r.status = 'running';
        r.finishedAt = null;
      } else if (action === 'restore') {
        const done = r.targets.filter((t) => t.status === 'committed');
        if (!done.length || ['running', 'restoring', 'restored'].includes(r.status))
          throw err(409, 'INVALID_STATE', 'Nothing to restore');
        for (const t of done) {
          t.status = 'restoring';
          t.updatedAt = now;
        }
        done[0]!.until = Date.now() + RESTORE_MS;
        r.status = 'restoring';
      } else {
        if (!['awaiting_approval', 'ready', 'running', 'paused'].includes(r.status))
          throw err(409, 'INVALID_STATE', 'This rollout cannot be cancelled');
        for (const t of r.targets)
          if (t.status === 'pending') {
            t.status = 'skipped';
            t.updatedAt = now;
          }
        if (!r.targets.some((t) => t.status === 'applying' || t.status === 'verifying')) {
          r.status = 'cancelled';
          r.finishedAt = now;
        }
      }
      auditAny(u, `firewall.rollout.${action}`, requestId, targetServers(r)[0]);
      save();
      tick();
      return ok(requestId, rolloutDetail(r, u));
    });

  // ---------- DigitalOcean ----------
  on('GET', '/firewall/cloud', ({ req, url, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'fleet.read');
    const { slice, paginate } = c.paginate(s().cloud.map(cloudView), url);
    return ok(requestId, slice, 200, paginate);
  });
  on('POST', '/provider-integrations/:id/firewall-write', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req);
    need(u, 'policies.manage');
    if (typeof body.enabled !== 'boolean')
      throw invalid([{ field: 'enabled', message: 'true or false' }]);
    if (!(params[0]! in s().cloudWrite)) throw err(404, 'NOT_FOUND', 'Integration not found');
    stepUp(req, u, 'firewall.cloud.write_enabled', requestId);
    s().cloudWrite[params[0]!] = body.enabled;
    auditAny(u, 'firewall.cloud.write_enabled', requestId);
    save();
    return ok(requestId, { id: params[0], firewallWrite: body.enabled });
  });
}

/** Test hooks. */
export const p11Internals = {
  sha,
  state: () => s(),
  findings: (f: FirewallFinding[]) => f.map((x) => x.code),
};
