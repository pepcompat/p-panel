/**
 * Mock routes for docs/P13_MCP_CONTRACT.md, returning the @ppanel/shared-contracts `mcp.ts` views:
 * MCP clients (secret shown once, only a hash kept), automation policies (ai.admin + step-up), the
 * tool catalog (`allowed` per client), tool invocations (incl. denied ones), the approval engine
 * (GET /approvals also wraps P4 deployments awaiting approval and forwards their approve to the
 * existing deployment route — one engine), AI deployment timelines and the OAuth consent API.
 *
 * Fixtures (superadmin: MFA + all permissions; admin: no MFA; dev: deployer):
 * - clients: "Claude Code — release" (owner admin; deploy:uat + deploy:production:request),
 *   "Codex — dev & UAT" (owner superadmin; authorization_code, loopback redirect), "Nightly UAT bot"
 *   (owner dev; deploy:uat only), "Hermes incident bot" (DISABLED), "Legacy deploy bot" (REVOKED;
 *   its queued deployment was cancelled by the revocation).
 * - approvals: an AI production request for checkout-web awaiting approval (its client's owner,
 *   admin, may not approve it), the older checkout-web request INVALIDATED (superseded), a CONSUMED
 *   one for reports-api, an EXPIRED one, and a user (superadmin) production rollback of status-page.
 * - invocations: reads, a UAT deploy (rolled back by its health check), the production request and
 *   denied calls (SCOPE_DENIED for the UAT-only bot asking for production, POLICY_DENIED,
 *   FORBIDDEN_TOOL, CLIENT_DISABLED).
 * - a pending OAuth consent request for the Codex client (`P13_IDS.consent`).
 *
 * State lives in sessionStorage; an approved AI deployment progresses by time (`tick`).
 */
import type { Server } from '@ppanel/shared-contracts';
import {
  AI_ENVIRONMENTS,
  MCP_CLIENT_KINDS,
  MCP_GRANT_TYPES,
  MCP_SCOPES,
  MCP_STEP_UP_SCOPES,
  MCP_TOOLS,
  POLICY_MODES,
  type AiPolicyView,
  type AiTimelineEntry,
  type AiTimelineView,
  type ApprovalRequestView,
  type ConsentDetails,
  type McpClientInput,
  type McpClientView,
  type McpInvocationView,
  type McpServerInfo,
  type McpToolName,
  type McpToolView,
} from '@/lib/api/p13-types';
import { jobOutcome, toolsForScopes, validateClientInput } from '@/lib/p13-gates';
import { p3Internals, type P3Ctx } from './p3-routes';
import { p4Internals } from './p4-routes';
import { sha } from './p11-routes';

const KEY = 'ppanel.mock.p13';
const APPROVAL_TTL_MS = 60 * 60e3;
const QUEUED_MS = 1500;
const RUN_MS = 3500;
const VERIFY_MS = 5000;
const ISSUER = 'https://panel.example.lab/api/v1/oauth';
const MCP_URL = 'https://panel.example.lab/mcp';

type ClientRec = Omit<McpClientView, 'ownerLabel' | 'serverGroupNames' | 'hasSecret'> & {
  secretHash: string | null;
  disabledAt: string | null;
};
type ApprovalRec = Omit<
  ApprovalRequestView,
  'requestedBy' | 'clientOwnerUserId' | 'clientOwnerLabel' | 'decidedByLabel' | 'allowedActions'
> & { requestedBy: { kind: 'user' | 'mcp_client'; id: string }; decidedMs?: number };
interface JobRec {
  deploymentId: string;
  clientId: string;
  applicationName: string;
  serverName: string | null;
  environment: 'development' | 'uat' | 'production';
  artifact: { image: string; commitSha: string | null };
  approvalId: string | null;
  entries: AiTimelineEntry[];
  logs: string[];
}
type InvRec = Omit<McpInvocationView, 'clientName'>;
interface ConsentRec {
  id: string;
  clientId: string;
  scopes: string[];
  redirectUri: string;
  state: string;
  status: 'pending' | 'approved' | 'denied';
  expiresAt: string;
}

interface P13State {
  clients: ClientRec[];
  policies: AiPolicyView[];
  approvals: ApprovalRec[];
  jobs: JobRec[];
  invocations: InvRec[];
  consents: ConsentRec[];
}

let st: P13State | null = null;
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
export function resetP13State() {
  st = null;
  storage()?.removeItem(KEY);
}

type MockUser = { id: string; displayName: string; mfaEnabled?: boolean };
const iso = (ms: number) => new Date(ms).toISOString();
const ago = (sec: number) => iso(Date.now() - sec * 1000);
const users = () => ctx.users() as MockUser[];
const userByName = (n: string) => users().find((x) => x.displayName === n)!;
const userLabel = (id: string | null | undefined) =>
  users().find((x) => x.id === id)?.displayName ?? null;
const srvByName = (n: string) => ctx.servers().find((x) => x.name === n);
const err = (status: number, code: string, message: string, details?: unknown) =>
  new ctx.HttpError(status, code, message, details);
const rand = (n: number) =>
  Array.from(
    { length: n },
    () =>
      'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'[Math.floor(Math.random() * 56)],
  ).join('');
const digest = (seed: string) => `sha256:${sha(seed)}${sha(`${seed}#2`)}`.slice(0, 71);

// ---------------------------------------------------------------- seed

export const P13_IDS = {
  claude: '01934f2a-a13c-7000-8000-000000000001',
  codex: '01934f2a-a13c-7000-8000-000000000002',
  uatBot: '01934f2a-a13c-7000-8000-000000000003',
  hermes: '01934f2a-a13c-7000-8000-000000000004',
  legacy: '01934f2a-a13c-7000-8000-000000000005',
  aprPending: '01934f2a-a13a-7000-8000-000000000001',
  aprInvalid: '01934f2a-a13a-7000-8000-000000000002',
  aprConsumed: '01934f2a-a13a-7000-8000-000000000003',
  aprExpired: '01934f2a-a13a-7000-8000-000000000004',
  aprUser: '01934f2a-a13a-7000-8000-000000000005',
  depPending: '01934f2a-a13d-7000-8000-000000000002',
  depInvalid: '01934f2a-a13d-7000-8000-000000000001',
  depReports: '01934f2a-a13d-7000-8000-000000000003',
  depShop: '01934f2a-a13d-7000-8000-000000000007',
  depLegacy: '01934f2a-a13d-7000-8000-000000000009',
  invDenied: '01934f2a-a13e-7000-8000-000000000004',
  invProdReq: '01934f2a-a13e-7000-8000-000000000003',
  consent: '01934f2a-a13f-7000-8000-000000000001',
  consentState: 'e2e-state-1',
} as const;

function seed(): P13State {
  const now = Date.now();
  const sa = userByName('Super Admin');
  const admin = userByName('Ops Admin');
  const dev = userByName('Dev Deployer');
  const prod1 = srvByName('app-prod-01');
  const prod2 = srvByName('app-prod-02');
  const uat1 = srvByName('app-uat-01');
  const I = P13_IDS;
  const reads = ['fleet:read', 'network:read', 'monitoring:read', 'logs:read'] as const;
  const client = (c: Partial<ClientRec> & Pick<ClientRec, 'id' | 'name' | 'kind'>): ClientRec => ({
    ownerUserId: sa.id,
    status: 'active',
    grantTypes: ['client_credentials'],
    redirectUris: [],
    scopes: ['fleet:read'],
    environments: ['uat'],
    serverGroupIds: [],
    createdAt: ago(86400 * 10),
    revokedAt: null,
    disabledAt: null,
    lastUsedAt: null,
    secretRotatedAt: null,
    secretHash: null,
    ...c,
  });
  const clients: ClientRec[] = [
    client({
      id: I.claude,
      name: 'Claude Code — release',
      kind: 'claude_code',
      ownerUserId: admin.id,
      scopes: [
        ...reads,
        'deploy:read',
        'deploy:uat',
        'deploy:production:request',
        'approvals:request',
        'jobs:read',
      ],
      environments: ['uat', 'production'],
      createdAt: ago(86400 * 12),
      lastUsedAt: ago(180),
      secretRotatedAt: ago(86400 * 12),
      secretHash: sha('seed-claude'),
    }),
    client({
      id: I.codex,
      name: 'Codex — dev & UAT',
      kind: 'codex',
      grantTypes: ['authorization_code'],
      redirectUris: ['http://127.0.0.1:1455/callback'],
      scopes: [
        'fleet:read',
        'logs:read',
        'deploy:read',
        'deploy:uat',
        'deploy:production:request',
        'approvals:request',
        'jobs:read',
      ],
      environments: ['development', 'uat', 'production'],
      createdAt: ago(86400 * 6),
      lastUsedAt: ago(3600 * 5),
    }),
    client({
      id: I.uatBot,
      name: 'Nightly UAT bot',
      kind: 'custom',
      ownerUserId: dev.id,
      scopes: ['fleet:read', 'deploy:read', 'deploy:uat', 'jobs:read'],
      environments: ['uat'],
      createdAt: ago(86400 * 20),
      lastUsedAt: ago(60 * 40),
      secretRotatedAt: ago(86400 * 20),
      secretHash: sha('seed-uat'),
    }),
    client({
      id: I.hermes,
      name: 'Hermes incident bot',
      kind: 'hermes',
      ownerUserId: admin.id,
      status: 'disabled',
      scopes: ['monitoring:read', 'logs:read'],
      environments: ['production'],
      createdAt: ago(86400 * 40),
      disabledAt: ago(86400 * 2),
      lastUsedAt: ago(86400 * 2 + 600),
      secretRotatedAt: ago(86400 * 40),
      secretHash: sha('seed-hermes'),
    }),
    client({
      id: I.legacy,
      name: 'Legacy deploy bot',
      kind: 'custom',
      status: 'revoked',
      scopes: ['deploy:read', 'deploy:uat'],
      environments: ['uat'],
      createdAt: ago(86400 * 90),
      revokedAt: ago(3600 * 26),
      lastUsedAt: ago(3600 * 26 + 120),
    }),
  ];
  const pol = (
    id: string,
    clientId: string,
    environment: AiPolicyView['environment'],
    tools: McpToolName[],
    mode: AiPolicyView['mode'],
    by = sa.id,
    app: { id: string; name: string } | null = null,
  ): AiPolicyView => ({
    id,
    clientId,
    environment,
    applicationId: app?.id ?? null,
    applicationName: app?.name ?? null,
    tools,
    mode,
    createdBy: by,
    updatedAt: ago(86400 * 5),
  });
  const policies: AiPolicyView[] = [
    pol(
      'pol-claude-uat',
      I.claude,
      'uat',
      ['w3_deployment_create', 'w3_deployment_rollback', 'w3_approval_request'],
      'active',
    ),
    pol(
      'pol-claude-prod',
      I.claude,
      'production',
      ['w3_deployment_create', 'w3_approval_request'],
      'active',
    ),
    pol('pol-codex-dev', I.codex, 'development', ['w3_deployment_create'], 'dry_run'),
    pol('pol-uatbot-uat', I.uatBot, 'uat', ['w3_deployment_create'], 'active', sa.id, {
      id: '01934f2a-c001-7000-8000-000000000001',
      name: 'shop-api',
    }),
    pol('pol-hermes-prod', I.hermes, 'production', [], 'disabled', admin.id),
  ];
  const target = (srv: Server | undefined, app: string, route: string) => ({
    serverId: srv?.id ?? '',
    serverName: srv?.name ?? null,
    applicationId: `01934f2a-a13b-7000-8000-${sha(app).slice(0, 12)}`,
    applicationName: app,
    route,
  });
  const art = (app: string, n: number) => ({
    image: `registry.example.lab/w3/${app}@${digest(`${app}-${n}`)}`,
    commitSha: sha(`commit-${app}-${n}`).slice(0, 12) + sha(`c2-${app}-${n}`).slice(0, 28),
    composeVersion: null,
  });
  const dig = (app: string, n: number) => digest(`${app}-${n}`);
  const ph = (k: string) => sha(k) + sha(`${k}b`);
  const checkoutT = target(prod1, 'checkout-web', 'shop.example.com');
  const reportsT = target(prod2, 'reports-api', 'reports.example.com');
  const apr = (
    a: Partial<ApprovalRec> &
      Pick<ApprovalRec, 'id' | 'subjectId' | 'target' | 'artifact' | 'planHash' | 'status'>,
  ): ApprovalRec => ({
    subjectType: 'deployment',
    requestedBy: { kind: 'mcp_client', id: I.claude },
    environment: 'production',
    action: 'deploy',
    expectedVersion: null,
    risk: 'HIGH',
    reason: null,
    expiresAt: iso(now + 47 * 60e3),
    createdAt: iso(now - 13 * 60e3),
    decidedBy: null,
    decidedAt: null,
    invalidatedReason: null,
    plan: null,
    ...a,
  });
  const approvals: ApprovalRec[] = [
    apr({
      id: I.aprPending,
      subjectId: I.depPending,
      target: checkoutT,
      artifact: art('checkout-web', 2),
      expectedVersion: 'cfg:' + sha('checkout-cfg-7').slice(0, 12),
      planHash: ph('plan-checkout-2'),
      status: 'pending',
      reason: 'Release 2.14.0: fixes the coupon rounding bug (PR #482)',
      plan: {
        summary: [
          'Pull the pinned image by digest on app-prod-01',
          'Start checkout-web (green) next to the running container',
          'Health check GET /healthz until 200 (3 tries)',
          'Switch shop.example.com to the new container, stop the old one',
        ],
        changes: [
          { field: 'image', from: dig('checkout-web', 1), to: dig('checkout-web', 2) },
          {
            field: 'commit',
            from: art('checkout-web', 1).commitSha,
            to: art('checkout-web', 2).commitSha,
          },
          { field: 'env PAYMENT_TIMEOUT_MS', from: '8000', to: '8000' },
        ],
      },
    }),
    apr({
      id: I.aprInvalid,
      subjectId: I.depInvalid,
      target: checkoutT,
      artifact: art('checkout-web', 15),
      expectedVersion: 'cfg:' + sha('checkout-cfg-6').slice(0, 12),
      planHash: ph('plan-checkout-1'),
      status: 'invalidated',
      reason: 'Release 2.14.0-rc.1',
      expiresAt: iso(now + 20 * 60e3),
      createdAt: iso(now - 40 * 60e3),
      decidedAt: iso(now - 13 * 60e3),
      invalidatedReason: `Superseded by a newer deployment request for checkout-web (${I.aprPending}) with a different image digest. Approve the new request instead.`,
      plan: { summary: ['Deploy checkout-web 2.14.0-rc.1 on app-prod-01'], changes: [] },
    }),
    apr({
      id: I.aprConsumed,
      subjectId: I.depReports,
      target: reportsT,
      artifact: art('reports-api', 1),
      expectedVersion: 'cfg:' + sha('reports-cfg-3').slice(0, 12),
      planHash: ph('plan-reports-1'),
      status: 'consumed',
      reason: 'Nightly report export timeout fix',
      expiresAt: iso(now - 20 * 3600e3),
      createdAt: iso(now - 22 * 3600e3),
      decidedBy: sa.id,
      decidedAt: iso(now - 21.5 * 3600e3),
      consumedByJobId: 'job-reports-1',
      plan: { summary: ['Deploy reports-api on app-prod-02'], changes: [] },
    }),
    apr({
      id: I.aprExpired,
      subjectId: '01934f2a-a13d-7000-8000-000000000004',
      target: reportsT,
      action: 'rollback',
      artifact: art('reports-api', 0),
      planHash: ph('plan-reports-0'),
      status: 'expired',
      reason: 'Roll back reports-api after the export spike',
      expiresAt: iso(now - 47 * 3600e3),
      createdAt: iso(now - 48 * 3600e3),
      invalidatedReason: 'Nobody approved it within 60 minutes.',
      plan: { summary: ['Restart the previous reports-api container'], changes: [] },
    }),
    apr({
      id: I.aprUser,
      subjectId: '01934f2a-a13d-7000-8000-000000000005',
      requestedBy: { kind: 'user', id: sa.id },
      target: target(prod1, 'status-page', 'status.example.com'),
      action: 'rollback',
      artifact: art('status-page', 8),
      expectedVersion: 'dep:status-page-9',
      planHash: ph('plan-status-9'),
      status: 'pending',
      reason: 'Roll back: the incident banner renders blank',
      expiresAt: iso(now + 52 * 60e3),
      createdAt: iso(now - 8 * 60e3),
      plan: {
        summary: [
          'Start the kept status-page #8 container',
          'Switch status.example.com back to it',
        ],
        changes: [{ field: 'image', from: dig('status-page', 9), to: dig('status-page', 8) }],
      },
    }),
  ];
  const e = (
    phase: AiTimelineEntry['phase'],
    secAgo: number,
    actor: AiTimelineEntry['actor'],
    label: string,
    detail?: string,
  ): AiTimelineEntry => ({ phase, at: ago(secAgo), actor, label, ...(detail ? { detail } : {}) });
  const jobs: JobRec[] = [
    {
      deploymentId: I.depPending,
      clientId: I.claude,
      applicationName: 'checkout-web',
      serverName: 'app-prod-01',
      environment: 'production',
      artifact: art('checkout-web', 2),
      approvalId: I.aprPending,
      entries: [
        e(
          'requested',
          13 * 60 + 5,
          'ai',
          'AI proposed (Claude Code — release)',
          'Release 2.14.0: fixes the coupon rounding bug (PR #482)',
        ),
        e(
          'planning',
          13 * 60 + 3,
          'center',
          `Center planned ${ph('plan-checkout-2').slice(0, 12)}…`,
        ),
        e(
          'validation',
          13 * 60,
          'center',
          'Center validated (preflight)',
          'Scope deploy:production:request ✓ · policy active ✓ · digest resolves ✓',
        ),
        e(
          'awaiting_approval',
          13 * 60 - 1,
          'center',
          'Awaiting human approval',
          'Production: waiting for a second person with 2FA',
        ),
      ],
      logs: [
        '13:02:11 plan: pull registry.example.lab/w3/checkout-web@sha256:… (digest pinned)',
        '13:02:12 validation: registry auth = [REDACTED]',
      ],
    },
    {
      deploymentId: I.depInvalid,
      clientId: I.claude,
      applicationName: 'checkout-web',
      serverName: 'app-prod-01',
      environment: 'production',
      artifact: art('checkout-web', 15),
      approvalId: I.aprInvalid,
      entries: [
        e('requested', 40 * 60, 'ai', 'AI proposed (Claude Code — release)'),
        e('planning', 40 * 60 - 2, 'center', 'Center planned'),
        e('validation', 40 * 60 - 4, 'center', 'Center validated (preflight)'),
        e(
          'awaiting_approval',
          40 * 60 - 5,
          'center',
          'Awaiting human approval',
          'invalidated: superseded by a newer request',
        ),
        e(
          'cancelled',
          13 * 60,
          'center',
          'Ended: cancelled',
          'The approval was invalidated; nothing ran',
        ),
      ],
      logs: [],
    },
    {
      deploymentId: I.depReports,
      clientId: I.claude,
      applicationName: 'reports-api',
      serverName: 'app-prod-02',
      environment: 'production',
      artifact: art('reports-api', 1),
      approvalId: I.aprConsumed,
      entries: [
        e('requested', 22 * 3600, 'ai', 'AI proposed (Claude Code — release)'),
        e('planning', 22 * 3600 - 2, 'center', 'Center planned'),
        e('validation', 22 * 3600 - 4, 'center', 'Center validated (preflight)'),
        e('awaiting_approval', 22 * 3600 - 5, 'center', 'Awaiting human approval'),
        e(
          'queued',
          21.5 * 3600,
          'human',
          'Center authorized (human approval)',
          'Approved by Super Admin with 2FA',
        ),
        e(
          'running',
          21.5 * 3600 - 2,
          'center',
          'Center executing',
          'Container started, route switched',
        ),
        e('verify', 21.5 * 3600 - 40, 'center', 'Center verifying', 'GET /healthz 200 ×3'),
        e('completed', 21.5 * 3600 - 55, 'center', 'Center verified'),
      ],
      logs: ['pull ok', 'start ok', 'health 200', 'route switched'],
    },
    {
      deploymentId: I.depShop,
      clientId: I.uatBot,
      applicationName: 'shop-api',
      serverName: uat1?.name ?? 'app-uat-01',
      environment: 'uat',
      artifact: art('shop-api', 7),
      approvalId: null,
      entries: [
        e('requested', 3 * 3600, 'ai', 'AI proposed (Nightly UAT bot)', 'nightly'),
        e('planning', 3 * 3600 - 2, 'center', 'Center planned'),
        e(
          'validation',
          3 * 3600 - 3,
          'center',
          'Center validated (preflight)',
          'UAT: no approval needed (policy active)',
        ),
        e('running', 3 * 3600 - 5, 'center', 'Center executing'),
        e('verify', 3 * 3600 - 30, 'center', 'Center verifying', 'GET /healthz 503 ×3'),
        e(
          'rollback',
          3 * 3600 - 75,
          'center',
          'Ended: rolled_back',
          'Health check failed → automatic rollback to shop-api #6',
        ),
      ],
      logs: [
        'health 503',
        'health 503',
        'health 503',
        'rollback: previous container restarted',
        'DATABASE_URL=[REDACTED]',
      ],
    },
    {
      deploymentId: I.depLegacy,
      clientId: I.legacy,
      applicationName: 'shop-api',
      serverName: uat1?.name ?? 'app-uat-01',
      environment: 'uat',
      artifact: art('shop-api', 5),
      approvalId: null,
      entries: [
        e('requested', 26 * 3600 + 200, 'ai', 'AI proposed (Legacy deploy bot)'),
        e('planning', 26 * 3600 + 198, 'center', 'Center planned'),
        e('validation', 26 * 3600 + 196, 'center', 'Center validated (preflight)'),
        e(
          'cancelled_by_revocation',
          26 * 3600,
          'center',
          'Ended: cancelled',
          'Client revoked by Super Admin before the deployment started; nothing ran',
        ),
      ],
      logs: [],
    },
  ];
  const inv = (
    id: string,
    clientId: string,
    tool: string,
    outcome: InvRec['outcome'],
    secAgo: number,
    input: Record<string, unknown>,
    extra: Partial<InvRec> = {},
  ): InvRec => ({
    id,
    clientId,
    sessionId: `mcp-sess-${sha(clientId).slice(0, 8)}`,
    tool,
    inputRedacted: input,
    outcome,
    errorCode: null,
    correlationId: `corr-${sha(id).slice(0, 16)}`,
    idempotencyKey: null,
    resourceType: null,
    resourceId: null,
    jobId: null,
    centerCalls: outcome === 'ok' ? 2 : 0,
    durationMs: 40 + (sha(id).charCodeAt(0) % 200),
    createdAt: ago(secAgo),
    outputSummary: outcome === 'ok' ? 'ok' : null,
    ...extra,
  });
  const invId = (n: number) => `01934f2a-a13e-7000-8000-${String(n).padStart(12, '0')}`;
  const dep = (id: string) => ({ resourceType: 'deployment', resourceId: id });
  const shopApp = '01934f2a-c001-7000-8000-000000000001';
  const invocations: InvRec[] = [
    inv(
      invId(1),
      I.claude,
      'w3_servers_list',
      'ok',
      14 * 60,
      { environment: 'production', limit: 20 },
      { outputSummary: '3 servers (page 1, hasMore: false)' },
    ),
    inv(
      invId(2),
      I.claude,
      'w3_deployment_plan',
      'ok',
      13 * 60 + 4,
      { applicationId: checkoutT.applicationId, image: art('checkout-web', 2).image },
      { outputSummary: 'plan: 4 steps · plan hash computed by the Center' },
    ),
    inv(
      I.invProdReq,
      I.claude,
      'w3_deployment_create',
      'ok',
      13 * 60 + 5,
      {
        applicationId: checkoutT.applicationId,
        image: art('checkout-web', 2).image,
        reason: 'Release 2.14.0',
        idempotencyKey: 'rel-2.14.0-checkout',
        registryPassword: '[REDACTED]',
      },
      {
        outputSummary: `status: awaiting_approval · requiredApproval ${I.aprPending}`,
        idempotencyKey: 'rel-2.14.0-checkout',
        ...dep(I.depPending),
      },
    ),
    inv(
      invId(10),
      I.claude,
      'w3_deployment_create',
      'ok',
      40 * 60,
      {
        applicationId: checkoutT.applicationId,
        reason: 'Release 2.14.0-rc.1',
        idempotencyKey: 'rel-2.14.0-rc1-checkout',
      },
      {
        idempotencyKey: 'rel-2.14.0-rc1-checkout',
        outputSummary: 'status: awaiting_approval',
        ...dep(I.depInvalid),
      },
    ),
    inv(
      invId(11),
      I.claude,
      'w3_deployment_create',
      'ok',
      22 * 3600,
      {
        applicationId: reportsT.applicationId,
        reason: 'Nightly report export timeout fix',
        idempotencyKey: 'reports-export-fix',
      },
      {
        idempotencyKey: 'reports-export-fix',
        outputSummary: 'status: awaiting_approval',
        ...dep(I.depReports),
      },
    ),
    inv(
      I.invDenied,
      I.uatBot,
      'w3_deployment_create',
      'denied',
      50 * 60,
      {
        applicationId: checkoutT.applicationId,
        image: art('checkout-web', 2).image,
        reason: 'nightly',
        idempotencyKey: 'nightly-2026-11-30',
      },
      {
        errorCode: 'SCOPE_DENIED',
        errorCategory: 'forbidden',
        idempotencyKey: 'nightly-2026-11-30',
        deniedEvidence: {
          reason:
            'checkout-web is a production application. This client has deploy:uat only and is limited to UAT; production needs deploy:production:request (request-only). No deployment was created.',
          requiredScope: 'deploy:production:request',
          grantedScopes: ['fleet:read', 'deploy:read', 'deploy:uat', 'jobs:read'],
          environment: 'production',
          policyMode: 'none',
        },
      },
    ),
    inv(
      invId(5),
      I.claude,
      'w3_deployment_create',
      'denied',
      70 * 60,
      { applicationId: 'docs-site', reason: 'preview', idempotencyKey: 'docs-preview-1' },
      {
        errorCode: 'POLICY_DENIED',
        errorCategory: 'forbidden',
        idempotencyKey: 'docs-preview-1',
        deniedEvidence: {
          reason:
            'No automation policy for this client in development, so mutations are refused there.',
          environment: 'development',
          policyMode: 'none',
        },
      },
    ),
    inv(
      invId(6),
      I.uatBot,
      'w3_firewall_apply',
      'denied',
      95 * 60,
      { planId: 'fwp-123' },
      { errorCode: 'FORBIDDEN_TOOL', errorCategory: 'forbidden' },
    ),
    inv(
      invId(7),
      I.hermes,
      'w3_logs_query',
      'denied',
      86400 * 2 - 60,
      { q: 'level:error service:billing', from: '-1h' },
      { errorCode: 'CLIENT_DISABLED', errorCategory: 'auth' },
    ),
    inv(
      invId(8),
      I.uatBot,
      'w3_deployment_create',
      'ok',
      3 * 3600,
      {
        applicationId: shopApp,
        image: art('shop-api', 7).image,
        reason: 'nightly',
        idempotencyKey: 'nightly-2026-11-30-shop',
      },
      {
        outputSummary: 'status: queued',
        idempotencyKey: 'nightly-2026-11-30-shop',
        jobId: 'job-shop-7',
        ...dep(I.depShop),
      },
    ),
    inv(
      invId(12),
      I.legacy,
      'w3_deployment_create',
      'ok',
      26 * 3600 + 200,
      { applicationId: shopApp, reason: 'scheduled', idempotencyKey: 'legacy-weekly-48' },
      {
        outputSummary: 'status: queued',
        idempotencyKey: 'legacy-weekly-48',
        ...dep(I.depLegacy),
      },
    ),
    inv(
      invId(9),
      I.codex,
      'w3_logs_query',
      'ok',
      5 * 3600,
      { q: 'service:checkout-web level:warn', from: '-24h', authorization: '[REDACTED]' },
      { outputSummary: '37 lines (untrusted content)' },
    ),
    inv(
      invId(13),
      I.codex,
      'w3_deployment_status',
      'error',
      5 * 3600 - 30,
      { deploymentId: I.depShop },
      { errorCode: 'RATE_LIMITED', errorCategory: 'rate_limit', outputSummary: 'Retry after 12 s' },
    ),
  ];
  const consents: ConsentRec[] = [
    {
      id: I.consent,
      clientId: I.codex,
      scopes: ['fleet:read', 'deploy:read', 'deploy:production:request'],
      redirectUri: 'http://127.0.0.1:1455/callback',
      state: I.consentState,
      status: 'pending',
      expiresAt: iso(now + 24 * 3600e3),
    },
  ];
  return { clients, policies, approvals, jobs, invocations, consents };
}

function s(): P13State {
  if (!st) {
    try {
      const raw = storage()?.getItem(KEY);
      if (raw) st = JSON.parse(raw) as P13State;
    } catch {
      st = null;
    }
    if (!st) {
      st = seed();
      save();
    }
  }
  return st;
}

// ---------------------------------------------------------------- views / time

function clientView(c: ClientRec): McpClientView {
  const { secretHash, ...rest } = c;
  return {
    ...rest,
    ownerLabel: userLabel(c.ownerUserId),
    serverGroupNames: [],
    hasSecret: !!secretHash,
  };
}

function approvalView(a: ApprovalRec, u?: MockUser): ApprovalRequestView {
  const { decidedMs: _d, requestedBy, ...rest } = a;
  void _d;
  const cl =
    requestedBy.kind === 'mcp_client'
      ? s().clients.find((c) => c.id === requestedBy.id)
      : undefined;
  const srv = ctx.servers().find((x) => x.id === a.target.serverId);
  const allowed: ApprovalRequestView['allowedActions'] = [];
  if (u && a.status === 'pending' && ctx.hasPermFor(u as never, 'approvals.decide', srv)) {
    const self = requestedBy.kind === 'user' && requestedBy.id === u.id;
    const owner = cl?.ownerUserId === u.id;
    if (!self && !owner) allowed.push('approve');
    if (!self) allowed.push('reject');
  }
  return {
    ...rest,
    requestedBy: {
      kind: requestedBy.kind,
      id: requestedBy.id,
      label: cl ? `AI: ${cl.name}` : userLabel(requestedBy.id),
    },
    clientOwnerUserId: cl?.ownerUserId ?? null,
    clientOwnerLabel: cl ? userLabel(cl.ownerUserId) : null,
    decidedByLabel: userLabel(a.decidedBy),
    allowedActions: allowed,
  };
}

function push(j: JobRec, e: AiTimelineEntry) {
  j.entries = [...j.entries.filter((x) => x.phase !== e.phase), e];
}

/** An approved AI deployment progresses by time; pending approvals expire. */
function tick() {
  const now = Date.now();
  let changed = false;
  for (const a of s().approvals) {
    if (a.status === 'pending' && Date.parse(a.expiresAt) <= now) {
      a.status = 'expired';
      a.invalidatedReason = 'Nobody approved it within 60 minutes.';
      changed = true;
    }
    if ((a.status !== 'approved' && a.status !== 'consumed') || !a.decidedMs) continue;
    const j = s().jobs.find((x) => x.deploymentId === a.subjectId);
    if (!j || jobOutcome(j.entries) !== 'in_progress') continue;
    const t = a.decidedMs;
    const at = (ms: number) => iso(Math.min(now, t + ms));
    const has = (p: AiTimelineEntry['phase']) => j.entries.some((x) => x.phase === p);
    if (now >= t + QUEUED_MS && !has('running')) {
      a.status = 'consumed';
      a.consumedByJobId = `job-${a.subjectId.slice(-6)}`;
      push(j, {
        phase: 'running',
        at: at(QUEUED_MS),
        actor: 'center',
        label: 'Center executing',
        detail: `Pulling ${j.artifact.image.split('@')[1]?.slice(0, 19)}… (exact approved digest)`,
      });
      changed = true;
    }
    if (now >= t + RUN_MS && !has('verify')) {
      push(j, { phase: 'verify', at: at(RUN_MS), actor: 'center', label: 'Center verifying' });
      changed = true;
    }
    if (now >= t + VERIFY_MS && !has('completed')) {
      push(j, {
        phase: 'completed',
        at: at(VERIFY_MS),
        actor: 'center',
        label: 'Center verified',
        detail: 'GET /healthz 200 ×3',
      });
      j.logs.push('health 200', 'route switched', 'previous container stopped');
      changed = true;
    }
  }
  if (changed) save();
}

// ---------------------------------------------------------------- P4 deployments as approvals

type P4Dep = ReturnType<typeof p4Internals.state>['deployments'][number];
const DEP_PREFIX = 'dep-';

function wrapDeployment(d: P4Dep, u: MockUser): ApprovalRequestView {
  const pub = p4Internals.publicDep(d, u as never);
  const srv = ctx.servers().find((x) => x.id === d.serverId);
  let route: string | null = null;
  try {
    route = p4Internals.containerAppOf(d.applicationId).domains[0] ?? null;
  } catch {
    route = null;
  }
  const allowed: ApprovalRequestView['allowedActions'] = (pub.allowedActions ?? []).includes(
    'approve',
  )
    ? ['approve']
    : [];
  return {
    id: `${DEP_PREFIX}${d.id}`,
    subjectType: 'deployment',
    subjectId: d.id,
    requestedBy: {
      kind: 'user',
      id: d.createdBy ?? '',
      label: pub.createdByLabel ?? userLabel(d.createdBy),
    },
    clientOwnerUserId: null,
    clientOwnerLabel: null,
    environment: srv?.environment ?? 'production',
    target: {
      serverId: d.serverId,
      serverName: srv?.name ?? null,
      applicationId: d.applicationId,
      applicationName: pub.applicationName ?? null,
      route,
    },
    action: d.rollbackOfDeploymentId ? 'rollback' : 'deploy',
    artifact: { image: d.image, commitSha: d.sourceRef?.commitSha ?? null, composeVersion: null },
    expectedVersion: d.previousDeploymentId,
    planHash: d.planHash,
    risk: 'HIGH',
    status: 'pending',
    reason: d.reason,
    expiresAt: iso(Math.max(Date.parse(d.createdAt) + APPROVAL_TTL_MS, Date.now() + 5 * 60e3)),
    createdAt: d.createdAt,
    decidedBy: null,
    decidedByLabel: null,
    decidedAt: null,
    invalidatedReason: null,
    allowedActions: allowed,
    plan: {
      summary: [
        `Deployment #${d.number} of ${pub.applicationName ?? 'app'} on ${srv?.name ?? '?'}`,
      ],
      changes: [],
    },
  };
}

function wrappedDeployments(u: MockUser): ApprovalRequestView[] {
  // load the P3 inventory first: its load hook seeds the P4 store
  p3Internals.state();
  p4Internals.tick();
  // one approval request per deployment, even if a store holds a deployment twice
  const seen = new Set<string>();
  return p4Internals
    .state()
    .deployments.filter((d) => d.status === 'awaiting_approval')
    .filter((d) => !seen.has(d.id) && !!seen.add(d.id))
    .filter((d) =>
      ctx.hasPermFor(
        u as never,
        'apps.read',
        ctx.servers().find((x) => x.id === d.serverId),
      ),
    )
    .map((d) => wrapDeployment(d, u));
}

/** Forward to the existing deployment approve route so both paths update the same request. */
async function forwardDeploymentApprove(req: Request, depId: string, planHash: unknown) {
  const { mockFetch } = await import('./adapter');
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  for (const h of ['Authorization', 'X-Step-Up', 'X-Request-ID'])
    if (req.headers.get(h)) headers[h] = req.headers.get(h)!;
  const res = await mockFetch(
    `http://mock/api/v1/deployments/${encodeURIComponent(depId)}/approve`,
    { method: 'POST', headers, body: JSON.stringify({ planHash }) },
  );
  const json = (await res.json()) as {
    error?: { code: string; message: string; details?: unknown };
  };
  if (!res.ok)
    throw err(
      res.status,
      json.error?.code ?? 'ERROR',
      json.error?.message ?? 'failed',
      json.error?.details,
    );
}

// ---------------------------------------------------------------- routes

export function registerP13Routes(c: P3Ctx) {
  ctx = c;
  const { on, ok } = c;
  const needAdmin = (u: MockUser) => c.requirePerm(u as never, 'ai.admin');
  const needStepUp = (req: Request, u: MockUser, action: string, requestId: string) => {
    if (!c.checkStepUp(req, u)) {
      c.audit(u, action, null as never, 'denied', requestId);
      throw err(403, 'STEP_UP_REQUIRED', 'This action needs a fresh 2FA code (step-up).');
    }
  };
  const clientOf = (id: string) => {
    const x = s().clients.find((y) => y.id === id);
    if (!x) throw err(404, 'NOT_FOUND', 'MCP client not found');
    return x;
  };
  const toolsFor = (cl: ClientRec | null): McpToolView[] => {
    const allowed =
      cl && cl.status === 'active' ? toolsForScopes(MCP_TOOLS, cl.scopes).map((t) => t.name) : [];
    return MCP_TOOLS.map((t) => (cl ? { ...t, allowed: allowed.includes(t.name) } : { ...t }));
  };

  on('GET', '/mcp/server-info', ({ req, requestId }) => {
    needAdmin(c.currentUser(req));
    const info: McpServerInfo = {
      endpointUrl: MCP_URL,
      resource: MCP_URL,
      issuer: ISSUER,
      protocolVersions: ['2025-11-25', '2025-06-18', '2025-03-26'],
      transport: 'streamable_http',
      authMethods: ['client_credentials', 'authorization_code_pkce'],
      status: 'reachable',
      lastVerifiedAt: ago(95),
      limits: { requestsPerMinute: 60, mutationsPerMinute: 10, bodyLimitKiB: 256 },
    };
    return ok(requestId, info);
  });

  on('GET', '/mcp/clients', ({ req, url, requestId }) => {
    needAdmin(c.currentUser(req));
    const { slice, paginate } = c.paginate(s().clients.map(clientView), url);
    return ok(requestId, slice, 200, paginate);
  });

  on('GET', '/mcp/clients/:id', ({ req, params, requestId }) => {
    needAdmin(c.currentUser(req));
    return ok(requestId, clientView(clientOf(params[0]!)));
  });

  const parseInput = (body: Record<string, unknown>): McpClientInput => {
    const arr = (v: unknown) => (Array.isArray(v) ? v.map(String) : []);
    const i: McpClientInput = {
      name: String(body.name ?? '').trim(),
      kind: String(body.kind ?? '') as McpClientInput['kind'],
      grantTypes: arr(body.grantTypes) as McpClientInput['grantTypes'],
      redirectUris: arr(body.redirectUris),
      scopes: arr(body.scopes) as McpClientInput['scopes'],
      environments: arr(body.environments) as McpClientInput['environments'],
      serverGroupIds: arr(body.serverGroupIds),
    };
    const bad: Array<{ path: string; message: string }> = [];
    const notIn = (xs: readonly string[], v: string) => !xs.includes(v);
    if (notIn(MCP_CLIENT_KINDS, i.kind)) bad.push({ path: 'kind', message: 'Unknown kind' });
    if (i.grantTypes.some((g) => notIn(MCP_GRANT_TYPES, g)))
      bad.push({ path: 'grantTypes', message: 'Unknown grant type' });
    if (i.scopes.some((x) => notIn(MCP_SCOPES, x)))
      bad.push({ path: 'scopes', message: 'Unknown scope' });
    if (i.environments.some((x) => notIn(AI_ENVIRONMENTS, x)))
      bad.push({ path: 'environments', message: 'Unknown environment' });
    for (const e of validateClientInput(i)) bad.push({ path: e, message: e });
    if (bad.length) throw err(422, 'VALIDATION_FAILED', 'Validation failed', bad);
    return i;
  };

  on('POST', '/mcp/clients', ({ req, body, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    needAdmin(u);
    needStepUp(req, u, 'mcp.client.create', requestId);
    const i = parseInput(body);
    const secret = i.grantTypes.includes('client_credentials') ? `ppmcp_${rand(40)}` : null;
    const rec: ClientRec = {
      id: `01934f2a-a13c-7000-8000-${sha(rand(8)).slice(0, 12)}`,
      ...i,
      ownerUserId: u.id,
      status: 'active',
      createdAt: iso(Date.now()),
      revokedAt: null,
      disabledAt: null,
      lastUsedAt: null,
      secretRotatedAt: secret ? iso(Date.now()) : null,
      secretHash: secret ? sha(secret) : null,
    };
    s().clients.unshift(rec);
    save();
    c.audit(u, 'mcp.client.create', null as never, 'success', requestId);
    return ok(requestId, { client: clientView(rec), clientSecret: secret }, 201);
  });

  on('PATCH', '/mcp/clients/:id', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    needAdmin(u);
    const x = clientOf(params[0]!);
    if (x.status === 'revoked')
      throw err(409, 'CLIENT_REVOKED', 'A revoked client cannot be changed.');
    Object.assign(x, parseInput({ ...clientView(x), ...body }));
    save();
    c.audit(u, 'mcp.client.update', null as never, 'success', requestId);
    return ok(requestId, clientView(x));
  });

  on('POST', '/mcp/clients/:id/rotate-secret', ({ req, params, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    needAdmin(u);
    needStepUp(req, u, 'mcp.client.rotate_secret', requestId);
    const x = clientOf(params[0]!);
    if (x.status !== 'active')
      throw err(409, 'CLIENT_NOT_ACTIVE', 'Only an active client can rotate its secret.');
    if (!x.grantTypes.includes('client_credentials'))
      throw err(409, 'NO_SECRET', 'This client signs in with authorization_code + PKCE.');
    const secret = `ppmcp_${rand(40)}`;
    x.secretHash = sha(secret);
    x.secretRotatedAt = iso(Date.now());
    save();
    c.audit(u, 'mcp.client.rotate_secret', null as never, 'success', requestId);
    return ok(requestId, { client: clientView(x), clientSecret: secret });
  });

  on('POST', '/mcp/clients/:id/:action', ({ req, params, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    needAdmin(u);
    const action = params[1]!;
    if (!['disable', 'enable', 'revoke'].includes(action))
      throw err(404, 'NOT_FOUND', 'Unknown action');
    if (action !== 'enable') needStepUp(req, u, `mcp.client.${action}`, requestId);
    const x = clientOf(params[0]!);
    if (x.status === 'revoked') throw err(409, 'CLIENT_REVOKED', 'This client is already revoked.');
    if (action === 'enable' && x.status !== 'disabled')
      throw err(409, 'CLIENT_NOT_DISABLED', 'Only a disabled client can be enabled.');
    if (action === 'disable' && x.status !== 'active')
      throw err(409, 'CLIENT_NOT_ACTIVE', 'Only an active client can be disabled.');
    const cancelledDeployments: string[] = [];
    let invalidatedApprovals = 0;
    const now = iso(Date.now());
    if (action === 'enable') {
      x.status = 'active';
      x.disabledAt = null;
    } else {
      const verb = action === 'revoke' ? 'revoked' : 'disabled';
      x.status = verb;
      if (action === 'revoke') {
        x.revokedAt = now;
        x.secretHash = null;
      } else x.disabledAt = now;
      for (const a of s().approvals)
        if (a.requestedBy.id === x.id && a.status === 'pending') {
          a.status = 'invalidated';
          a.invalidatedReason = `The requesting client was ${verb} by ${u.displayName}.`;
          a.decidedAt = now;
          invalidatedApprovals++;
        }
      for (const j of s().jobs) {
        if (j.clientId !== x.id || jobOutcome(j.entries) !== 'in_progress') continue;
        // running deployments finish; anything not started is cancelled
        if (j.entries.some((e) => e.phase === 'running' || e.phase === 'verify')) continue;
        push(j, {
          phase: 'cancelled_by_revocation',
          at: now,
          actor: 'center',
          label: 'Ended: cancelled',
          detail: `Client ${verb} by ${u.displayName} before the deployment started; nothing ran`,
        });
        cancelledDeployments.push(j.deploymentId);
      }
    }
    save();
    c.audit(u, `mcp.client.${action}`, null as never, 'success', requestId);
    return ok(requestId, { client: clientView(x), cancelledDeployments, invalidatedApprovals });
  });

  on('GET', '/mcp/tools', ({ req, url, requestId }) => {
    needAdmin(c.currentUser(req));
    const cid = url.searchParams.get('clientId');
    const items = toolsFor(cid ? clientOf(cid) : null);
    return ok(requestId, items, 200, { page: 1, limit: items.length, total: items.length });
  });

  // ---------- policies
  const policyCheck = (clientId: string, env: string, tools: string[], mode: string) => {
    const cl = clientOf(clientId);
    const bad: Array<{ path: string; message: string }> = [];
    if (!(AI_ENVIRONMENTS as readonly string[]).includes(env))
      bad.push({ path: 'environment', message: 'Unknown environment' });
    else if (!cl.environments.includes(env as never))
      bad.push({ path: 'environment', message: 'The client is not allowed in this environment' });
    if (!(POLICY_MODES as readonly string[]).includes(mode))
      bad.push({ path: 'mode', message: 'Unknown mode' });
    const allowed = toolsForScopes(MCP_TOOLS, cl.scopes).map((t) => t.name as string);
    const extra = tools.filter((t) => !allowed.includes(t));
    if (extra.length)
      bad.push({ path: 'tools', message: `Outside the client’s scopes: ${extra.join(', ')}` });
    if (bad.length) throw err(422, 'VALIDATION_FAILED', 'Validation failed', bad);
  };
  const policyView = (p: AiPolicyView): AiPolicyView => ({
    ...p,
    createdByLabel: userLabel(p.createdBy),
  });

  on('GET', '/mcp/policies', ({ req, url, requestId }) => {
    needAdmin(c.currentUser(req));
    const cid = url.searchParams.get('clientId');
    const items = s()
      .policies.filter((p) => !cid || p.clientId === cid)
      .map(policyView);
    const { slice, paginate } = c.paginate(items, url);
    return ok(requestId, slice, 200, paginate);
  });

  on('POST', '/mcp/policies', ({ req, body, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    needAdmin(u);
    needStepUp(req, u, 'mcp.policy.create', requestId);
    const tools = Array.isArray(body.tools) ? body.tools.map(String) : [];
    const env = String(body.environment ?? '');
    const appId = body.applicationId ? String(body.applicationId) : null;
    policyCheck(String(body.clientId ?? ''), env, tools, String(body.mode ?? ''));
    if (
      s().policies.some(
        (p) => p.clientId === body.clientId && p.environment === env && p.applicationId === appId,
      )
    )
      throw err(409, 'POLICY_EXISTS', 'A policy for this client, environment and app exists.');
    let appName: string | null = null;
    if (appId) {
      try {
        appName = p3Internals.appOf(appId).name;
      } catch {
        appName = appId;
      }
    }
    const p: AiPolicyView = {
      id: `pol-${rand(8).toLowerCase()}`,
      clientId: String(body.clientId),
      environment: env as AiPolicyView['environment'],
      applicationId: appId,
      applicationName: appName,
      tools: tools as McpToolName[],
      mode: body.mode as AiPolicyView['mode'],
      createdBy: u.id,
      updatedAt: iso(Date.now()),
    };
    s().policies.push(p);
    save();
    c.audit(u, 'mcp.policy.create', null as never, 'success', requestId);
    return ok(requestId, policyView(p), 201);
  });

  on('PATCH', '/mcp/policies/:id', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    needAdmin(u);
    needStepUp(req, u, 'mcp.policy.update', requestId);
    const p = s().policies.find((x) => x.id === params[0]);
    if (!p) throw err(404, 'NOT_FOUND', 'Policy not found');
    const tools = Array.isArray(body.tools) ? body.tools.map(String) : p.tools;
    const mode = String(body.mode ?? p.mode);
    policyCheck(p.clientId, p.environment, tools, mode);
    p.tools = tools as McpToolName[];
    p.mode = mode as AiPolicyView['mode'];
    p.updatedAt = iso(Date.now());
    p.createdBy = u.id;
    save();
    c.audit(u, 'mcp.policy.update', null as never, 'success', requestId);
    return ok(requestId, policyView(p));
  });

  on('DELETE', '/mcp/policies/:id', ({ req, params, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    needAdmin(u);
    needStepUp(req, u, 'mcp.policy.delete', requestId);
    const before = s().policies.length;
    s().policies = s().policies.filter((x) => x.id !== params[0]);
    if (s().policies.length === before) throw err(404, 'NOT_FOUND', 'Policy not found');
    save();
    c.audit(u, 'mcp.policy.delete', null as never, 'success', requestId);
    return new Response(null, { status: 204, headers: { 'X-Request-ID': requestId } });
  });

  // ---------- invocations / timelines
  const invView = (i: InvRec): McpInvocationView => ({
    ...i,
    clientName: s().clients.find((x) => x.id === i.clientId)?.name ?? null,
  });
  on('GET', '/mcp/invocations', ({ req, url, requestId }) => {
    needAdmin(c.currentUser(req));
    const q = url.searchParams;
    const toolIn = q.get('tool[in]')?.split(',');
    const items = s()
      .invocations.filter((i) => !q.get('client_id') || i.clientId === q.get('client_id'))
      .filter((i) => !q.get('outcome') || i.outcome === q.get('outcome'))
      .filter((i) => !q.get('tool') || i.tool === q.get('tool'))
      .filter((i) => !toolIn || toolIn.includes(i.tool))
      .filter((i) => !q.get('resource_id') || i.resourceId === q.get('resource_id'))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map(invView);
    const { slice, paginate } = c.paginate(items, url);
    return ok(requestId, slice, 200, paginate);
  });
  on('GET', '/mcp/invocations/:id', ({ req, params, requestId }) => {
    needAdmin(c.currentUser(req));
    const i = s().invocations.find((x) => x.id === params[0]);
    if (!i) throw err(404, 'NOT_FOUND', 'Invocation not found');
    return ok(requestId, invView(i));
  });
  on('GET', '/deployments/:id/ai-timeline', ({ req, params, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    c.requirePerm(u as never, 'apps.read');
    tick();
    const j = s().jobs.find((x) => x.deploymentId === params[0]);
    if (!j) throw err(404, 'NOT_FOUND', 'Deployment not found');
    const cl = s().clients.find((x) => x.id === j.clientId);
    const a = s().approvals.find((x) => x.id === j.approvalId);
    const view: AiTimelineView = {
      deploymentId: j.deploymentId,
      requestedBy: { kind: 'mcp_client', id: j.clientId, label: cl ? `AI: ${cl.name}` : null },
      artifact: j.artifact,
      approval: a ? approvalView(a, u) : null,
      invocations: s()
        .invocations.filter((i) => i.resourceId === j.deploymentId)
        .map(invView),
      entries: [...j.entries].sort((x, y) => x.at.localeCompare(y.at)),
      applicationName: j.applicationName,
      serverName: j.serverName,
      environment: j.environment,
      clientStatus: cl?.status ?? null,
      logs: j.logs,
    };
    return ok(requestId, view);
  });

  // ---------- approvals
  on('GET', '/approvals', ({ req, url, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    c.requirePerm(u as never, 'apps.read');
    tick();
    const q = url.searchParams;
    const items = [...s().approvals.map((a) => approvalView(a, u)), ...wrappedDeployments(u)]
      .filter((a) => !q.get('status') || a.status === q.get('status'))
      .filter((a) => !q.get('environment') || a.environment === q.get('environment'))
      .filter((a) => !q.get('subject_type') || a.subjectType === q.get('subject_type'))
      .sort(
        (a, b) =>
          Number(b.status === 'pending') - Number(a.status === 'pending') ||
          b.createdAt.localeCompare(a.createdAt),
      );
    const { slice, paginate } = c.paginate(items, url);
    return ok(requestId, slice, 200, paginate);
  });

  const approvalOf = (u: MockUser, id: string): ApprovalRequestView => {
    if (id.startsWith(DEP_PREFIX)) {
      const d = wrappedDeployments(u).find((x) => x.id === id);
      if (!d) throw err(404, 'NOT_FOUND', 'Approval request not found');
      return d;
    }
    const a = s().approvals.find((x) => x.id === id);
    if (!a) throw err(404, 'NOT_FOUND', 'Approval request not found');
    return approvalView(a, u);
  };

  on('GET', '/approvals/:id', ({ req, params, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    c.requirePerm(u as never, 'apps.read');
    tick();
    return ok(requestId, approvalOf(u, params[0]!));
  });

  on('POST', '/approvals/:id/approve', async ({ req, params, body, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    tick();
    const id = params[0]!;
    if (id.startsWith(DEP_PREFIX)) {
      const view = approvalOf(u, id);
      await forwardDeploymentApprove(req, view.subjectId, body.planHash);
      return ok(requestId, {
        ...view,
        status: 'approved',
        decidedBy: u.id,
        decidedByLabel: u.displayName,
        decidedAt: iso(Date.now()),
        allowedActions: [],
      });
    }
    const a = s().approvals.find((x) => x.id === id);
    if (!a) throw err(404, 'NOT_FOUND', 'Approval request not found');
    const srv = ctx.servers().find((x) => x.id === a.target.serverId);
    c.requirePerm(u as never, 'approvals.decide', srv);
    const view = approvalView(a, u);
    if (a.requestedBy.kind === 'user' && a.requestedBy.id === u.id) {
      c.audit(u, 'approval.approve', srv as Server, 'denied', requestId);
      throw err(403, 'SELF_APPROVAL_FORBIDDEN', 'You requested this change; ask another person.');
    }
    if (a.requestedBy.kind === 'mcp_client' && view.clientOwnerUserId === u.id) {
      c.audit(u, 'approval.approve', srv as Server, 'denied', requestId);
      throw err(
        403,
        'SELF_APPROVAL_FORBIDDEN',
        'You own the AI client that requested this change; another person has to approve it.',
      );
    }
    needStepUp(req, u, 'approval.approve', requestId);
    if (a.status === 'invalidated')
      throw err(409, 'APPROVAL_INVALIDATED', a.invalidatedReason ?? 'Invalidated.');
    if (a.status === 'expired') throw err(409, 'APPROVAL_EXPIRED', 'This request expired.');
    if (a.status !== 'pending') throw err(409, 'APPROVAL_NOT_PENDING', `It is ${a.status}.`);
    if (body.planHash !== a.planHash)
      throw err(
        409,
        'PLAN_HASH_MISMATCH',
        'The plan changed since you reviewed it. Reload and review again.',
        { planHash: a.planHash },
      );
    const now = Date.now();
    a.status = 'approved';
    a.decidedBy = u.id;
    a.decidedAt = iso(now);
    a.decidedMs = now;
    const j = s().jobs.find((x) => x.deploymentId === a.subjectId);
    if (j)
      push(j, {
        phase: 'queued',
        at: iso(now),
        actor: 'human',
        label: 'Center authorized (human approval)',
        detail: `Approved by ${u.displayName} with 2FA (plan ${a.planHash.slice(0, 12)})`,
      });
    save();
    c.audit(u, 'approval.approve', srv as Server, 'success', requestId);
    return ok(requestId, approvalView(a, u));
  });

  on('POST', '/approvals/:id/reject', ({ req, params, body, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    tick();
    const id = params[0]!;
    const reason = String(body.reason ?? '').trim();
    if (reason.length < 1 || reason.length > 500)
      throw err(422, 'VALIDATION_FAILED', 'Validation failed', [
        { path: 'reason', message: 'A reason (1–500 characters) is required' },
      ]);
    if (id.startsWith(DEP_PREFIX))
      throw err(409, 'USE_DEPLOYMENT_CANCEL', 'Cancel this deployment from its page.');
    const a = s().approvals.find((x) => x.id === id);
    if (!a) throw err(404, 'NOT_FOUND', 'Approval request not found');
    const srv = ctx.servers().find((x) => x.id === a.target.serverId);
    c.requirePerm(u as never, 'approvals.decide', srv);
    if (a.status !== 'pending') throw err(409, 'APPROVAL_NOT_PENDING', `It is ${a.status}.`);
    a.status = 'rejected';
    a.rejectReason = reason;
    a.decidedBy = u.id;
    a.decidedAt = iso(Date.now());
    const j = s().jobs.find((x) => x.deploymentId === a.subjectId);
    if (j)
      push(j, {
        phase: 'cancelled',
        at: a.decidedAt,
        actor: 'human',
        label: 'Ended: cancelled',
        detail: `Approval rejected by ${u.displayName}: ${reason}`,
      });
    save();
    c.audit(u, 'approval.reject', srv as Server, 'success', requestId);
    return ok(requestId, approvalView(a, u));
  });

  // ---------- OAuth consent (the API's GET /oauth/authorize creates the request + redirects)
  const pendingConsent = (u: MockUser, id: string) => {
    const r = s().consents.find((x) => x.id === id);
    const cl = r && s().clients.find((x) => x.id === r.clientId);
    if (
      !r ||
      !cl ||
      r.status !== 'pending' ||
      Date.parse(r.expiresAt) <= Date.now() ||
      cl.ownerUserId !== u.id
    )
      throw err(404, 'NOT_FOUND', 'Authorization request not found');
    return { r, cl };
  };
  const stepUpScope = (x: string) => (MCP_STEP_UP_SCOPES as readonly string[]).includes(x);

  on('GET', '/oauth/authorize/requests/:id', ({ req, params, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    const { r, cl } = pendingConsent(u, params[0]!);
    const d: ConsentDetails = {
      id: r.id,
      client: { id: cl.id, name: cl.name, kind: cl.kind },
      owner: { id: cl.ownerUserId, displayName: userLabel(cl.ownerUserId) ?? '' },
      scopes: r.scopes as ConsentDetails['scopes'],
      environments: cl.environments,
      serverGroupIds: cl.serverGroupIds,
      redirectUri: r.redirectUri,
      resource: MCP_URL,
      stepUpRequired: r.scopes.some(stepUpScope),
      expiresAt: r.expiresAt,
      accessTokenTtlSec: 600,
      refreshTokenTtlSec: 7 * 24 * 3600,
    };
    return ok(requestId, d);
  });

  on('POST', '/oauth/authorize/decision', ({ req, body, requestId }) => {
    const u = c.currentUser(req) as MockUser;
    const { r, cl } = pendingConsent(u, String(body.requestId ?? ''));
    // like the API: state is optional (the Center echoes the stored one); when sent it must match
    if (body.state !== undefined && String(body.state) !== r.state)
      throw err(400, 'BAD_REQUEST', 'state mismatch');
    const target = new URL(r.redirectUri);
    target.searchParams.set('state', r.state);
    target.searchParams.set('iss', ISSUER);
    if (body.approve !== true || cl.status !== 'active') {
      r.status = 'denied';
      target.searchParams.set('error', 'access_denied');
      c.audit(u, 'oauth.consent.deny', null as never, 'success', requestId);
    } else {
      if (r.scopes.some(stepUpScope)) needStepUp(req, u, 'oauth.consent.grant', requestId);
      r.status = 'approved';
      target.searchParams.set('code', `mock_code_${rand(24)}`);
      cl.lastUsedAt = iso(Date.now());
      c.audit(u, 'oauth.consent.grant', null as never, 'success', requestId);
    }
    save();
    return ok(requestId, { redirectTo: target.toString() });
  });
}

export const p13Internals = { state: () => s(), tick: () => tick(), MCP_URL };
