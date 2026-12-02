/**
 * Pure P13 UI rules: scope → plain-language group + risk, client and approval state tones, who may
 * approve what (never the requester, never the owner of the requesting AI client, never anything
 * that is not pending), the AI job timeline with "AI proposed" vs "Center authorized / executed /
 * verified" actors, copy-safe connection snippets (no secret can reach them: they never take one)
 * and display-side redaction. The Center enforces all of this again; the UI only mirrors it.
 */
import type { Tone } from '@/components/ui/badge';
import type { MessageKey } from '@/i18n/en';
import { MCP_STEP_UP_SCOPES } from './api/p13-types';
import type {
  AiTimelineEntry,
  ApprovalRequestView,
  ApprovalStatus,
  McpClientInput,
  McpClientStatus,
  McpClientView,
  McpScope,
  McpServerInfo,
  McpToolView,
  PolicyMode,
  ToolRisk,
} from './api/p13-types';

/** The seven pipeline stages before the end state (contract §6). */
export const AI_STAGES = [
  'requested',
  'planning',
  'validation',
  'awaiting_approval',
  'queued',
  'running',
  'verify',
] as const;
export type AiStage = (typeof AI_STAGES)[number];

// ---------------------------------------------------------------- scopes

export const SCOPE_GROUPS = ['fleet', 'deploy', 'observe', 'firewall', 'software'] as const;
export type ScopeGroup = (typeof SCOPE_GROUPS)[number];

export const SCOPE_INFO: Record<McpScope, { risk: ToolRisk; group: ScopeGroup }> = {
  'fleet:read': { risk: 'READ', group: 'fleet' },
  'network:read': { risk: 'READ', group: 'fleet' },
  'ssh:read': { risk: 'READ', group: 'fleet' },
  'deploy:read': { risk: 'READ', group: 'deploy' },
  'jobs:read': { risk: 'READ', group: 'deploy' },
  'approvals:request': { risk: 'LOW', group: 'deploy' },
  'deploy:uat': { risk: 'HIGH', group: 'deploy' },
  'deploy:production:request': { risk: 'HIGH', group: 'deploy' },
  'monitoring:read': { risk: 'READ', group: 'observe' },
  'logs:read': { risk: 'READ', group: 'observe' },
  'firewall:read': { risk: 'READ', group: 'firewall' },
  'firewall:plan': { risk: 'LOW', group: 'firewall' },
  'backups:read': { risk: 'READ', group: 'software' },
  'plugins:read': { risk: 'READ', group: 'software' },
  'runtimes:read': { risk: 'READ', group: 'software' },
};

const RISK_ORDER: Record<ToolRisk, number> = { READ: 0, LOW: 1, HIGH: 2, DESTRUCTIVE: 3 };

/** Unknown scopes are shown as HIGH: never understate what a client could do. */
export const scopeRisk = (s: string): ToolRisk => SCOPE_INFO[s as McpScope]?.risk ?? 'HIGH';
export const scopeGroup = (s: string): ScopeGroup | null =>
  SCOPE_INFO[s as McpScope]?.group ?? null;
export const scopeLabelKey = (s: string): MessageKey =>
  (SCOPE_INFO[s as McpScope] ? `p13.scope.${s}` : 'p13.scope.unknown') as MessageKey;

export function highestRisk(scopes: readonly string[]): ToolRisk {
  return scopes.reduce<ToolRisk>(
    (acc, s) => (RISK_ORDER[scopeRisk(s)] > RISK_ORDER[acc] ? scopeRisk(s) : acc),
    'READ',
  );
}

export const RISK_TONE: Record<ToolRisk, Tone> = {
  READ: 'ok',
  LOW: 'info',
  HIGH: 'warn',
  DESTRUCTIVE: 'crit',
};

export const isProductionScope = (s: string) => s === 'deploy:production:request';
/** Scopes whose consent needs a fresh 2FA code (shared MCP_STEP_UP_SCOPES: the deploy:* writes). */
export const consentNeedsStepUp = (scopes: readonly string[]) =>
  scopes.some((s) => (MCP_STEP_UP_SCOPES as readonly string[]).includes(s));

export function groupScopes(scopes: readonly string[]): Array<[ScopeGroup | 'other', string[]]> {
  const out: Array<[ScopeGroup | 'other', string[]]> = [];
  for (const g of SCOPE_GROUPS) {
    const xs = scopes.filter((s) => scopeGroup(s) === g);
    if (xs.length) out.push([g, xs]);
  }
  const other = scopes.filter((s) => !scopeGroup(s));
  if (other.length) out.push(['other', other]);
  return out;
}

// ---------------------------------------------------------------- clients

export const CLIENT_STATUS_TONE: Record<McpClientStatus, Tone> = {
  active: 'ok',
  disabled: 'off',
  revoked: 'crit',
};

export type ClientAction = 'rotate' | 'disable' | 'enable' | 'revoke';

/** Revoked is final; a disabled client can be enabled again; only secret clients rotate. */
export function clientActions(
  c: Pick<McpClientView, 'status' | 'grantTypes'>,
): readonly ClientAction[] {
  if (c.status === 'revoked') return [];
  const rotate: ClientAction[] = c.grantTypes.includes('client_credentials') ? ['rotate'] : [];
  return c.status === 'active' ? [...rotate, 'disable', 'revoke'] : ['enable', 'revoke'];
}

export type ClientInputError =
  | 'name'
  | 'grantTypes'
  | 'redirectUris'
  | 'redirectUriInvalid'
  | 'scopes'
  | 'environments'
  | 'prodScopeNeedsProd'
  | 'uatScopeNeedsUat';

/** Loopback http (any port) or https only, no fragments (contract §1). */
export function redirectUriOk(u: string): boolean {
  let url: URL;
  try {
    url = new URL(u);
  } catch {
    return false;
  }
  if (url.hash || url.username || url.password) return false;
  if (url.protocol === 'https:') return true;
  return url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
}

export function validateClientInput(i: McpClientInput): ClientInputError[] {
  const e: ClientInputError[] = [];
  if (!i.name.trim() || i.name.trim().length > 64) e.push('name');
  if (i.grantTypes.length === 0) e.push('grantTypes');
  if (i.grantTypes.includes('authorization_code')) {
    if (i.redirectUris.length === 0) e.push('redirectUris');
    else if (!i.redirectUris.every(redirectUriOk)) e.push('redirectUriInvalid');
  }
  if (i.scopes.length === 0) e.push('scopes');
  if (i.environments.length === 0) e.push('environments');
  if (i.scopes.includes('deploy:production:request') && !i.environments.includes('production'))
    e.push('prodScopeNeedsProd');
  if (
    i.scopes.includes('deploy:uat') &&
    !i.environments.some((x) => x === 'uat' || x === 'development')
  )
    e.push('uatScopeNeedsUat');
  return e;
}

/** Tools a client's scopes reach (policies can only narrow this). */
export const toolsForScopes = (tools: readonly McpToolView[], scopes: readonly string[]) =>
  tools.filter((t) => t.scopes.some((s) => scopes.includes(s)));

export const POLICY_MODE_TONE: Record<PolicyMode, Tone> = {
  active: 'ok',
  dry_run: 'info',
  disabled: 'off',
};

// ---------------------------------------------------------------- approvals

export const APPROVAL_STATUS_TONE: Record<ApprovalStatus, Tone> = {
  pending: 'warn',
  approved: 'info',
  rejected: 'off',
  expired: 'stale',
  invalidated: 'crit',
  consumed: 'ok',
};

export const isAiRequest = (a: Pick<ApprovalRequestView, 'requestedBy'>) =>
  a.requestedBy.kind === 'mcp_client';

export type ApproveBlock =
  | 'notPending'
  | 'expired'
  | 'noPermission'
  | 'requester'
  | 'owner'
  | 'serverDenied'
  | 'aiPrincipal'
  | 'noMfa';

export interface ApprovalGate {
  /** an approve control is rendered at all (never for invalidated / decided requests) */
  showApprove: boolean;
  canApprove: boolean;
  canReject: boolean;
  block: ApproveBlock | null;
}

export interface Approver {
  id: string;
  permissions: readonly string[];
  mfaEnabled: boolean;
  /** an MCP principal can never approve (AI_CANNOT_APPROVE) */
  kind?: 'user' | 'mcp_client';
}

/**
 * Who may approve: a person (never an AI principal) with approvals.decide and 2FA, who is neither
 * the requester nor the owner of the requesting AI client, on a pending request that has not
 * expired, and only if the Center's `allowedActions` include `approve`.
 */
export function approvalGate(
  a: Pick<
    ApprovalRequestView,
    'status' | 'expiresAt' | 'requestedBy' | 'clientOwnerUserId' | 'allowedActions'
  >,
  me: Approver | null | undefined,
  now = Date.now(),
): ApprovalGate {
  const pending = a.status === 'pending';
  const expired = pending && Date.parse(a.expiresAt) <= now;
  const showApprove = pending && !expired;
  const serverReject = (a.allowedActions ?? []).includes('reject');
  const out = (block: ApproveBlock | null, canReject = false): ApprovalGate => ({
    showApprove,
    canApprove: block === null,
    canReject: canReject && serverReject,
    block,
  });
  if (!pending) return out('notPending');
  if (expired) return out('expired');
  if (!me || me.kind === 'mcp_client') return out('aiPrincipal');
  if (!me.permissions.includes('approvals.decide')) return out('noPermission');
  if (a.requestedBy.kind === 'user' && a.requestedBy.id === me.id) return out('requester');
  if (a.requestedBy.kind === 'mcp_client' && a.clientOwnerUserId === me.id)
    return out('owner', true);
  if (!(a.allowedActions ?? []).includes('approve')) return out('serverDenied', true);
  if (!me.mfaEnabled) return out('noMfa', true);
  return out(null, true);
}

export const APPROVE_BLOCK_KEY: Record<ApproveBlock, MessageKey> = {
  notPending: 'p13.appr.block.notPending',
  expired: 'p13.appr.block.expired',
  noPermission: 'p13.appr.block.noPermission',
  requester: 'p13.appr.block.requester',
  owner: 'p13.appr.block.owner',
  serverDenied: 'p13.appr.block.serverDenied',
  aiPrincipal: 'p13.appr.block.ai',
  noMfa: 'p13.appr.block.noMfa',
};

export interface Countdown {
  expired: boolean;
  totalSec: number;
  label: string;
}

export function countdown(expiresAt: string, now = Date.now()): Countdown {
  const totalSec = Math.max(0, Math.floor((Date.parse(expiresAt) - now) / 1000));
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  return {
    expired: totalSec <= 0,
    totalSec,
    label: m >= 60 ? `${Math.floor(m / 60)}h ${m % 60}m` : `${m}:${String(s).padStart(2, '0')}`,
  };
}

export const shortHash = (h: string | null | undefined, n = 12) =>
  h ? (h.startsWith('sha256:') ? `sha256:${h.slice(7, 7 + n)}` : h.slice(0, n)) : '';

// ---------------------------------------------------------------- AI job timeline

export type TimelineActor =
  'ai_proposed' | 'center_authorized' | 'human' | 'center_executed' | 'center_verified' | 'center';

/** Center-side wording per stage ("AI proposed" only ever comes from an `ai` entry). */
const CENTER_ACTOR: Record<AiStage, TimelineActor> = {
  requested: 'center',
  planning: 'center',
  validation: 'center_authorized',
  awaiting_approval: 'center',
  queued: 'center_authorized',
  running: 'center_executed',
  verify: 'center_verified',
};

export type JobOutcome =
  'in_progress' | 'completed' | 'failed' | 'rollback' | 'cancelled' | 'cancelled_by_revocation';
const TERMINAL: readonly string[] = [
  'completed',
  'failed',
  'rollback',
  'cancelled',
  'cancelled_by_revocation',
];

/** The job's end state is only ever what the Center reported; never inferred as "completed". */
export function jobOutcome(entries: readonly Pick<AiTimelineEntry, 'phase'>[]): JobOutcome {
  const t = [...entries].reverse().find((e) => TERMINAL.includes(e.phase));
  return (t?.phase as JobOutcome | undefined) ?? 'in_progress';
}

export interface TimelineRow {
  stage: AiStage | 'terminal';
  state: 'done' | 'current' | 'pending' | 'skipped' | 'failed' | 'cancelled';
  actor: TimelineActor;
  label: string | null;
  at: string | null;
  detail: string | null;
  outcome?: JobOutcome;
}

const actorOf = (stage: AiStage, e: Pick<AiTimelineEntry, 'actor'>): TimelineActor =>
  e.actor === 'ai' ? 'ai_proposed' : e.actor === 'human' ? 'human' : CENTER_ACTOR[stage];

/**
 * Seven stages + the end state from the Center's timeline entries. A stage the job never reached
 * is `skipped` once it ended (e.g. no approval for a UAT deploy, everything after a cancellation)
 * and `pending` while it runs; the last reached stage is `current` while running, `failed` after
 * a failure/rollback, `cancelled` after a cancellation. An invalidated or rejected approval marks
 * the approval stage failed.
 */
export function timelineRows(entries: readonly AiTimelineEntry[]): TimelineRow[] {
  const outcome = jobOutcome(entries);
  const ended = outcome !== 'in_progress';
  const sorted = [...entries].sort((a, b) => a.at.localeCompare(b.at));
  const reached = AI_STAGES.filter((st) => sorted.some((e) => e.phase === st));
  const last = reached.at(-1);
  const rows: TimelineRow[] = AI_STAGES.map((stage) => {
    const e = [...sorted].reverse().find((x) => x.phase === stage);
    if (!e)
      return {
        stage,
        state: ended ? 'skipped' : 'pending',
        actor: CENTER_ACTOR[stage],
        label: null,
        at: null,
        detail: null,
      };
    let state: TimelineRow['state'] = 'done';
    if (stage === last) {
      if (!ended) state = 'current';
      else if (outcome === 'cancelled' || outcome === 'cancelled_by_revocation')
        state = 'cancelled';
      else if (outcome === 'failed' || outcome === 'rollback') state = 'failed';
    }
    if (stage === 'awaiting_approval' && /invalidated|rejected|expired/i.test(e.detail ?? ''))
      state = 'failed';
    return {
      stage,
      state,
      actor: actorOf(stage, e),
      label: e.label,
      at: e.at,
      detail: e.detail ?? null,
    };
  });
  const end = [...sorted].reverse().find((e) => TERMINAL.includes(e.phase));
  rows.push({
    stage: 'terminal',
    state: !ended
      ? 'pending'
      : outcome === 'completed'
        ? 'done'
        : outcome === 'cancelled' || outcome === 'cancelled_by_revocation'
          ? 'cancelled'
          : 'failed',
    actor:
      outcome === 'completed'
        ? 'center_verified'
        : outcome === 'failed' || outcome === 'rollback'
          ? 'center_executed'
          : 'center',
    label: end?.label ?? null,
    at: end?.at ?? null,
    detail: end?.detail ?? null,
    outcome,
  });
  return rows;
}

export const ACTOR_KEY: Record<TimelineActor, MessageKey> = {
  ai_proposed: 'p13.actor.aiProposed',
  center_authorized: 'p13.actor.centerAuthorized',
  human: 'p13.actor.human',
  center_executed: 'p13.actor.centerExecuted',
  center_verified: 'p13.actor.centerVerified',
  center: 'p13.actor.center',
};

export const JOB_OUTCOME_TONE: Record<JobOutcome, Tone> = {
  in_progress: 'info',
  completed: 'ok',
  failed: 'crit',
  rollback: 'warn',
  cancelled: 'off',
  cancelled_by_revocation: 'off',
};

// ---------------------------------------------------------------- connection snippets

export const SECRET_PLACEHOLDER = '$PPANEL_MCP_CLIENT_SECRET';
export const TOKEN_PLACEHOLDER = '$PPANEL_MCP_TOKEN';

export interface Snippets {
  claudeCode: string;
  codex: string;
  generic: string;
  token: string;
}

/**
 * Copy-safe snippets. They are built only from public connection data and a client's id/scopes:
 * the function has no secret parameter, so a secret can't end up in them. Credentials are env-var
 * placeholders the user fills from their own secret store.
 */
export function buildSnippets(
  info: Pick<McpServerInfo, 'endpointUrl' | 'issuer' | 'resource'>,
  client?: Pick<McpClientView, 'id' | 'scopes' | 'grantTypes'> | null,
): Snippets {
  const url = info.endpointUrl;
  const oauthOnly = client ? !client.grantTypes.includes('client_credentials') : false;
  // pPanel has no dynamic client registration: Claude Code must be given the client id, and the client's
  // redirect URI must be http://localhost:33418/callback. A client_credentials token lasts ≤ 10 min, so a header
  // baked into Claude Code's config would stop working; such clients get a pointer instead (0.9.0-rc.4).
  const claudeCode = oauthOnly
    ? [
        `claude mcp add --transport http ppanel ${url} \\`,
        `  --client-id "${client?.id ?? '<CLIENT_ID>'}" --callback-port 33418`,
        `# redirect URI of this client: http://localhost:33418/callback`,
        `# then run /mcp in Claude Code and sign in through the browser (OAuth + PKCE)`,
      ].join('\n')
    : [
        `# Claude Code: create a browser sign-in (authorization_code) client for ${url}`,
        `# client_credentials tokens expire within 10 minutes, so do not paste one into Claude Code's config.`,
        `# Use the Codex / generic snippets or the token command below for scripts.`,
      ].join('\n');
  const codex = [
    '# ~/.codex/config.toml',
    '[mcp_servers.ppanel]',
    `url = "${url}"`,
    oauthOnly
      ? '# sign in with: codex mcp login ppanel'
      : 'bearer_token_env_var = "PPANEL_MCP_TOKEN"',
  ].join('\n');
  const generic = JSON.stringify(
    {
      mcpServers: {
        ppanel: {
          type: 'http',
          url,
          headers: { Authorization: `Bearer ${TOKEN_PLACEHOLDER}` },
        },
      },
    },
    null,
    2,
  );
  const scope = client?.scopes.join(' ') ?? 'fleet:read';
  const token = [
    `curl -sS -X POST ${info.issuer}/token \\`,
    `  -d grant_type=client_credentials \\`,
    `  -d client_id=${client?.id ?? '<CLIENT_ID>'} \\`,
    `  --data-urlencode client_secret="${SECRET_PLACEHOLDER}" \\`,
    `  --data-urlencode resource=${info.resource} \\`,
    `  --data-urlencode scope="${scope}"`,
  ].join('\n');
  return { claudeCode, codex, generic, token };
}

// ---------------------------------------------------------------- redaction

const SECRET_KEY_RE =
  /(secret|token|password|passwd|authorization|cookie|private_?key|api_?key|credential|bearer)/i;
const SECRET_VALUE_RE = /(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|ppmcp_[A-Za-z0-9]{8,})/;
export const REDACTED = '[REDACTED]';

/**
 * Defence in depth for displayed tool inputs/outputs: the Center already redacts; anything that
 * still looks like a credential (by key or by value) is masked before rendering.
 */
export function redactForDisplay(v: unknown, key = ''): unknown {
  if (key && SECRET_KEY_RE.test(key) && !/idempotency/i.test(key)) return REDACTED;
  if (typeof v === 'string') return SECRET_VALUE_RE.test(v) ? REDACTED : v;
  if (Array.isArray(v)) return v.map((x) => redactForDisplay(x));
  if (v && typeof v === 'object')
    return Object.fromEntries(
      Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, redactForDisplay(x, k)]),
    );
  return v;
}
