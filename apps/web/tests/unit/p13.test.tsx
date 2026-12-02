import { describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import { useState } from 'react';
import { QueryClient } from '@tanstack/react-query';
import { en, type MessageKey } from '@/i18n/en';
import { th } from '@/i18n/th';
import {
  MCP_SCOPES,
  type AiTimelineEntry,
  type ApprovalRequestView,
  type McpClientInput,
} from '@/lib/api/p13-types';
import {
  ACTOR_KEY,
  AI_STAGES,
  jobOutcome,
  REDACTED,
  SECRET_PLACEHOLDER,
  approvalGate,
  buildSnippets,
  clientActions,
  consentNeedsStepUp,
  countdown,
  groupScopes,
  highestRisk,
  redactForDisplay,
  redirectUriOk,
  scopeLabelKey,
  scopeRisk,
  timelineRows,
  validateClientInput,
} from '@/lib/p13-gates';
import { ScopeGroups } from '@/components/p13/bits';
import { OneTimeSecretPanel, useOneTimeSecret } from '@/components/p13/one-time-secret';
import { AiTimeline } from '@/components/p13/jobs-tab';
import { safeRedirect } from '@/components/p13/consent-view';
import { renderWith } from './test-utils';

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(''),
  usePathname: () => '/ai-mcp',
}));

const NOW = Date.parse('2026-11-30T10:00:00Z');
const approval = (over: Partial<ApprovalRequestView> = {}): ApprovalRequestView => ({
  id: 'apr-1',
  subjectType: 'deployment',
  subjectId: 'dep-1',
  requestedBy: { kind: 'mcp_client', id: 'mcp-1', label: 'AI: Claude Code' },
  clientOwnerUserId: 'owner',
  clientOwnerLabel: 'Owner',
  environment: 'production',
  target: { serverId: 's', serverName: 'app-prod-01', applicationId: 'a', applicationName: 'web' },
  action: 'deploy',
  artifact: {
    image: 'r/web@sha256:' + 'a'.repeat(64),
    commitSha: 'b'.repeat(40),
    composeVersion: null,
  },
  expectedVersion: null,
  planHash: 'c'.repeat(64),
  risk: 'HIGH',
  status: 'pending',
  reason: null,
  expiresAt: new Date(NOW + 30 * 60e3).toISOString(),
  createdAt: new Date(NOW - 60e3).toISOString(),
  decidedBy: null,
  decidedAt: null,
  invalidatedReason: null,
  allowedActions: ['approve', 'reject'],
  ...over,
});
const approver = (
  id: string,
  over: Partial<{ permissions: string[]; mfaEnabled: boolean }> = {},
) => ({
  id,
  permissions: ['apps.read', 'approvals.decide'],
  mfaEnabled: true,
  ...over,
});

describe('scope → plain language + risk', () => {
  it('every contract scope has a plain-language EN + TH explanation and a risk', () => {
    for (const s of MCP_SCOPES) {
      const k = scopeLabelKey(s);
      expect(k).not.toBe('p13.scope.unknown');
      expect(en[k]).toBeTruthy();
      expect(th[k]).toBeTruthy();
      expect(['READ', 'LOW', 'HIGH']).toContain(scopeRisk(s));
    }
  });
  it('classifies deploy scopes HIGH, plans LOW, reads READ, unknown HIGH', () => {
    expect(scopeRisk('deploy:uat')).toBe('HIGH');
    expect(scopeRisk('deploy:production:request')).toBe('HIGH');
    expect(scopeRisk('firewall:plan')).toBe('LOW');
    expect(scopeRisk('approvals:request')).toBe('LOW');
    expect(scopeRisk('logs:read')).toBe('READ');
    expect(scopeRisk('root:shell')).toBe('HIGH');
    expect(scopeLabelKey('root:shell')).toBe('p13.scope.unknown');
    expect(highestRisk(['fleet:read', 'firewall:plan'])).toBe('LOW');
    expect(highestRisk(['fleet:read', 'deploy:uat'])).toBe('HIGH');
    expect(highestRisk([])).toBe('READ');
  });
  it('groups scopes by area and keeps unknown ones visible', () => {
    const g = groupScopes(['logs:read', 'deploy:uat', 'fleet:read', 'weird']);
    expect(g.map(([k]) => k)).toEqual(['fleet', 'deploy', 'observe', 'other']);
  });
  it('renders grouped scopes with their risk badge and meaning', () => {
    renderWith(<ScopeGroups scopes={['fleet:read', 'deploy:production:request']} />);
    expect(screen.getByText(en['p13.scope.deploy:production:request'])).toBeTruthy();
    const row = document.querySelector('[data-scope="deploy:production:request"] [data-risk]');
    expect(row?.getAttribute('data-risk')).toBe('HIGH');
  });
  it('consent step-up for the deploy:* write scopes (shared MCP_STEP_UP_SCOPES)', () => {
    expect(consentNeedsStepUp(['fleet:read'])).toBe(false);
    expect(consentNeedsStepUp(['fleet:read', 'deploy:read'])).toBe(false);
    expect(consentNeedsStepUp(['deploy:uat'])).toBe(true);
    expect(consentNeedsStepUp(['deploy:production:request'])).toBe(true);
  });
});

describe('approve gating', () => {
  it('a different human approver with approvals.decide + MFA may approve an AI request', () => {
    const g = approvalGate(approval(), approver('someone'), NOW);
    expect(g).toEqual({ showApprove: true, canApprove: true, canReject: true, block: null });
  });
  it('the owner of the requesting AI client may not approve it', () => {
    const g = approvalGate(approval(), approver('owner'), NOW);
    expect(g.canApprove).toBe(false);
    expect(g.block).toBe('owner');
  });
  it('the requesting user may not approve their own request', () => {
    const a = approval({
      requestedBy: { kind: 'user', id: 'u1', label: 'U1' },
      clientOwnerUserId: null,
    });
    expect(approvalGate(a, approver('u1'), NOW).block).toBe('requester');
    expect(approvalGate(a, approver('u2'), NOW).canApprove).toBe(true);
  });
  it('an AI principal can never approve', () => {
    const g = approvalGate(approval(), { ...approver('x'), kind: 'mcp_client' }, NOW);
    expect(g.block).toBe('aiPrincipal');
    expect(g.canApprove).toBe(false);
  });
  it('no approve control at all for invalidated / expired / consumed / rejected', () => {
    for (const status of ['invalidated', 'expired', 'consumed', 'rejected', 'approved'] as const) {
      const g = approvalGate(approval({ status }), approver('someone'), NOW);
      expect(g.showApprove).toBe(false);
      expect(g.canApprove).toBe(false);
    }
    const late = approvalGate(
      approval({ expiresAt: new Date(NOW - 1).toISOString() }),
      approver('x'),
      NOW,
    );
    expect(late).toMatchObject({ showApprove: false, canApprove: false, block: 'expired' });
  });
  it('needs approvals.decide and MFA', () => {
    expect(approvalGate(approval(), approver('x', { permissions: ['apps.read'] }), NOW).block).toBe(
      'noPermission',
    );
    expect(approvalGate(approval(), approver('x', { mfaEnabled: false }), NOW).block).toBe('noMfa');
  });
  it('the Center decides: no `approve` in allowedActions blocks it (owner unknown to the UI)', () => {
    const g = approvalGate(
      approval({ clientOwnerUserId: undefined, allowedActions: ['reject'] }),
      approver('someone'),
      NOW,
    );
    expect(g).toMatchObject({ canApprove: false, block: 'serverDenied', canReject: true });
  });
  it('countdown', () => {
    expect(countdown(new Date(NOW + 125_000).toISOString(), NOW).label).toBe('2:05');
    expect(countdown(new Date(NOW - 5).toISOString(), NOW).expired).toBe(true);
  });
});

describe('clients', () => {
  const base: McpClientInput = {
    name: 'bot',
    kind: 'custom',
    grantTypes: ['client_credentials'],
    redirectUris: [],
    scopes: ['fleet:read'],
    environments: ['uat'],
    serverGroupIds: [],
  };
  it('validates input like the API', () => {
    expect(validateClientInput(base)).toEqual([]);
    expect(validateClientInput({ ...base, name: ' ' })).toContain('name');
    expect(validateClientInput({ ...base, grantTypes: ['authorization_code'] })).toContain(
      'redirectUris',
    );
    expect(
      validateClientInput({
        ...base,
        grantTypes: ['authorization_code'],
        redirectUris: ['http://evil.example/cb'],
      }),
    ).toContain('redirectUriInvalid');
    expect(validateClientInput({ ...base, scopes: ['deploy:production:request'] })).toContain(
      'prodScopeNeedsProd',
    );
    expect(
      validateClientInput({ ...base, scopes: ['deploy:uat'], environments: ['production'] }),
    ).toContain('uatScopeNeedsUat');
  });
  it('redirect URIs: loopback http or https only, no fragment', () => {
    expect(redirectUriOk('http://127.0.0.1:1455/callback')).toBe(true);
    expect(redirectUriOk('http://localhost/cb')).toBe(true);
    expect(redirectUriOk('https://app.example.com/cb')).toBe(true);
    expect(redirectUriOk('http://app.example.com/cb')).toBe(false);
    expect(redirectUriOk('https://app.example.com/cb#x')).toBe(false);
    expect(redirectUriOk('javascript:alert(1)')).toBe(false);
  });
  it('actions per status: revoked is final, only secret clients rotate', () => {
    expect(clientActions({ status: 'active', grantTypes: ['client_credentials'] })).toEqual([
      'rotate',
      'disable',
      'revoke',
    ]);
    expect(clientActions({ status: 'active', grantTypes: ['authorization_code'] })).toEqual([
      'disable',
      'revoke',
    ]);
    expect(clientActions({ status: 'disabled', grantTypes: ['client_credentials'] })).toEqual([
      'enable',
      'revoke',
    ]);
    expect(clientActions({ status: 'revoked', grantTypes: ['client_credentials'] })).toEqual([]);
  });
});

describe('copy-safe snippets', () => {
  const info = {
    endpointUrl: 'https://panel.example.lab/mcp',
    issuer: 'https://panel.example.lab/api/v1/oauth',
    resource: 'https://panel.example.lab/mcp',
  };
  it('contain the endpoint and placeholders, never a secret', () => {
    const secret = 'ppmcp_THISisAsecretVALUE1234567890abcdef';
    const client = {
      id: 'mcp-1',
      scopes: ['fleet:read' as const],
      grantTypes: ['client_credentials' as const],
    };
    const s = buildSnippets(info, client);
    for (const v of Object.values(s)) {
      expect(v).not.toContain(secret);
      expect(v).not.toMatch(/ppmcp_[A-Za-z0-9]{8,}/);
      expect(v).not.toMatch(/eyJ[A-Za-z0-9_-]{8,}/);
    }
    expect(s.claudeCode).toContain(info.endpointUrl);
    // a client_credentials token must not be baked into Claude Code's config
    expect(s.claudeCode).not.toMatch(/--header/);
    expect(s.token).toContain(SECRET_PLACEHOLDER);
    expect(s.token).toContain('client_id=mcp-1');
    expect(JSON.parse(s.generic).mcpServers.ppanel.url).toBe(info.endpointUrl);
    // the builder has no way to receive a secret at all
    expect(buildSnippets.length).toBe(2);
  });
  it('browser-sign-in clients get the OAuth flow instead of a bearer header', () => {
    const s = buildSnippets(info, {
      id: 'c',
      scopes: ['fleet:read'],
      grantTypes: ['authorization_code'],
    });
    expect(s.claudeCode).not.toContain('Authorization');
    expect(s.claudeCode).toContain('--client-id "c" --callback-port 33418');
    expect(s.codex).toContain('codex mcp login');
  });
});

describe('one-time secret', () => {
  function Harness() {
    const s = useOneTimeSecret();
    const [qc] = useState(() => new QueryClient());
    return (
      <div>
        <button
          type="button"
          onClick={() =>
            s.reveal({ clientId: 'mcp-x', clientName: 'Bot', secret: 'ppmcp_secretVALUEonce' })
          }
        >
          reveal
        </button>
        <span data-testid="cache-size">{qc.getQueryCache().getAll().length}</span>
        {s.revealed && <OneTimeSecretPanel revealed={s.revealed} onDone={s.clear} />}
      </div>
    );
  }
  it('is shown once, then cleared from the DOM and state', () => {
    renderWith(<Harness />);
    expect(screen.queryByTestId('secret-value')).toBeNull();
    fireEvent.click(screen.getByText('reveal'));
    expect(screen.getByTestId('secret-value').textContent).toBe('ppmcp_secretVALUEonce');
    fireEvent.click(screen.getByTestId('secret-done'));
    expect(screen.queryByTestId('one-time-secret')).toBeNull();
    expect(document.body.textContent).not.toContain('ppmcp_secretVALUEonce');
    expect(JSON.stringify(window.sessionStorage)).not.toContain('ppmcp_secretVALUEonce');
    expect(JSON.stringify(window.localStorage)).not.toContain('ppmcp_secretVALUEonce');
  });
  it('authorization_code clients: no secret block', () => {
    renderWith(
      <OneTimeSecretPanel
        revealed={{ clientId: 'c', clientName: 'C', secret: null }}
        onDone={() => {}}
      />,
    );
    expect(screen.queryByTestId('secret-value')).toBeNull();
    expect(screen.getByText(en['p13.secret.noSecret'])).toBeTruthy();
  });
});

describe('display redaction', () => {
  it('masks secret-looking keys and values but keeps idempotency keys', () => {
    const out = redactForDisplay({
      applicationId: 'a',
      registryPassword: 'hunter2',
      headers: { Authorization: 'Bearer x' },
      idempotencyKey: 'rel-1',
      note: 'token eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.sig',
      list: ['ppmcp_abcdefghijk'],
    }) as Record<string, unknown>;
    expect(out.registryPassword).toBe(REDACTED);
    expect((out.headers as Record<string, unknown>).Authorization).toBe(REDACTED);
    expect(out.idempotencyKey).toBe('rel-1');
    expect(out.note).toBe(REDACTED);
    expect(out.list).toEqual([REDACTED]);
    expect(out.applicationId).toBe('a');
  });
});

describe('AI job timeline', () => {
  const at = (sec: number) => new Date(NOW + sec * 1000).toISOString();
  const e = (
    phase: AiTimelineEntry['phase'],
    sec: number,
    actor: AiTimelineEntry['actor'] = 'center',
    detail?: string,
  ): AiTimelineEntry => ({
    phase,
    at: at(sec),
    actor,
    label: phase,
    ...(detail ? { detail } : {}),
  });

  it('maps the 7 stages + an end state; AI-side vs Center-side actors', () => {
    const rows = timelineRows([
      e('requested', 0, 'ai'),
      e('planning', 1),
      e('validation', 2),
      e('awaiting_approval', 3),
    ]);
    expect(rows.map((r) => r.stage)).toEqual([...AI_STAGES, 'terminal']);
    expect(rows[0]!.actor).toBe('ai_proposed');
    expect(rows[1]!.actor).toBe('center');
    expect(rows[2]!.actor).toBe('center_authorized');
    expect(rows[3]!.state).toBe('current');
    expect(rows[5]!.actor).toBe('center_executed');
    expect(rows[6]!.actor).toBe('center_verified');
    expect(rows.slice(4).map((r) => r.state)).toEqual(['pending', 'pending', 'pending', 'pending']);
    expect(en[ACTOR_KEY.ai_proposed]).toBe('AI proposed');
    expect(jobOutcome([e('requested', 0, 'ai')])).toBe('in_progress');
  });
  it('completed only when the Center says so; a UAT approval stage is skipped', () => {
    const rows = timelineRows([
      e('requested', 0, 'ai'),
      e('planning', 1),
      e('validation', 2),
      e('running', 3),
      e('verify', 4),
      e('completed', 5),
    ]);
    expect(rows.find((r) => r.stage === 'awaiting_approval')!.state).toBe('skipped');
    expect(rows.find((r) => r.stage === 'queued')!.state).toBe('skipped');
    expect(rows.at(-1)).toMatchObject({
      outcome: 'completed',
      state: 'done',
      actor: 'center_verified',
    });
    // without a terminal entry nothing is "completed", even after verify
    const open = timelineRows([e('requested', 0, 'ai'), e('verify', 4)]);
    expect(open.at(-1)).toMatchObject({ outcome: 'in_progress', state: 'pending' });
    expect(open.find((r) => r.stage === 'verify')!.state).toBe('current');
  });
  it('cancelled_by_revocation is shown as cancelled, never as completed', () => {
    const entries = [e('requested', 0, 'ai'), e('validation', 2), e('cancelled_by_revocation', 5)];
    const rows = timelineRows(entries);
    expect(rows.find((r) => r.stage === 'validation')!.state).toBe('cancelled');
    expect(rows.find((r) => r.stage === 'running')!.state).toBe('skipped');
    expect(rows.at(-1)).toMatchObject({ outcome: 'cancelled_by_revocation', state: 'cancelled' });
    renderWith(<AiTimeline entries={entries} />);
    expect(screen.getByText(en['p13.terminal.cancelled_by_revocation'])).toBeTruthy();
    expect(screen.queryByText(en['p13.terminal.completed'])).toBeNull();
  });
  it('a failed verify ends as rollback; the human approval keeps its actor', () => {
    const rows = timelineRows([
      e('requested', 0, 'ai'),
      e('awaiting_approval', 1),
      e('queued', 2, 'human'),
      e('verify', 9),
      e('rollback', 10),
    ]);
    expect(rows.find((r) => r.stage === 'queued')).toMatchObject({ actor: 'human', state: 'done' });
    expect(rows.find((r) => r.stage === 'verify')!.state).toBe('failed');
    expect(rows.at(-1)).toMatchObject({ outcome: 'rollback', state: 'failed' });
  });
  it('an invalidated approval marks the approval stage failed', () => {
    const rows = timelineRows([
      e('requested', 0, 'ai'),
      e('awaiting_approval', 1, 'center', 'invalidated: superseded'),
      e('cancelled', 5),
    ]);
    expect(rows.find((r) => r.stage === 'awaiting_approval')!.state).toBe('failed');
    expect(rows.at(-1)).toMatchObject({ outcome: 'cancelled', state: 'cancelled' });
  });
});

describe('consent redirect safety', () => {
  it('only follows the registered redirect URI', () => {
    const reg = 'http://127.0.0.1:1455/callback';
    expect(safeRedirect('http://127.0.0.1:1455/callback?code=x&state=y', reg)).toBe(true);
    expect(safeRedirect('http://127.0.0.1:9999/callback?code=x', reg)).toBe(false);
    expect(safeRedirect('https://evil.example/callback', reg)).toBe(false);
    expect(safeRedirect('not a url', reg)).toBe(false);
  });
});

describe('i18n', () => {
  it('every p13 key exists in TH', () => {
    const keys = (Object.keys(en) as MessageKey[]).filter((k) => k.startsWith('p13.'));
    expect(keys.length).toBeGreaterThan(300);
    expect(keys.filter((k) => !th[k])).toEqual([]);
  });
});
