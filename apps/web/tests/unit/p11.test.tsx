import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import {
  FIREWALL_FINDING_CODES,
  FIREWALL_ROLLOUT_STATUSES,
  FIREWALL_TARGET_STATUSES,
  firewallRuleSchema,
} from '@ppanel/shared-contracts';
import { en, type MessageKey } from '@/i18n/en';
import { th } from '@/i18n/th';
import { draftToRule, emptyDraft, type RuleDraft } from '@/lib/firewall/rule-schema';
import { compileDrafts, RuleEditor } from '@/components/p11/rule-editor';
import {
  blockedDetails,
  rolloutActions,
  rolloutDisplay,
  wizardGate,
  type TargetFindings,
} from '@/lib/p11-gates';
import { ApiError } from '@/lib/api/errors';
import {
  CAPABILITY_KEYS,
  type FirewallRolloutDetail,
  type ValidateResult,
} from '@/lib/api/p11-types';
import { meWithRole, renderWith } from './test-utils';

// ---------------------------------------------------------------- module mocks (wizard)
const validate = vi.fn();
const createRollout = vi.fn();
const push = vi.fn();
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push, replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams('policy=fwp-1&version=fwp-1-v2'),
  usePathname: () => '/firewall/rollouts/new',
}));
vi.mock('@/lib/api/p11-endpoints', async (orig) => {
  const m = await orig<typeof import('@/lib/api/p11-endpoints')>();
  return {
    ...m,
    firewallPoliciesApi: {
      ...m.firewallPoliciesApi,
      list: async () => [
        {
          id: 'fwp-1',
          name: 'uat-ssh-lockdown',
          description: null,
          targetKind: 'host',
          createdBy: 'u2',
          createdByLabel: 'Ops',
          createdAt: '2026-11-01T00:00:00Z',
          archivedAt: null,
          latestVersion: 2,
          latestVersionId: 'fwp-1-v2',
          assignmentCount: 1,
        },
      ],
      get: async () => ({
        id: 'fwp-1',
        name: 'uat-ssh-lockdown',
        description: null,
        targetKind: 'host',
        createdBy: 'u2',
        createdByLabel: 'Ops',
        createdAt: '2026-11-01T00:00:00Z',
        archivedAt: null,
        latestVersion: 2,
        latestVersionId: 'fwp-1-v2',
        assignmentCount: 1,
        versions: [
          {
            id: 'fwp-1-v2',
            policyId: 'fwp-1',
            version: 2,
            defaults: { inbound: 'drop', outbound: 'accept' },
            sha256: 'a'.repeat(64),
            note: null,
            createdBy: 'u2',
            createdByLabel: 'Ops',
            createdAt: '2026-11-01T00:00:00Z',
            ruleCount: 1,
          },
        ],
        assignments: [],
      }),
    },
    firewallPlanApi: { validate: (...a: unknown[]) => validate(...a) },
    firewallRolloutsApi: {
      ...m.firewallRolloutsApi,
      create: (...a: unknown[]) => createRollout(...a),
    },
  };
});

const draft = (over: Partial<RuleDraft> = {}): RuleDraft => ({
  ...emptyDraft('ssh-center'),
  ports: '22',
  addresses: [{ kind: 'center', value: '' }],
  ...over,
});

// ---------------------------------------------------------------- rule editor

describe('P11 rule editor → structured schema only', () => {
  it('emits only schema keys, validated by the shared firewallRuleSchema', () => {
    const r = draftToRule(draft({ comment: 'SSH from Center', interface: 'eth1' }));
    expect(r.errors).toBeUndefined();
    expect(Object.keys(r.rule!).sort()).toEqual(
      ['action', 'comment', 'direction', 'id', 'interface', 'ports', 'protocol', 'sources'].sort(),
    );
    expect(firewallRuleSchema.safeParse(r.rule).success).toBe(true);
    // outbound rules carry destinations, never sources
    const out = draftToRule(draft({ id: 'egress', direction: 'out', ports: '443' }));
    expect(out.rule).toMatchObject({ destinations: [{ kind: 'center' }] });
    expect(out.rule).not.toHaveProperty('sources');
    // empty optionals are omitted (no empty strings)
    const bare = draftToRule(draft({ ports: '' }));
    expect(bare.rule).not.toHaveProperty('ports');
    expect(bare.rule).not.toHaveProperty('comment');
    expect(bare.rule).not.toHaveProperty('interface');
  });

  it('rejects invalid ports', () => {
    for (const ports of [
      '0',
      '70000',
      '100-20',
      '22,',
      'ssh',
      '1,2,3,4,5,6,7,8,9,10,11',
      '22-23-24',
    ])
      expect(draftToRule(draft({ ports })).errors?.ports, ports).toBeTruthy();
    for (const ports of ['22', '8000-8100', '80,443', '1-65535'])
      expect(draftToRule(draft({ ports })).errors, ports).toBeUndefined();
    expect(draftToRule(draft({ protocol: 'icmp', ports: '22' })).errors?.ports).toBe(
      'p11.rule.err.portsProto',
    );
  });

  it('rejects invalid CIDRs and canonicalizes valid ones', () => {
    for (const value of ['10.0.0.1/8', '300.1.1.1', '10.0.0.0/33', 'abc', '2001:db8::1/200', ''])
      expect(
        draftToRule(draft({ addresses: [{ kind: 'cidr', value }] })).errors?.addresses,
        value,
      ).toBe('p11.rule.err.cidr');
    const ok = draftToRule(draft({ addresses: [{ kind: 'cidr', value: '10.0.0.0/8' }] }));
    expect(ok.rule!.sources).toEqual([{ kind: 'cidr', value: '10.0.0.0/8' }]);
    const host = draftToRule(draft({ addresses: [{ kind: 'cidr', value: '203.0.113.10' }] }));
    expect(host.rule!.sources).toEqual([{ kind: 'cidr', value: '203.0.113.10/32' }]);
    expect(
      draftToRule(draft({ addresses: [{ kind: 'server', value: '' }] })).errors?.addresses,
    ).toBe('p11.rule.err.ref');
  });

  it('rejects bad ids, duplicates, interfaces on cloud and bad comments', () => {
    expect(draftToRule(draft({ id: 'SSH Center' })).errors?.id).toBe('p11.rule.err.id');
    expect(compileDrafts([draft(), draft()], false).rules).toBeNull();
    expect(compileDrafts([draft(), draft()], false).errors[1]!.id).toBe('p11.rule.err.idTaken');
    expect(draftToRule(draft({ interface: 'eth0' }), [], { cloud: true }).errors?.interface).toBe(
      'p11.rule.err.ifaceCloud',
    );
    expect(draftToRule(draft({ comment: 'drop; rm -rf /' })).errors?.comment).toBe(
      'p11.rule.err.comment',
    );
  });

  it('renders typed controls only and submits schema rules', async () => {
    const onSubmit = vi.fn();
    renderWith(
      <RuleEditor
        initialRules={[
          { id: 'web', direction: 'in', action: 'allow', protocol: 'tcp', ports: '80,443' },
        ]}
        initialDefaults={{ inbound: 'accept', outbound: 'accept' }}
        cloud={false}
        servers={[]}
        groups={[]}
        onSubmit={onSubmit}
        onCancel={() => {}}
      />,
    );
    const editor = screen.getByTestId('rule-editor');
    // no free-text rule field anywhere
    expect(editor.querySelector('textarea')).toBeNull();
    const ports = within(editor).getByLabelText('Ports');
    fireEvent.change(ports, { target: { value: '99999' } });
    expect(await within(editor).findByText(/Use 22, 8000-8100/)).toBeInTheDocument();
    const save = within(editor).getByRole('button', { name: 'Save version' });
    expect(save).toBeDisabled();
    fireEvent.change(ports, { target: { value: '8080' } });
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
    expect(onSubmit).toHaveBeenCalledTimes(1);
    const { rules } = onSubmit.mock.calls[0]![0] as { rules: unknown[] };
    expect(rules).toEqual([
      {
        id: 'web',
        direction: 'in',
        action: 'allow',
        protocol: 'tcp',
        ports: '8080',
        sources: [{ kind: 'any' }],
      },
    ]);
  });
});

// ---------------------------------------------------------------- status mapping

const T = (status: FirewallRolloutDetail['targets'][number]['status']) => ({ status });

describe('P11 status mapping (never green with non-committed targets)', () => {
  it('green only when every target is committed', () => {
    expect(
      rolloutDisplay({ status: 'completed', targets: [T('committed'), T('committed')] }).tone,
    ).toBe('ok');
    const lie = rolloutDisplay({
      status: 'completed',
      targets: [T('committed'), T('rolled_back')],
    });
    expect(lie.tone).not.toBe('ok');
    expect(lie.status).toBe('partially_applied');
    expect(lie.partial).toBe(true);
    expect(rolloutDisplay({ status: 'completed', targets: [] }).tone).not.toBe('ok');
    expect(rolloutDisplay({ status: 'completed', targets: [T('failed')] }).status).toBe('failed');
  });

  it('works from list counts too and flags partial states', () => {
    const counts = {
      pending: 1,
      applying: 0,
      verifying: 0,
      committed: 1,
      rolled_back: 1,
      failed: 0,
      skipped: 0,
      restoring: 0,
      restored: 0,
      total: 3,
    };
    const d = rolloutDisplay({ status: 'partially_applied', counts });
    expect(d).toMatchObject({ tone: 'warn', partial: true, total: 3 });
    expect(rolloutDisplay({ status: 'completed', counts }).tone).not.toBe('ok');
    expect(
      rolloutDisplay({
        status: 'cancelled',
        counts: { ...counts, rolled_back: 0, pending: 0, skipped: 1 },
      }).partial,
    ).toBe(true);
  });

  it('every rollout and target status maps to a tone and a translated label', () => {
    for (const s of FIREWALL_ROLLOUT_STATUSES) {
      expect(rolloutDisplay({ status: s, targets: [T('committed')] }).tone).toBeTruthy();
      expect(en[`p11.rollout.status.${s}` as MessageKey]).toBeTruthy();
      expect(th[`p11.rollout.status.${s}` as MessageKey]).toBeTruthy();
    }
    for (const s of FIREWALL_TARGET_STATUSES)
      expect(en[`p11.target.status.${s}` as MessageKey]).toBeTruthy();
    for (const c of FIREWALL_FINDING_CODES)
      expect(en[`p11.finding.${c}` as MessageKey]).toBeTruthy();
    for (const k of CAPABILITY_KEYS) expect(th[`p11.cap.${k}` as MessageKey]).toBeTruthy();
  });

  it('self-approval is never offered even if the server lists approve', () => {
    const r = {
      status: 'awaiting_approval' as const,
      createdBy: 'me',
      allowedActions: ['approve' as const, 'cancel' as const],
      approvalRequired: true,
    };
    expect(rolloutActions(r, 'me')).toMatchObject({ selfApproval: true, available: ['cancel'] });
    expect(rolloutActions(r, 'other').available).toContain('approve');
  });
});

// ---------------------------------------------------------------- wizard gating

const finding = (code: string, severity: 'blocking' | 'high' | 'medium' | 'low') => ({
  code: code as never,
  severity,
  message: code,
});

describe('P11 wizard gating (server verdict only)', () => {
  const tgt = (...f: ReturnType<typeof finding>[]): TargetFindings => ({
    serverName: 'app-uat-01',
    findings: f,
  });

  it('blocking findings disable progress; lockout is called out', () => {
    const g = wizardGate(
      [tgt(finding('LOCKOUT_SSH', 'blocking'), finding('DB_PORT_PUBLIC', 'high'))],
      ['DB_PORT_PUBLIC'],
    );
    expect(g.canProceed).toBe(false);
    expect(g.lockout).toBe(true);
    const cap = wizardGate([tgt(finding('CAPABILITY_UNSUPPORTED', 'blocking'))], []);
    expect([cap.canProceed, cap.lockout]).toEqual([false, false]);
  });

  it('high findings require explicit acknowledgement of each code', () => {
    const t = [
      tgt(
        finding('DB_PORT_PUBLIC', 'high'),
        finding('WEB_PORT_BLOCKED', 'high'),
        finding('BROAD_SOURCE', 'medium'),
      ),
    ];
    expect(wizardGate(t, []).unacknowledged).toEqual(['DB_PORT_PUBLIC', 'WEB_PORT_BLOCKED']);
    expect(wizardGate(t, ['DB_PORT_PUBLIC']).canProceed).toBe(false);
    expect(wizardGate(t, ['DB_PORT_PUBLIC', 'WEB_PORT_BLOCKED']).canProceed).toBe(true);
    expect(wizardGate(null, []).canProceed).toBe(false);
  });

  it('parses 422 blocked details from the API', () => {
    const e = new ApiError({
      status: 422,
      code: 'MANAGEMENT_LOCKOUT',
      message: 'blocked',
      details: {
        targets: [
          {
            serverId: 's1',
            serverName: 'app-uat-01',
            findings: [finding('LOCKOUT_SSH', 'blocking')],
          },
        ],
      },
    });
    expect(blockedDetails(e)?.[0]?.findings[0]?.code).toBe('LOCKOUT_SSH');
  });

  beforeEach(() => {
    validate.mockReset();
    createRollout.mockReset();
  });

  const plan = (findings: ReturnType<typeof finding>[]): ValidateResult => ({
    policyId: 'fwp-1',
    policyName: 'uat-ssh-lockdown',
    versionId: 'fwp-1-v2',
    version: 2,
    versionSha256: 'a'.repeat(64),
    risk: findings.some((f) => f.severity === 'blocking') ? 'critical' : 'high',
    blocking: findings.some((f) => f.severity === 'blocking'),
    requiredAcknowledgements: findings.filter((f) => f.severity === 'high').map((f) => f.code),
    planHash: 'b'.repeat(64),
    targets: [
      {
        backendId: 'b1',
        backendKind: 'nftables',
        serverId: 's1',
        serverName: 'app-uat-01',
        environment: 'uat',
        cloudFirewallName: null,
        effectiveRules: [],
        resolvedRules: [],
        defaults: { inbound: 'drop', outbound: 'accept' },
        effectiveSha256: 'c'.repeat(64),
        observedSha256: null,
        diff: { added: [], removed: [], changed: [], moved: [], unchanged: 0 },
        protectedFlows: [],
        preflight: { risk: 'critical', blocking: true, findings },
      },
    ],
  });

  async function toImpact() {
    const { RolloutWizard } = await import('@/components/p11/rollout-wizard');
    renderWith(<RolloutWizard />, { me: meWithRole('ops_admin', true) });
    const next = await screen.findByTestId('wizard-next');
    await waitFor(() => expect(next).toBeEnabled());
    fireEvent.click(next);
    fireEvent.click(await screen.findByRole('button', { name: 'Next: impact' }));
  }

  it('a blocking LOCKOUT_SSH plan cannot proceed (rendered)', async () => {
    validate.mockResolvedValue(plan([finding('LOCKOUT_SSH', 'blocking')]));
    await toImpact();
    expect(await screen.findByTestId('plan-blocked')).toBeInTheDocument();
    expect(screen.getByText('Apply blocked: this plan would lock pPanel out')).toBeInTheDocument();
    expect(screen.getByTestId('no-override')).toBeInTheDocument();
    expect(screen.getByTestId('wizard-next')).toBeDisabled();
    expect(createRollout).not.toHaveBeenCalled();
  });

  it('a high-risk plan proceeds only after acknowledgement (rendered)', async () => {
    validate.mockResolvedValue(plan([finding('DB_PORT_PUBLIC', 'high')]));
    await toImpact();
    const next = await screen.findByTestId('wizard-next');
    expect(next).toBeDisabled();
    fireEvent.click(screen.getByRole('checkbox', { name: /DB_PORT_PUBLIC/ }));
    expect(next).toBeEnabled();
  });
});
