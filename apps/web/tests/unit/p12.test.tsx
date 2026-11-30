import { describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import {
  PLUGIN_BLOCKING_FINDINGS,
  PLUGIN_WARNING_FINDINGS,
  validatePluginOptions,
  type PluginOption,
} from '@ppanel/shared-contracts';
import { en, type MessageKey } from '@/i18n/en';
import { th } from '@/i18n/th';
import {
  INSTALLATION_STATES,
  OPERATION_STATUSES,
  PLAN_STATUSES,
  type DbInstance,
  type PlanTarget,
  type PluginInstallationView,
  type PluginPlanView,
} from '@/lib/api/p12-types';
import {
  FAILURE_STATES,
  findingTitleKey,
  installDisplay,
  notInstallableReason,
  operationTone,
  planActions,
  planDisplay,
  planGate,
  validateDbName,
  validateOption,
  validateOptions,
} from '@/lib/p12-gates';
import { InstallStateBadge, OperationBadge, RecoveryBlock } from '@/components/p12/bits';
import { OptionControl } from '@/components/p12/option-control';
import { InstanceCard } from '@/components/p12/databases-view';
import { seedManifests } from '@/mocks/p12-routes';
import { renderWith } from './test-utils';

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(''),
  usePathname: () => '/plugins',
}));

const OPTIONS: PluginOption[] = [
  { key: 'banTime', type: 'enum', values: ['10m', '1h', '1d'], default: '1h' },
  { key: 'sshJail', type: 'boolean', default: true },
  { key: 'port', type: 'port', default: 5432, min: 1024, max: 65535 },
  { key: 'poolName', type: 'string', pattern: '^[a-z][a-z0-9_-]{0,31}$', default: 'www' },
];
const HOSTILE = [
  '$(id)',
  '`id`',
  '; rm -rf /',
  '--config=/etc/shadow',
  'a b',
  'line\nbreak',
  '../../etc',
  "'quoted'",
  '',
  ' ',
  '-flag',
  '99999',
  '0',
  '1023',
  'true',
  'WWW',
  'x'.repeat(200),
  12,
  true,
  null,
  undefined,
  { a: 1 },
  ['1h'],
];

describe('P12 option controls produce only manifest-valid values', () => {
  it('validateOption accepts exactly what the shared validator accepts', () => {
    for (const o of OPTIONS) {
      for (const raw of [...HOSTILE, ...(o.type === 'enum' ? o.values : []), 'www', '8080', 8080]) {
        const r = validateOption(o, raw);
        if (r.ok) {
          const shared = validatePluginOptions({ options: [o] }, { [o.key]: r.value });
          expect(shared.ok, `${o.key}=${JSON.stringify(raw)}`).toBe(true);
        }
      }
    }
  });

  it('hostile strings never pass enum / string / port options', () => {
    for (const o of OPTIONS.filter((x) => x.type !== 'boolean')) {
      // 'true' is a legitimate pool name; numeric strings are legitimate ports (range-checked below)
      for (const raw of HOSTILE.filter((x) => typeof x === 'string' && x !== '' && x !== 'true')) {
        if (o.type === 'port' && raw === '99999') continue;
        const r = validateOption(o, raw);
        if (o.type === 'port') {
          expect(r.ok && raw === '1023').toBe(false);
        } else expect(r.ok, `${o.key}=${JSON.stringify(raw)}`).toBe(false);
      }
    }
    expect(validateOption(OPTIONS[2]!, '99999').ok).toBe(false);
    expect(validateOption(OPTIONS[2]!, '1023').ok).toBe(false); // below manifest min
    expect(validateOption(OPTIONS[2]!, '5433')).toEqual({ ok: true, value: 5433 });
  });

  it('validateOptions drops keys the manifest does not declare', () => {
    const v = validateOptions(
      { options: OPTIONS },
      { banTime: '1h', sshJail: false, port: '6000', poolName: 'web', cmd: 'rm -rf /' },
    );
    expect(v.ok).toBe(true);
    expect(v.values).toEqual({ banTime: '1h', sshJail: false, port: 6000, poolName: 'web' });
    expect(Object.keys(v.values)).not.toContain('cmd');
  });

  it('every fixture manifest option default validates', () => {
    for (const m of seedManifests()) {
      const v = validateOptions(
        m,
        Object.fromEntries(
          m.options.map((o) => [o.key, o.default ?? (o.type === 'boolean' ? false : undefined)]),
        ),
      );
      expect(v.ok, m.id).toBe(true);
    }
  });

  it('enum renders a select of exactly the manifest values; string shows the pattern; no textarea', () => {
    const onChange = vi.fn();
    const { container } = renderWith(
      <>
        {OPTIONS.map((o) => (
          <OptionControl key={o.key} option={o} value={o.default} onChange={onChange} />
        ))}
      </>,
    );
    const sel = screen.getByTestId('opt-banTime') as HTMLSelectElement;
    expect([...sel.options].map((x) => x.value)).toEqual(['10m', '1h', '1d']);
    expect(screen.getByTestId('opt-port')).toHaveAttribute('type', 'number');
    expect(screen.getByTestId('opt-port')).toHaveAttribute('min', '1024');
    expect(screen.getByText(/must match \^\[a-z\]/)).toBeInTheDocument();
    expect(container.querySelector('textarea')).toBeNull();
    fireEvent.change(sel, { target: { value: '1d' } });
    expect(onChange).toHaveBeenCalledWith('1d');
    fireEvent.click(screen.getByTestId('opt-sshJail'));
    expect(onChange).toHaveBeenCalledWith(false);
  });
});

const target = (over: Partial<PlanTarget> = {}): PlanTarget => ({
  serverId: 's1',
  serverName: 'dev-01',
  environment: 'development',
  status: 'ok',
  preflight: { ok: true, done: true, findings: [] },
  actions: ['apt-get install -y -- fail2ban'],
  impact: [],
  operationId: null,
  ...over,
});
const plan = (over: Partial<PluginPlanView> = {}): PluginPlanView => ({
  planId: 'p1',
  pluginId: 'fail2ban',
  pluginName: 'Fail2ban',
  action: 'install',
  versionId: '1.0.2',
  options: {},
  status: 'ready',
  risk: 'low',
  manifestSha256: 'a'.repeat(64),
  planHash: 'b'.repeat(64),
  approvalRequired: false,
  approvalReasons: [],
  approvedBy: null,
  approvedByLabel: null,
  approvedAt: null,
  createdBy: 'u1',
  createdByLabel: 'Test User',
  createdAt: '2026-11-30T00:00:00Z',
  expiresAt: '2026-12-01T00:00:00Z',
  targets: [target()],
  allowedActions: ['execute'],
  ...over,
});

describe('P12 wizard gating', () => {
  it('blocking findings stop that target; all blocked → cannot proceed', () => {
    const blocked = target({
      status: 'blocked',
      preflight: {
        ok: false,
        done: true,
        findings: [{ code: 'PORT_IN_USE', severity: 'blocking', message: '5432 bound' }],
      },
    });
    const g = planGate(plan({ targets: [blocked] }), []);
    expect(g.blocked).toHaveLength(1);
    expect(g.runnable).toHaveLength(0);
    expect(g.canProceed).toBe(false);
    const mixed = planGate(plan({ targets: [blocked, target({ serverId: 's2' })] }), []);
    expect(mixed.runnable.map((t) => t.serverId)).toEqual(['s2']);
    expect(mixed.canProceed).toBe(true);
  });

  it('warnings must be acknowledged per server; pending preflight blocks', () => {
    const warn = target({
      preflight: {
        ok: true,
        done: true,
        findings: [{ code: 'SERVICE_EXISTS', severity: 'warning', message: 'unit exists' }],
      },
    });
    expect(planGate(plan({ targets: [warn] }), []).canProceed).toBe(false);
    expect(planGate(plan({ targets: [warn] }), ['s1:SERVICE_EXISTS']).canProceed).toBe(true);
    expect(planGate(plan({ targets: [warn] }), ['s2:SERVICE_EXISTS']).canProceed).toBe(false);
    const pending = target({
      status: 'preflighting',
      preflight: { ok: false, done: false, findings: [] },
    });
    const g = planGate(plan({ targets: [pending] }), []);
    expect(g.pending).toBe(true);
    expect(g.canProceed).toBe(false);
  });

  it('self-approval is never offered, even if allowedActions said so', () => {
    const p = plan({ status: 'awaiting_approval', allowedActions: ['approve'], createdBy: 'u1' });
    expect(planActions(p, 'u1')).toMatchObject({ selfApproval: true, canApprove: false });
    expect(planActions(p, 'u2')).toMatchObject({ selfApproval: false, canApprove: true });
    expect(
      planActions(plan({ status: 'awaiting_approval', allowedActions: [] }), 'u2').canApprove,
    ).toBe(false);
    expect(planActions(plan({ status: 'awaiting_approval' }), 'u2').canExecute).toBe(false);
  });

  it('untrusted / unsupported / unknown adapter entries are not installable', () => {
    const base = {
      installable: true,
      support: 'verified' as const,
      trust: 'trusted' as const,
      adapter: 'fail2ban',
    };
    expect(notInstallableReason(base)).toBeNull();
    expect(notInstallableReason({ ...base, trust: 'untrusted' })).toBe('p12.why.untrusted');
    expect(notInstallableReason({ ...base, support: 'unsupported' })).toBe('p12.why.unsupported');
    expect(notInstallableReason({ ...base, adapter: null })).toBe('p12.why.noAdapter');
    expect(
      notInstallableReason({
        ...base,
        installable: false,
        notInstallableReason: 'ADAPTER_MISSING',
      }),
    ).toBe('p12.why.noAdapter');
  });

  it('every finding code has an EN + TH title', () => {
    for (const c of [...PLUGIN_BLOCKING_FINDINGS, ...PLUGIN_WARNING_FINDINGS]) {
      const k = findingTitleKey(c);
      expect(k).not.toBe('p12.finding.other');
      expect(en[k]).toBeTruthy();
      expect(th[k]).toBeTruthy();
    }
  });
});

const inst = (over: Partial<PluginInstallationView> = {}): PluginInstallationView => ({
  id: 'i1',
  serverId: 's1',
  serverName: 'dev-01',
  pluginId: 'fail2ban',
  slot: '',
  versionId: '1.0.2',
  adapter: 'fail2ban',
  scope: 'host',
  options: {},
  state: 'installed',
  packagesInstalled: ['fail2ban'],
  services: [{ unit: 'fail2ban.service', active: true }],
  verify: { ok: true, checks: [{ name: 'ping', ok: true }] },
  recovery: [],
  drift: false,
  driftDetail: [],
  driftCheckedAt: null,
  lastOperation: null,
  installedAt: null,
  updatedAt: '2026-11-30T00:00:00Z',
  ...over,
});

describe('P12 state → badge mapping never shows green for failure states', () => {
  it('installation states', () => {
    for (const state of INSTALLATION_STATES) {
      const d = installDisplay(inst({ state }));
      if ((FAILURE_STATES as readonly string[]).includes(state))
        expect(d.tone, state).not.toBe('ok');
      if (state !== 'installed') expect(d.tone, state).not.toBe('ok');
    }
    expect(installDisplay(inst()).tone).toBe('ok');
    expect(installDisplay(inst({ verify: { ok: false, checks: [] } })).tone).toBe('crit');
    expect(installDisplay(inst({ verify: null })).tone).toBe('warn');
    expect(installDisplay(inst({ drift: true })).tone).toBe('warn');
  });

  it('renders badges with the mapped tone', () => {
    renderWith(
      <>
        {INSTALLATION_STATES.map((state) => (
          <InstallStateBadge key={state} inst={{ state, drift: false, verify: null }} />
        ))}
        <InstallStateBadge
          inst={{ state: 'installed', drift: false, verify: { ok: false, checks: [] } }}
        />
      </>,
    );
    const badges = screen.getAllByTestId('install-state');
    const tones = badges.map((b) => [b.getAttribute('data-state'), b.getAttribute('data-tone')]);
    for (const [state, tone] of tones)
      if (state !== 'installed') expect(tone, state!).not.toBe('ok');
    expect(tones.at(-1)).toEqual(['verify_failed', 'crit']);
  });

  it('operations: succeeded is green only when verification passed', () => {
    for (const status of OPERATION_STATUSES) {
      const tone = operationTone({ status, result: null });
      if (status !== 'succeeded') expect(tone, status).not.toBe('ok');
    }
    const r = (status: 'installed' | 'verify_failed' | 'rolled_back', ok: boolean) => ({
      status,
      packagesInstalled: [],
      services: [],
      verify: { ok, checks: [] },
    });
    expect(operationTone({ status: 'succeeded', result: r('installed', true) })).toBe('ok');
    expect(operationTone({ status: 'succeeded', result: r('installed', false) })).toBe('crit');
    expect(operationTone({ status: 'succeeded', result: r('verify_failed', true) })).toBe('crit');
    expect(operationTone({ status: 'succeeded', result: r('rolled_back', true) })).toBe('warn');
    renderWith(<OperationBadge op={{ status: 'rolled_back', result: null }} />);
    expect(screen.getByTestId('op-status')).toHaveAttribute('data-tone', 'warn');
  });

  it('plans: completed with a failed operation is not green', () => {
    for (const status of PLAN_STATUSES)
      if (status !== 'completed') expect(planDisplay({ status }).tone, status).not.toBe('ok');
    const bad = { status: 'failed' as const, result: null };
    const good = { status: 'succeeded' as const, result: null };
    expect(planDisplay({ status: 'completed' }, [good, bad]).tone).toBe('warn');
    expect(planDisplay({ status: 'completed' }, [bad]).tone).toBe('crit');
    expect(planDisplay({ status: 'completed' }, [good]).tone).toBe('ok');
  });

  it('manual recovery steps render prominently as an alert with commands', () => {
    renderWith(
      <RecoveryBlock
        manual
        serverName="app-uat-01"
        steps={['sudo dpkg --configure -a', 'Then run Verify.']}
      />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent('Manual recovery required on app-uat-01');
    expect(screen.getByText('sudo dpkg --configure -a').tagName).toBe('CODE');
  });
});

describe('P12 databases never render a password', () => {
  const instance: DbInstance = {
    id: 'i1',
    serverId: 's1',
    serverName: 'dev-01',
    engine: 'postgresql',
    version: '16.4',
    port: 5432,
    bind: 'localhost',
    listenAddress: '127.0.0.1',
    status: 'active',
    pluginInstallationId: null,
    databases: 1,
    createdAt: '2026-11-30T00:00:00Z',
    managedDatabases: [
      {
        id: 'd1',
        instanceId: 'i1',
        serverId: 's1',
        name: 'shop_dev',
        ownerRole: 'shop_dev',
        status: 'ready',
        credential: { id: 'c1', role: 'shop_dev', rotatedAt: null, rotationPending: false },
        applicationBinding: { applicationId: 'a1', envKey: 'SHOP_DEV_DB_PASSWORD' },
        backupPolicyId: null,
        createdBy: 'u1',
        createdByLabel: null,
        createdAt: '2026-11-30T00:00:00Z',
        pendingOperation: null,
        lastBackup: null,
      },
    ],
  };

  it('instance card and create dialog have no password field and say so', () => {
    const { baseElement } = renderWith(<InstanceCard inst={instance} env="development" />);
    expect(screen.getByTestId('db-bind')).toHaveTextContent('localhost only');
    expect(screen.getByText(/password never shown/)).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('db-create'));
    expect(screen.getByText('No password to type or copy.')).toBeInTheDocument();
    expect(baseElement.querySelector('input[type="password"]')).toBeNull();
    expect([...baseElement.querySelectorAll('label')].map((l) => l.textContent)).not.toContain(
      'Password',
    );
    const name = screen.getByTestId('db-name');
    fireEvent.change(name, { target: { value: 'Bad Name' } });
    expect(screen.getByText(/lowercase letters, digits and _ only/i)).toBeInTheDocument();
  });

  it('database name validation', () => {
    expect(validateDbName('shop_dev')).toBeNull();
    expect(validateDbName('')).toBe('empty');
    expect(validateDbName('1abc')).toBe('pattern');
    expect(validateDbName('a"; DROP')).toBe('pattern');
    expect(validateDbName('postgres')).toBe('reserved');
    expect(validateDbName('pg_x')).toBe('reserved');
    expect(validateDbName('shop', ['shop'])).toBe('exists');
  });
});

describe('P12 i18n', () => {
  it('every dynamic p12 key family exists in EN', () => {
    const fam = (prefix: string, vals: readonly string[]) =>
      vals.forEach((v) => expect(en[`${prefix}${v}` as MessageKey], `${prefix}${v}`).toBeTruthy());
    fam('p12.state.', INSTALLATION_STATES);
    fam('p12.op.', OPERATION_STATUSES);
    fam('p12.plan.status.', PLAN_STATUSES);
    fam('p12.action.', ['install', 'verify', 'restart', 'update', 'uninstall']);
    fam('p12.execute.', ['install', 'verify', 'restart', 'update', 'uninstall']);
    fam('p12.result.ok.', ['install', 'verify', 'restart', 'update', 'uninstall']);
  });
});
