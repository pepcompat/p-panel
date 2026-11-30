'use client';

import type { ReactNode } from 'react';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import type {
  OsSupport,
  PlanStatus,
  PluginInstallationView,
  PluginOperationView,
  PluginRisk,
  PluginScope,
  PluginSupport,
  PluginTrust,
  PreflightFinding,
  VerifyResult,
} from '@/lib/api/p12-types';
import {
  RISK_TONE,
  findingTitleKey,
  installDisplay,
  isOpLive,
  operationTone,
  planDisplay,
} from '@/lib/p12-gates';
import { ToneBadge, type Tone } from '@/components/ui/badge';
import { Notice } from '@/components/ui/states';
import { cn } from '@/lib/utils';

export function SectionTitle({ id, children }: { id?: string; children: ReactNode }) {
  return (
    <h2 id={id} className="m-0 text-[15px] font-semibold">
      {children}
    </h2>
  );
}

export function SupportBadge({ support }: { support: PluginSupport }) {
  const { t } = useI18n();
  return (
    <ToneBadge tone={support === 'verified' ? 'ok' : 'off'} size="sm">
      <span data-testid="support" data-support={support}>
        {t(`p12.support.${support}` as MessageKey)}
      </span>
    </ToneBadge>
  );
}

export function TrustBadge({ trust }: { trust: PluginTrust }) {
  const { t } = useI18n();
  return (
    <ToneBadge tone={trust === 'trusted' ? 'info' : 'crit'} size="sm">
      <span data-testid="trust" data-trust={trust}>
        {t(`p12.trust.${trust}` as MessageKey)}
      </span>
    </ToneBadge>
  );
}

export function RiskBadge({ risk }: { risk: PluginRisk }) {
  const { t } = useI18n();
  return (
    <ToneBadge tone={RISK_TONE[risk]} size="sm" glyph={risk === 'low' ? false : undefined}>
      <span data-testid="risk" data-risk={risk}>
        {t(`p12.risk.${risk}` as MessageKey)}
      </span>
    </ToneBadge>
  );
}

/** Host-wide (affects every app on the server) vs app-scoped (side by side). */
export function ScopeBadge({ scope }: { scope: PluginScope | 'system' }) {
  const { t } = useI18n();
  const host = scope === 'host' || scope === 'system';
  return (
    <ToneBadge tone={host ? 'warn' : 'info'} size="sm" glyph={host ? '▲' : '◆'}>
      <span data-testid="scope" data-scope={host ? 'host' : 'app'}>
        {t(host ? 'p12.scope.host' : 'p12.scope.app')}
      </span>
    </ToneBadge>
  );
}

export function osText(os: readonly OsSupport[]): string {
  return os
    .map(
      (o) =>
        `${o.id.charAt(0).toUpperCase()}${o.id.slice(1)} ${o.versions.join(' / ')} · ${o.arch.join(', ')}`,
    )
    .join('; ');
}

/** Installation state; failure states and unverified/drifted installs are never green. */
export function InstallStateBadge({
  inst,
}: {
  inst: Pick<PluginInstallationView, 'state' | 'drift' | 'verify'>;
}) {
  const { t } = useI18n();
  const d = installDisplay(inst);
  const live = d.state === 'installing' || d.state === 'uninstalling';
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <ToneBadge tone={d.tone} glyph={live ? '◌' : undefined} size="sm">
        <span data-testid="install-state" data-state={d.state} data-tone={d.tone}>
          {t(`p12.state.${d.state}` as MessageKey)}
        </span>
      </ToneBadge>
      {d.drift && (
        <ToneBadge tone="warn" size="sm">
          <span data-testid="drift">{t('p12.drift')}</span>
        </ToneBadge>
      )}
      {inst.state === 'installed' && !inst.verify && (
        <ToneBadge tone="warn" size="sm" glyph={false}>
          {t('p12.unverified')}
        </ToneBadge>
      )}
    </span>
  );
}

export function OperationBadge({ op }: { op: Pick<PluginOperationView, 'status' | 'result'> }) {
  const { t } = useI18n();
  const tone = operationTone(op);
  return (
    <ToneBadge tone={tone} glyph={isOpLive(op.status) ? '◌' : undefined} size="sm">
      <span data-testid="op-status" data-status={op.status} data-tone={tone}>
        {t(`p12.op.${op.status}` as MessageKey)}
      </span>
    </ToneBadge>
  );
}

export function PlanStatusBadge({
  plan,
  ops,
}: {
  plan: { status: PlanStatus };
  ops?: ReadonlyArray<Pick<PluginOperationView, 'status' | 'result'>>;
}) {
  const { t } = useI18n();
  const d = planDisplay(plan, ops);
  const live = d.status === 'executing' || d.status === 'preflighting';
  return (
    <ToneBadge tone={d.tone} glyph={live ? '◌' : undefined} size="sm">
      <span data-testid="plan-status" data-status={d.status} data-tone={d.tone}>
        {t(`p12.plan.status.${d.status}` as MessageKey)}
      </span>
    </ToneBadge>
  );
}

export function FindingItem({ f, serverName }: { f: PreflightFinding; serverName?: string }) {
  const { t } = useI18n();
  const blocking = f.severity === 'blocking';
  return (
    <li
      className="flex flex-col gap-0.5 border-t border-line-subtle py-2 first:border-0"
      data-testid="finding"
      data-code={f.code}
      data-severity={f.severity}
    >
      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        <ToneBadge tone={blocking ? 'crit' : 'warn'} size="sm">
          {t(blocking ? 'p12.severity.blocking' : 'p12.severity.warning')}
        </ToneBadge>
        <code className="font-mono text-[12px] font-semibold">{f.code}</code>
        <span className="font-medium">{t(findingTitleKey(f.code))}</span>
        {serverName && <span className="font-mono text-[12px] text-fg-muted">{serverName}</span>}
      </div>
      <div className="text-[12.5px] text-fg-2">{f.message}</div>
      {f.detail !== undefined && f.detail !== null && (
        <div className="text-[12px] break-words text-fg-muted">
          {typeof f.detail === 'string' ? f.detail : JSON.stringify(f.detail)}
        </div>
      )}
    </li>
  );
}

export function FindingList({
  findings,
  serverName,
  empty,
}: {
  findings: PreflightFinding[];
  serverName?: string;
  empty?: string;
}) {
  if (!findings.length)
    return empty ? <p className="m-0 text-[12.5px] text-ok">● {empty}</p> : null;
  return (
    <ul className="m-0 list-none p-0">
      {findings.map((f, i) => (
        <FindingItem key={`${f.code}-${i}`} f={f} serverName={serverName} />
      ))}
    </ul>
  );
}

export function VerifyChecks({ verify, title }: { verify: VerifyResult | null; title?: string }) {
  const { t } = useI18n();
  if (!verify) return <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.verify.none')}</p>;
  return (
    <div className="flex flex-col gap-1" data-testid="verify-checks" data-ok={verify.ok}>
      <span className="text-[12.5px] font-medium">
        {title ?? t('p12.verify.title')}{' '}
        <span className={verify.ok ? 'text-ok' : 'text-crit'}>
          {verify.ok ? t('p12.verify.passed') : t('p12.verify.failed')}
        </span>
      </span>
      <ul className="m-0 list-none p-0 text-[12.5px]">
        {verify.checks.map((c) => (
          <li key={c.name} className="flex gap-2" data-testid="verify-check" data-ok={c.ok}>
            <span aria-hidden="true" className={c.ok ? 'text-ok' : 'text-crit'}>
              {c.ok ? '✓' : '✕'}
            </span>
            <span className="sr-only">{c.ok ? t('p12.verify.ok') : t('p12.verify.fail')}</span>
            <span className="min-w-0">
              <span className="font-mono">{c.name}</span>
              {c.detail && <span className="text-fg-muted"> — {c.detail}</span>}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

const looksLikeCommand = (s: string) => /^(sudo |apt|dpkg|systemctl|rm |mv )/.test(s);

/**
 * Recovery instructions, rendered prominently. `requires_manual_recovery` is an alert (the server
 * is in an unknown package state); `rolled_back` explains what was undone.
 */
export function RecoveryBlock({
  steps,
  manual,
  serverName,
}: {
  steps: string[];
  manual: boolean;
  serverName?: string;
}) {
  const { t } = useI18n();
  return (
    <Notice
      tone={manual ? 'crit' : 'warn'}
      glyph={manual ? '✕' : '▲'}
      role={manual ? 'alert' : 'status'}
      title={
        manual
          ? t('p12.recovery.manualTitle', { server: serverName ?? '' })
          : t('p12.recovery.rolledBackTitle', { server: serverName ?? '' })
      }
    >
      <div data-testid="recovery" data-manual={manual} className="flex flex-col gap-1.5">
        <span className="text-fg-2">
          {manual ? t('p12.recovery.manualBody') : t('p12.recovery.rolledBackBody')}
        </span>
        <ol className="m-0 flex flex-col gap-1 pl-5">
          {steps.map((s, i) => (
            <li key={i} className="text-[13px]">
              {looksLikeCommand(s) ? (
                <code className="rounded bg-surface px-1.5 py-0.5 font-mono text-[12.5px] select-all">
                  {s}
                </code>
              ) : (
                s
              )}
            </li>
          ))}
        </ol>
      </div>
    </Notice>
  );
}

const OP_STEPS = ['queued', 'running', 'verify', 'result'] as const;

/** Progress of one operation: queued → running → verification → result. */
export function OperationSteps({ op }: { op: Pick<PluginOperationView, 'status' | 'result'> }) {
  const { t } = useI18n();
  const live = isOpLive(op.status);
  const cur = op.status === 'queued' ? 0 : op.status === 'running' ? 1 : OP_STEPS.length;
  const tone = operationTone(op);
  return (
    <ol
      className="m-0 flex list-none flex-wrap gap-1 p-0"
      aria-label={t('p12.op.steps')}
      data-testid="op-steps"
    >
      {OP_STEPS.map((s, i) => {
        const done = i < cur;
        const failed =
          !live &&
          ((s === 'result' && tone !== 'ok') ||
            (s === 'verify' && op.result?.verify?.ok === false));
        const skipped = !live && s === 'verify' && !op.result?.verify;
        return (
          <li
            key={s}
            aria-current={live && i === cur ? 'step' : undefined}
            className={cn(
              'flex items-center gap-1 rounded-full px-2 py-0.5 text-[11.5px]',
              failed
                ? 'bg-crit-bg text-crit'
                : live && i === cur
                  ? 'bg-info-bg font-medium text-info'
                  : done && !skipped
                    ? 'bg-ok-bg text-ok'
                    : 'bg-chip text-fg-muted',
            )}
          >
            <span aria-hidden="true">
              {failed ? '✕' : skipped ? '–' : done ? '✓' : live && i === cur ? '◌' : '·'}
            </span>
            {t(`p12.step.${s}` as MessageKey)}
          </li>
        );
      })}
    </ol>
  );
}

export const toneOfState = (inst: Parameters<typeof installDisplay>[0]): Tone =>
  installDisplay(inst).tone;
