'use client';

import Link from 'next/link';
import { useMemo, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import type { Environment, Server } from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import type { ApiError } from '@/lib/api/errors';
import { isApiError } from '@/lib/api/errors';
import { pluginPlansApi, pluginsApi } from '@/lib/api/p12-endpoints';
import {
  effectivePluginPorts,
  type PlanTarget,
  type PluginManifest,
  type PluginOperationView,
  type PluginPlanView,
} from '@/lib/api/p12-types';
import {
  PLAN_STARTED,
  defaultOptions,
  defaultVersion,
  isOpLive,
  acknowledgedCodes,
  notInstallableReason,
  operationTone,
  osCompatible,
  planActions,
  planDisplay,
  planGate,
  planIsProduction,
  targetBlocked,
  targetBlockedKey,
  validateOptions,
  warningKey,
} from '@/lib/p12-gates';
import { p12k, useOperations, usePlan, usePlugin } from '@/lib/p12-queries';
import { useServers } from '@/lib/queries';
import { useAuth } from '@/lib/auth/auth-provider';
import { envBadgeKey } from '@/lib/servers';
import { formatDateTime } from '@/lib/time';
import { ActionDialog, wrap } from '@/components/p3/action-dialog';
import { EnvBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, PageHeader } from '@/components/ui/card';
import { Field, Select } from '@/components/ui/form';
import { GatedButton } from '@/components/ui/gated-button';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { Tip } from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';
import {
  FindingList,
  InstallStateBadge,
  OperationBadge,
  OperationSteps,
  PlanStatusBadge,
  RecoveryBlock,
  RiskBadge,
  ScopeBadge,
  SectionTitle,
  VerifyChecks,
} from './bits';
import { OptionControl } from './option-control';

export const WIZARD_PHASES = [
  'targets',
  'options',
  'preflight',
  'plan',
  'approval',
  'execute',
  'verify',
] as const;
export type WizardPhase = (typeof WIZARD_PHASES)[number];

export function WizardStepper({ current }: { current: WizardPhase }) {
  const { t } = useI18n();
  const idx = WIZARD_PHASES.indexOf(current);
  return (
    <ol
      className="m-0 flex list-none flex-wrap gap-1 p-0"
      aria-label={t('p12.wizard.steps')}
      data-testid="wizard-stepper"
    >
      {WIZARD_PHASES.map((p, i) => (
        <li
          key={p}
          aria-current={i === idx ? 'step' : undefined}
          className={cn(
            'flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[12px]',
            i === idx
              ? 'bg-accent-strong font-medium text-on-accent'
              : i < idx
                ? 'bg-ok-bg text-ok'
                : 'bg-chip text-fg-muted',
          )}
        >
          <span aria-hidden="true">{i < idx ? '✓' : i + 1}</span>
          {t(`p12.phase.${p}` as MessageKey)}
        </li>
      ))}
    </ol>
  );
}

function Nav({
  back,
  onBack,
  next,
}: {
  back?: string;
  onBack?: () => void;
  next?: { label: string; onClick: () => void; disabled?: boolean; testId?: string };
}) {
  return (
    <div className="flex flex-wrap gap-2 border-t border-line-soft pt-3">
      {onBack && <Button onClick={onBack}>{back}</Button>}
      {next && (
        <Button
          variant="primary"
          disabled={next.disabled}
          onClick={next.onClick}
          data-testid={next.testId ?? 'wizard-next'}
        >
          {next.label}
        </Button>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- targets + options (no plan yet)

function NewPlan({ m }: { m: PluginManifest }) {
  const { t } = useI18n();
  const router = useRouter();
  const sp = useSearchParams();
  const servers = useServers();
  const plugin = usePlugin(m.id);
  const [step, setStep] = useState<'targets' | 'options'>('targets');
  const [picked, setPicked] = useState<string[]>(() => {
    const s = sp.get('server');
    return s ? [s] : [];
  });
  const [versionId, setVersionId] = useState(defaultVersion(m));
  const [raw, setRaw] = useState<Record<string, unknown>>(() => defaultOptions(m));
  const v = useMemo(() => validateOptions(m, raw), [m, raw]);
  const create = useMutation<PluginPlanView, ApiError>({
    mutationFn: wrap(() =>
      pluginsApi.createPlan(m.id, {
        serverIds: picked,
        action: 'install',
        ...(versionId ? { versionId } : {}),
        options: v.values,
      }),
    ),
    onSuccess: (p) => router.replace(`/plugins/${m.id}/install?plan=${p.planId}`),
  });
  const list = (servers.data?.items ?? []).filter(
    (x) => x.status !== 'revoked' && x.status !== 'enrolling',
  );
  const instOn = (sid: string) =>
    plugin.data?.servers
      .find((x) => x.serverId === sid)
      ?.installations.find(
        (i) => i.state !== 'uninstalled' && (m.scope !== 'app' || i.versionId === versionId),
      );
  const adapterOk = (sid: string) =>
    plugin.data?.servers.find((x) => x.serverId === sid)?.adapterAvailable;
  const toggle = (id: string, on: boolean) =>
    setPicked((p) => (on ? [...new Set([...p, id])] : p.filter((x) => x !== id)));
  const version = m.versions.find((x) => x.id === versionId);

  return (
    <>
      <WizardStepper current={step} />
      {step === 'targets' && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="wz-targets-h">
          <SectionTitle id="wz-targets-h">{t('p12.phase.targets')}</SectionTitle>
          <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.wizard.targetsIntro')}</p>
          {servers.isPending ? (
            <Skeleton className="h-32 w-full" />
          ) : servers.isError ? (
            <ErrorState error={servers.error} onRetry={() => void servers.refetch()} />
          ) : (
            <fieldset className="m-0 flex flex-col gap-1 border-0 p-0">
              <legend className="sr-only">{t('p12.phase.targets')}</legend>
              {list.map((x: Server) => {
                const blocked = targetBlockedKey(x);
                const compat = osCompatible(m, x);
                const inst = instOn(x.id);
                return (
                  <label
                    key={x.id}
                    className={cn(
                      'flex flex-wrap items-center gap-2 rounded-md border border-line px-3 py-2 text-[13px]',
                      blocked && 'bg-chip text-fg-muted',
                    )}
                    data-testid="target-option"
                    data-server={x.name}
                  >
                    <input
                      type="checkbox"
                      disabled={!!blocked}
                      checked={picked.includes(x.id)}
                      onChange={(e) => toggle(x.id, e.target.checked)}
                      aria-describedby={blocked ? `tb-${x.id}` : undefined}
                    />
                    <span className="font-mono font-medium">{x.name}</span>
                    <EnvBadge
                      env={x.environment}
                      label={t(envBadgeKey(x.environment))}
                      className="px-1.5 py-0 text-[10.5px]"
                    />
                    <span className="text-[12px] text-fg-muted">
                      {x.os ? `${x.os.id} ${x.os.version} ${x.os.arch ?? ''}` : t('common.dash')}
                    </span>
                    {inst && <InstallStateBadge inst={inst} />}
                    {compat === false && (
                      <span className="text-[12px] text-warn">▲ {t('p12.wizard.osHint')}</span>
                    )}
                    {adapterOk(x.id) === false && (
                      <span className="text-[12px] text-warn">▲ {t('p12.wizard.adapterHint')}</span>
                    )}
                    {blocked && (
                      <span id={`tb-${x.id}`} className="text-[12px] text-fg-muted">
                        {t(blocked)}
                      </span>
                    )}
                  </label>
                );
              })}
            </fieldset>
          )}
          <Nav
            next={{
              label: t('p12.wizard.toOptions'),
              disabled: picked.length === 0,
              onClick: () => setStep('options'),
            }}
          />
        </Card>
      )}
      {step === 'options' && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="wz-options-h">
          <SectionTitle id="wz-options-h">{t('p12.phase.options')}</SectionTitle>
          <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.wizard.optionsIntro')}</p>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t('p12.wizard.version')}>
              {(p) => (
                <Select {...p} value={versionId} onChange={(e) => setVersionId(e.target.value)}>
                  {m.versions.map((x) => (
                    <option key={x.id} value={x.id}>
                      {x.id}
                      {x.default ? ` · ${t('p12.detail.default')}` : ''}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            {version?.artifacts && (
              <div className="flex flex-col gap-0.5 text-[12px] text-fg-muted">
                <span>{t('p12.wizard.artifact')}</span>
                {Object.entries(version.artifacts).map(([arch, a]) =>
                  a ? (
                    <span key={arch} className="font-mono">
                      {arch}: sha256 {a.sha256.slice(0, 24)}…
                    </span>
                  ) : null,
                )}
              </div>
            )}
            {m.options.map((o) => (
              <OptionControl
                key={o.key}
                option={o}
                value={raw[o.key]}
                error={v.errors[o.key]}
                onChange={(val) => setRaw((r) => ({ ...r, [o.key]: val }))}
              />
            ))}
          </div>
          {m.options.length === 0 && (
            <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.wizard.noOptions')}</p>
          )}
          {m.ports.length > 0 && (
            <Notice tone="info" glyph="◆" role="note">
              <span data-testid="bind-note">
                {effectivePluginPorts(m, v.values)
                  .map((p) =>
                    t('p12.wizard.portNote', {
                      port: p.port,
                      proto: p.proto,
                      bind: t(`p12.bind.${p.bind}` as MessageKey),
                    }),
                  )
                  .join(' ')}
              </span>
            </Notice>
          )}
          <Notice
            tone={m.scope === 'host' ? 'warn' : 'info'}
            glyph={m.scope === 'host' ? '▲' : '◆'}
            role="note"
          >
            {m.scope === 'host' ? t('p12.wizard.hostScope') : t('p12.wizard.appScope')}
          </Notice>
          {create.error && <ErrorState error={create.error} />}
          <Nav
            back={t('p12.wizard.back')}
            onBack={() => setStep('targets')}
            next={{
              label: create.isPending ? t('p12.wizard.preflighting') : t('p12.wizard.runPreflight'),
              disabled: !v.ok || create.isPending || picked.length === 0,
              onClick: () => create.mutate(),
            }}
          />
        </Card>
      )}
    </>
  );
}

// ---------------------------------------------------------------- plan flow (plan exists)

function TargetHeader({ x }: { x: PlanTarget }) {
  const { t } = useI18n();
  const env = x.environment as Environment | null;
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="font-mono text-[13px] font-medium">{x.serverName ?? x.serverId}</span>
      {env && (
        <EnvBadge env={env} label={t(envBadgeKey(env))} className="px-1.5 py-0 text-[10.5px]" />
      )}
    </div>
  );
}

function OperationCard({ x, op }: { x: PlanTarget; op: PluginOperationView | undefined }) {
  if (!op)
    return (
      <section
        className="flex flex-col gap-2 rounded-md border border-line px-3 py-2.5"
        aria-label={x.serverName ?? x.serverId}
      >
        <TargetHeader x={x} />
        <Skeleton className="h-6 w-64" />
      </section>
    );
  const manual =
    op.status === 'requires_manual_recovery' || op.result?.status === 'requires_manual_recovery';
  const rolledBack = op.status === 'rolled_back' || op.result?.status === 'rolled_back';
  const recovery = op.recovery.length ? op.recovery : (op.result?.recovery ?? []);
  return (
    <section
      className="flex flex-col gap-2 rounded-md border border-line px-3 py-2.5"
      aria-label={x.serverName ?? x.serverId}
      data-testid="op-target"
      data-server={x.serverName ?? undefined}
      data-tone={operationTone(op)}
    >
      <div className="flex flex-wrap items-center gap-2">
        <TargetHeader x={x} />
        <OperationBadge op={op} />
        {op.result?.status && !isOpLive(op.status) && (
          <span className="font-mono text-[12px] text-fg-muted">{op.result.status}</span>
        )}
      </div>
      <OperationSteps op={op} />
      {!isOpLive(op.status) && <VerifyChecks verify={op.result?.verify ?? null} />}
      {recovery.length > 0 && (manual || rolledBack) && (
        <RecoveryBlock steps={recovery} manual={manual} serverName={x.serverName ?? undefined} />
      )}
      {op.error && (
        <p className="m-0 font-mono text-[12px] text-crit">
          {op.error.code}
          {op.error.message ? `: ${op.error.message}` : ''}
        </p>
      )}
    </section>
  );
}

function PlanFlow({ m, planId }: { m: PluginManifest; planId: string }) {
  const { t, locale } = useI18n();
  const qc = useQueryClient();
  const { me } = useAuth();
  const q = usePlan(planId);
  const [step, setStep] = useState<'preflight' | 'plan' | 'approval' | 'execute'>('preflight');
  const [acked, setAcked] = useState<string[]>([]);
  const [dialog, setDialog] = useState<'approve' | 'execute' | null>(null);
  const p = q.data;
  const opIds = (p?.targets ?? []).map((x) => x.operationId).filter((x): x is string => !!x);
  const opsQ = useOperations(opIds);
  const ops = new Map(opsQ.flatMap((r) => (r.data ? [[r.data.id, r.data] as const] : [])));
  const opList = [...ops.values()];

  if (q.isPending) return <Skeleton className="h-48 w-full" />;
  if (q.isError || !p)
    return isApiError(q.error) && q.error.status === 404 ? (
      <EmptyState title={t('p12.plan.notFound')} />
    ) : (
      <ErrorState error={q.error} onRetry={() => void q.refetch()} />
    );

  const started = PLAN_STARTED.includes(p.status);
  const gate = planGate(p, acked);
  const prod = planIsProduction(p);
  const acts = planActions(p, me?.user.id);
  const refresh = () => qc.invalidateQueries({ queryKey: p12k.all });
  const opsLive =
    opIds.length > 0 && (opList.length < opIds.length || opList.some((o) => isOpLive(o.status)));
  const phase: WizardPhase = started
    ? p.status === 'executing' || opsLive
      ? 'execute'
      : 'verify'
    : step;
  const disp = planDisplay(p, opList);
  const finished = phase === 'verify';
  const okCount = opList.filter((o) => operationTone(o) === 'ok').length;

  return (
    <>
      <WizardStepper current={phase} />
      <div className="flex flex-wrap items-center gap-2 text-[12.5px] text-fg-muted">
        <PlanStatusBadge plan={p} ops={finished ? opList : undefined} />
        <span>
          {t('p12.plan.meta', {
            action: t(`p12.action.${p.action}` as MessageKey),
            version: p.versionId,
            who: p.createdByLabel ?? p.createdBy,
            when: formatDateTime(p.createdAt, locale),
          })}
        </span>
        {p.planHash && (
          <span className="font-mono">{t('p12.plan.hash', { h: p.planHash.slice(0, 12) })}</span>
        )}
      </div>
      {p.status === 'stale' && (
        <Notice tone="warn" glyph="▲" role="alert" title={t('p12.plan.staleTitle')}>
          {t('p12.plan.staleBody')}{' '}
          <Link href={`/plugins/${m.id}/install`}>{t('p12.plan.again')}</Link>
        </Notice>
      )}

      {!started && step === 'preflight' && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="wz-pf-h">
          <SectionTitle id="wz-pf-h">{t('p12.phase.preflight')}</SectionTitle>
          <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.wizard.preflightIntro')}</p>
          {gate.pending && (
            <Notice tone="info" glyph="◌" role="status">
              <span data-testid="preflight-running">{t('p12.wizard.preflightRunning')}</span>
            </Notice>
          )}
          {!gate.pending && gate.runnable.length === 0 && (
            <Notice tone="crit" glyph="✕" role="alert" title={t('p12.wizard.allBlockedTitle')}>
              <span data-testid="preflight-blocked">{t('p12.wizard.allBlockedBody')}</span>
            </Notice>
          )}
          {p.targets.map((x) => {
            const pending = x.status === 'preflighting' || !x.preflight.done;
            const blocked = !pending && targetBlocked(x);
            const warns = x.preflight.findings.filter((f) => f.severity === 'warning');
            return (
              <section
                key={x.serverId}
                className={cn(
                  'flex flex-col gap-2 rounded-md border px-3 py-2.5',
                  blocked ? 'border-crit' : 'border-line',
                )}
                aria-label={x.serverName ?? x.serverId}
                data-testid="preflight-target"
                data-server={x.serverName ?? undefined}
                data-blocked={blocked}
              >
                <TargetHeader x={x} />
                {pending ? (
                  <span className="text-[12.5px] text-info">◌ {t('p12.wizard.preflightOne')}</span>
                ) : (
                  <>
                    {blocked && (
                      <p
                        className="m-0 text-[12.5px] font-medium text-crit"
                        data-testid="target-stopped"
                      >
                        ✕ {t('p12.wizard.targetStopped')}
                      </p>
                    )}
                    <FindingList
                      findings={x.preflight.findings}
                      empty={t('p12.wizard.preflightOk')}
                    />
                  </>
                )}
                {!pending && !blocked && warns.length > 0 && (
                  <fieldset className="m-0 flex flex-col gap-1.5 rounded-md border border-notice-line bg-notice-bg px-3 pt-1 pb-2.5">
                    <legend className="px-1 text-[12.5px] font-medium">
                      {t('p12.ack.legend')}
                    </legend>
                    {warns.map((f) => {
                      const k = warningKey(x.serverId, f.code);
                      return (
                        <label key={k} className="flex items-start gap-2 text-[13px]">
                          <input
                            type="checkbox"
                            className="mt-1"
                            checked={acked.includes(k)}
                            onChange={(e) =>
                              setAcked((a) =>
                                e.target.checked ? [...a, k] : a.filter((y) => y !== k),
                              )
                            }
                          />
                          <span>
                            {t('p12.ack.item', {
                              code: f.code,
                              server: x.serverName ?? x.serverId,
                            })}
                          </span>
                        </label>
                      );
                    })}
                  </fieldset>
                )}
              </section>
            );
          })}
          <Nav
            next={{
              label: t('p12.wizard.toPlan'),
              disabled: !gate.canProceed,
              onClick: () => setStep('plan'),
            }}
          />
          {!gate.pending && gate.runnable.length > 0 && gate.unacked.length > 0 && (
            <p className="m-0 text-[12px] text-fg-muted">{t('p12.wizard.ackFirst')}</p>
          )}
        </Card>
      )}

      {!started && step === 'plan' && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="wz-plan-h">
          <div className="flex flex-wrap items-center gap-2">
            <SectionTitle id="wz-plan-h">{t('p12.phase.plan')}</SectionTitle>
            <RiskBadge risk={p.risk} />
            <ScopeBadge scope={m.scope} />
          </div>
          <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.wizard.planIntro')}</p>
          {gate.blocked.length > 0 && (
            <Notice tone="warn" glyph="▲" role="status">
              <span data-testid="skipped-targets">
                {t('p12.wizard.skipped', {
                  servers: gate.blocked.map((x) => x.serverName ?? x.serverId).join(', '),
                })}
              </span>
            </Notice>
          )}
          {gate.runnable.map((x) => (
            <section
              key={x.serverId}
              className="flex flex-col gap-2 rounded-md border border-line px-3 py-2.5"
              aria-label={x.serverName ?? x.serverId}
              data-testid="plan-target"
              data-server={x.serverName ?? undefined}
            >
              <TargetHeader x={x} />
              <ol
                className="m-0 flex flex-col gap-0.5 pl-5 text-[12.5px]"
                data-testid="plan-actions"
              >
                {x.actions.map((a, i) => (
                  <li key={i}>{a}</li>
                ))}
              </ol>
              {m.scope === 'host' && m.category === 'runtimes' && (
                <div
                  className="flex flex-col gap-1 rounded-md border border-notice-line bg-notice-bg px-3 py-2 text-[12.5px]"
                  data-testid="impact"
                >
                  <b>{t('p12.wizard.impactTitle')}</b>
                  {x.impact.length ? (
                    <ul className="m-0 list-none p-0">
                      {x.impact.map((a) => (
                        <li key={a.applicationId} data-testid="impact-app">
                          <span className="font-mono">{a.name}</span>
                          <span className="text-fg-muted">
                            {' · '}
                            {a.binding
                              ? t('p12.wizard.impactBound', {
                                  runtime: `${a.binding.runtime} ${a.binding.version}`,
                                  scope: t(
                                    a.binding.scope === 'app' ? 'p12.scope.app' : 'p12.scope.host',
                                  ),
                                })
                              : t('p12.wizard.impactUnknown')}
                          </span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <span className="text-fg-muted">{t('p12.wizard.impactNone')}</span>
                  )}
                </div>
              )}
            </section>
          ))}
          {m.scope === 'app' && (
            <Notice tone="info" glyph="◆" role="note">
              {t('p12.wizard.appScope')}
            </Notice>
          )}
          <Notice
            tone={p.approvalRequired ? 'warn' : 'info'}
            glyph={p.approvalRequired ? '▲' : '◆'}
            role="note"
          >
            <span data-testid="approval-note">
              {p.approvalRequired
                ? t('p12.wizard.approvalRequired', {
                    reasons: p.approvalReasons
                      .map((r) => t(`p12.approval.reason.${r}` as MessageKey))
                      .join(', '),
                  })
                : t('p12.wizard.noApproval')}
            </span>
          </Notice>
          <Nav
            back={t('p12.wizard.back')}
            onBack={() => setStep('preflight')}
            next={{
              label: p.approvalRequired ? t('p12.wizard.toApproval') : t('p12.wizard.toExecute'),
              onClick: () => setStep(p.approvalRequired ? 'approval' : 'execute'),
            }}
          />
        </Card>
      )}

      {!started && step === 'approval' && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="wz-appr-h">
          <SectionTitle id="wz-appr-h">{t('p12.phase.approval')}</SectionTitle>
          {p.approvedBy ? (
            <Notice tone="ok" glyph="●" role="status">
              <span data-testid="approved-by">
                {t('p12.approve.approvedBy', {
                  who: p.approvedByLabel ?? p.approvedBy,
                  when: p.approvedAt ? formatDateTime(p.approvedAt, locale) : '—',
                })}
              </span>
            </Notice>
          ) : (
            <Notice tone="warn" glyph="▲" role="status" title={t('p12.approve.waitingTitle')}>
              {acts.selfApproval ? (
                <span data-testid="self-approval-note">{t('p12.approve.selfNote')}</span>
              ) : (
                t('p12.approve.waitingBody')
              )}
            </Notice>
          )}
          <div className="flex flex-wrap gap-2 border-t border-line-soft pt-3">
            <Button onClick={() => setStep('plan')}>{t('p12.wizard.back')}</Button>
            {p.status === 'awaiting_approval' &&
              (acts.selfApproval ? (
                <Tip content={t('p12.approve.selfNote')}>
                  <span tabIndex={0} className="inline-flex rounded-md" aria-describedby="p12-self">
                    <Button variant="primary" disabled data-testid="approve-self">
                      {t('p12.approve.approve')}
                    </Button>
                    <span id="p12-self" className="sr-only">
                      {t('p12.approve.selfNote')}
                    </span>
                  </span>
                </Tip>
              ) : acts.canApprove ? (
                <Button
                  variant="primary"
                  onClick={() => setDialog('approve')}
                  data-testid="approve"
                >
                  {t('p12.approve.approve')}
                </Button>
              ) : (
                <span className="self-center text-[12.5px] text-fg-muted">
                  {t('p12.approve.noPerm')}
                </span>
              ))}
            {p.status === 'ready' && (
              <Button
                variant="primary"
                onClick={() => setStep('execute')}
                data-testid="wizard-next"
              >
                {t('p12.wizard.toExecute')}
              </Button>
            )}
          </div>
        </Card>
      )}

      {!started && step === 'execute' && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="wz-exec-h">
          <SectionTitle id="wz-exec-h">{t('p12.phase.execute')}</SectionTitle>
          <p className="m-0 text-[12.5px] text-fg-muted">
            {t('p12.wizard.executeIntro', { n: gate.runnable.length })}
          </p>
          {p.status === 'awaiting_approval' && (
            <Notice tone="warn" glyph="▲" role="status">
              {t('p12.approve.waitingBody')}
            </Notice>
          )}
          {prod && (
            <Notice tone="warn" glyph="▲" role="note">
              {t('p12.wizard.prodStepUp')}
            </Notice>
          )}
          <div className="flex flex-wrap gap-2 border-t border-line-soft pt-3">
            <Button onClick={() => setStep(p.approvalRequired ? 'approval' : 'plan')}>
              {t('p12.wizard.back')}
            </Button>
            <GatedButton
              perm="plugins.install"
              variant="primary"
              data-testid="plan-execute"
              disabled={!acts.canExecute || !gate.canProceed}
              onClick={() => setDialog('execute')}
            >
              {t(`p12.execute.${p.action}` as MessageKey)}
            </GatedButton>
          </div>
        </Card>
      )}

      {started && (
        <Card
          className="flex flex-col gap-3 p-4"
          aria-labelledby="wz-status-h"
          data-testid="plan-status-card"
        >
          <SectionTitle id="wz-status-h">
            {finished ? t('p12.phase.verify') : t('p12.phase.execute')}
          </SectionTitle>
          {finished && (
            <Notice
              tone={disp.tone === 'ok' ? 'ok' : disp.tone === 'warn' ? 'warn' : 'crit'}
              glyph={disp.tone === 'ok' ? '●' : disp.tone === 'warn' ? '▲' : '✕'}
              role={disp.tone === 'ok' ? 'status' : 'alert'}
            >
              <span data-testid="plan-result" data-tone={disp.tone}>
                {disp.tone === 'ok'
                  ? t(`p12.result.ok.${p.action}` as MessageKey, { n: okCount })
                  : disp.status === 'partially_failed'
                    ? t('p12.result.partial')
                    : t('p12.result.failed')}
              </span>
            </Notice>
          )}
          {p.targets
            .filter((x) => x.operationId)
            .map((x) => (
              <OperationCard key={x.serverId} x={x} op={ops.get(x.operationId!)} />
            ))}
          {p.targets.some((x) => !x.operationId) && (
            <p className="m-0 text-[12px] text-fg-muted">
              {t('p12.wizard.skipped', {
                servers: p.targets
                  .filter((x) => !x.operationId)
                  .map((x) => x.serverName ?? x.serverId)
                  .join(', '),
              })}
            </p>
          )}
          {finished && (
            <Link href={`/plugins/${m.id}`} className="self-start text-[13px]">
              {t('p12.wizard.toPlugin')}
            </Link>
          )}
        </Card>
      )}

      <ActionDialog
        open={dialog === 'approve'}
        onOpenChange={(o) => setDialog(o ? 'approve' : null)}
        title={t('p12.approve.title', { name: m.name })}
        body={t('p12.approve.body', {
          n: gate.runnable.length,
          who: p.createdByLabel ?? p.createdBy,
          hash: (p.planHash ?? '').slice(0, 12),
        })}
        confirmLabel={t('p12.approve.approve')}
        needsStepUp
        onConfirm={async (token) => {
          await pluginPlansApi.approve(p, token!);
          await refresh();
        }}
      />
      <ActionDialog
        open={dialog === 'execute'}
        onOpenChange={(o) => setDialog(o ? 'execute' : null)}
        title={t('p12.execute.title', { name: m.name, n: gate.runnable.length })}
        body={m.scope === 'host' ? t('p12.execute.bodyHost') : t('p12.execute.bodyApp')}
        confirmLabel={t(`p12.execute.${p.action}` as MessageKey)}
        danger={p.action === 'uninstall'}
        needsStepUp={prod}
        onConfirm={async (token) => {
          await pluginPlansApi.execute(p, acknowledgedCodes(acked), token);
          await refresh();
        }}
      />
    </>
  );
}

export function InstallWizard({ pluginId }: { pluginId: string }) {
  const { t } = useI18n();
  const sp = useSearchParams();
  const planId = sp.get('plan');
  const q = usePlugin(pluginId);
  const m = q.data?.manifest ?? null;
  const why = q.data ? notInstallableReason(q.data) : null;
  return (
    <div className="flex max-w-[1200px] flex-col gap-4 p-4 sm:p-6" data-testid="install-wizard">
      <Link href={`/plugins/${pluginId}`} className="self-start text-[13px]">
        {t('p12.wizard.backToPlugin')}
      </Link>
      <PageHeader
        title={
          q.data
            ? t(planId ? 'p12.wizard.planTitle' : 'p12.wizard.title', { name: q.data.name })
            : t('p12.wizard.titleShort')
        }
        subtitle={t('p12.wizard.subtitle')}
      />
      {q.isPending ? (
        <Skeleton className="h-48 w-full" />
      ) : q.isError || !q.data ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : why || !m ? (
        <Notice tone="neutral" glyph="○" role="alert">
          <span data-testid="not-installable">{t(why ?? 'p12.why.notInstallable')}</span>
        </Notice>
      ) : planId ? (
        <PlanFlow m={m} planId={planId} />
      ) : (
        <NewPlan m={m} />
      )}
    </div>
  );
}
