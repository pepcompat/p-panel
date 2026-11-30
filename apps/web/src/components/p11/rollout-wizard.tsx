'use client';

import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import type { ApiError } from '@/lib/api/errors';
import { firewallPlanApi, firewallRolloutsApi } from '@/lib/api/p11-endpoints';
import {
  BATCH_DEFAULT,
  BATCH_MAX,
  BATCH_MIN,
  ROLLBACK_DEFAULT_SEC,
  ROLLBACK_MAX_SEC,
  ROLLBACK_MIN_SEC,
  type FirewallRolloutDetail,
  type ValidateResult,
} from '@/lib/api/p11-types';
import { blockedDetails, targetLabel, validateTargets, wizardGate } from '@/lib/p11-gates';
import { p11k, useFirewallPolicies, useFirewallPolicy } from '@/lib/p11-queries';
import { envBadgeKey } from '@/lib/servers';
import { wrap } from '@/components/p3/action-dialog';
import { Button } from '@/components/ui/button';
import { Card, PageHeader } from '@/components/ui/card';
import { EnvBadge } from '@/components/ui/badge';
import { Field, Input, Select } from '@/components/ui/form';
import { GatedButton } from '@/components/ui/gated-button';
import { ErrorState, Notice } from '@/components/ui/states';
import { cn } from '@/lib/utils';
import {
  AckList,
  BackendBadge,
  FindingList,
  LockoutBlock,
  RiskBadge,
  RuleDiffView,
  SectionTitle,
} from './bits';

export const PHASES = [
  'select',
  'diff',
  'impact',
  'approval',
  'apply',
  'verify',
  'commit',
] as const;
export type Phase = (typeof PHASES)[number];

/** Select → Diff → Impact → Canary/Approval → Apply (timed rollback) → Verify → Commit/Restore. */
export function PhaseStepper({ current }: { current: Phase }) {
  const { t } = useI18n();
  const idx = PHASES.indexOf(current);
  return (
    <ol
      className="m-0 flex list-none flex-wrap gap-1 p-0"
      aria-label={t('p11.wizard.steps')}
      data-testid="phase-stepper"
    >
      {PHASES.map((p, i) => (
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
          {t(`p11.phase.${p}` as MessageKey)}
        </li>
      ))}
    </ol>
  );
}

export function RolloutWizard() {
  const { t } = useI18n();
  const router = useRouter();
  const sp = useSearchParams();
  const qc = useQueryClient();
  const policies = useFirewallPolicies();
  const [policyId, setPolicyId] = useState(sp.get('policy') ?? '');
  const [versionId, setVersionId] = useState(sp.get('version') ?? '');
  const policy = useFirewallPolicy(policyId || null);
  const [step, setStep] = useState<Phase>('select');
  const [acked, setAcked] = useState<string[]>([]);
  const [canary, setCanary] = useState('');
  const [batchSize, setBatchSize] = useState(String(BATCH_DEFAULT));
  const [rollbackAfter, setRollbackAfter] = useState(String(ROLLBACK_DEFAULT_SEC));

  // default to the latest version of the chosen policy
  useEffect(() => {
    const vs = policy.data?.versions ?? [];
    if (vs.length && !vs.some((v) => v.id === versionId)) setVersionId(vs[0]!.id);
  }, [policy.data, versionId]);

  const validate = useMutation<ValidateResult, ApiError>({
    mutationFn: wrap(() => firewallPlanApi.validate({ policyId, versionId })),
    onSuccess: (v) => {
      setAcked([]);
      const first =
        v.targets.find((x) => x.environment !== 'production' && x.serverId) ??
        v.targets.find((x) => x.serverId);
      setCanary(first?.serverId ?? '');
      setStep('diff');
    },
  });
  const v = validate.data ?? null;
  const gate = useMemo(() => wizardGate(validateTargets(v), acked), [v, acked]);
  const prod = !!v?.targets.some((x) => x.environment === 'production');
  const batchOk = /^\d+$/.test(batchSize) && +batchSize >= BATCH_MIN && +batchSize <= BATCH_MAX;
  const rbOk =
    /^\d+$/.test(rollbackAfter) &&
    +rollbackAfter >= ROLLBACK_MIN_SEC &&
    +rollbackAfter <= ROLLBACK_MAX_SEC;

  const create = useMutation<FirewallRolloutDetail, ApiError>({
    mutationFn: wrap(() =>
      firewallRolloutsApi.create({
        policyId,
        versionId,
        ...(canary ? { canaryServerIds: [canary] } : {}),
        batchSize: Number(batchSize),
        rollbackAfterSec: Number(rollbackAfter),
      }),
    ),
    onSuccess: async (r) => {
      await qc.invalidateQueries({ queryKey: p11k.all });
      router.push(`/firewall/rollouts/${r.id}`);
    },
  });
  const serverBlocked = blockedDetails(create.error);
  const activePolicies = (policies.data ?? []).filter((p) => !p.archivedAt);

  const nav = (
    back: Phase | null,
    next: { label: string; onClick: () => void; disabled?: boolean; testId?: string },
  ) => (
    <div className="flex flex-wrap gap-2 border-t border-line-soft pt-3">
      {back && <Button onClick={() => setStep(back)}>{t('p11.wizard.back')}</Button>}
      <Button
        variant="primary"
        disabled={next.disabled}
        onClick={next.onClick}
        data-testid={next.testId ?? 'wizard-next'}
      >
        {next.label}
      </Button>
    </div>
  );

  return (
    <div className="flex max-w-[1200px] flex-col gap-4 p-4 sm:p-6" data-testid="rollout-wizard">
      <Link href="/firewall?tab=rollouts" className="self-start text-[13px]">
        {t('p11.backToRollouts')}
      </Link>
      <PageHeader title={t('p11.wizard.title')} subtitle={t('p11.wizard.subtitle')} />
      <PhaseStepper current={step} />

      {step === 'select' && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="wz-select-h">
          <SectionTitle id="wz-select-h">{t('p11.phase.select')}</SectionTitle>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t('p11.wizard.policy')}>
              {(p) => (
                <Select
                  {...p}
                  value={policyId}
                  onChange={(e) => {
                    setPolicyId(e.target.value);
                    setVersionId('');
                    validate.reset();
                  }}
                >
                  <option value="">{t('p11.rule.pick')}</option>
                  {activePolicies.map((x) => (
                    <option key={x.id} value={x.id}>
                      {x.name} · {t(`p11.policy.kind.${x.targetKind}` as MessageKey)}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Field label={t('p11.wizard.version')} hint={t('p11.wizard.versionHint')}>
              {(p) => (
                <Select
                  {...p}
                  value={versionId}
                  disabled={!policy.data}
                  onChange={(e) => setVersionId(e.target.value)}
                >
                  {(policy.data?.versions ?? []).map((x) => (
                    <option key={x.id} value={x.id}>
                      v{x.version}
                      {x.note ? ` · ${x.note}` : ''}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          </div>
          {policy.data && (
            <p className="m-0 text-[12.5px] text-fg-muted">
              {t('p11.wizard.reaches', {
                scopes:
                  policy.data.assignments
                    .map(
                      (a) =>
                        `${t(`p11.scope.${a.scopeType}` as MessageKey)}: ${a.scopeLabel ?? a.scopeId}`,
                    )
                    .join(' · ') || t('common.dash'),
              })}
            </p>
          )}
          {validate.error && <ErrorState error={validate.error} />}
          {nav(null, {
            label: validate.isPending ? t('p11.wizard.validating') : t('p11.wizard.toDiff'),
            disabled: !policyId || !versionId || validate.isPending,
            onClick: () => validate.mutate(),
          })}
        </Card>
      )}

      {step === 'diff' && v && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="wz-diff-h">
          <SectionTitle id="wz-diff-h">{t('p11.phase.diff')}</SectionTitle>
          <p className="m-0 text-[12.5px] text-fg-muted">{t('p11.wizard.diffIntro')}</p>
          {v.targets.length === 0 && (
            <Notice tone="warn" glyph="▲">
              {t('p11.wizard.noTargets')}
            </Notice>
          )}
          {v.targets.map((x) => (
            <section
              key={`${x.backendId}-${targetLabel(x)}`}
              className="flex flex-col gap-2 rounded-md border border-line px-3 py-2.5"
              aria-label={targetLabel(x)}
              data-testid="wizard-target"
              data-server={targetLabel(x)}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[13px] font-medium">{targetLabel(x)}</span>
                {x.environment && (
                  <EnvBadge
                    env={x.environment}
                    label={t(envBadgeKey(x.environment))}
                    className="px-1.5 py-0 text-[10.5px]"
                  />
                )}
                <BackendBadge kind={x.backendKind} />
                <RiskBadge risk={x.preflight.risk} />
              </div>
              {x.diff ? (
                <RuleDiffView diff={x.diff} />
              ) : (
                <span className="text-[12.5px] text-fg-muted">{t('p11.wizard.noObservation')}</span>
              )}
              {x.backendKind !== 'do_cloud' && (
                <span className="text-[12px] text-fg-muted" data-testid="external-preserved">
                  {t('p11.wizard.externalPreserved')}{' '}
                  {x.serverId && (
                    <Link href={`/servers/${x.serverId}/firewall`}>
                      {t('p11.wizard.seeExternal')}
                    </Link>
                  )}
                </span>
              )}
            </section>
          ))}
          {nav('select', { label: t('p11.wizard.toImpact'), onClick: () => setStep('impact') })}
        </Card>
      )}

      {step === 'impact' && v && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="wz-impact-h">
          <div className="flex flex-wrap items-center gap-2">
            <SectionTitle id="wz-impact-h">{t('p11.phase.impact')}</SectionTitle>
            <RiskBadge risk={v.risk} />
          </div>
          <p className="m-0 text-[12.5px] text-fg-muted">{t('p11.wizard.impactIntro')}</p>
          {gate.blocking.length > 0 && (
            <LockoutBlock lockout={gate.lockout} count={gate.blocking.length} />
          )}
          <FindingList
            items={v.targets.flatMap((x) =>
              x.preflight.findings.map((f) => ({ ...f, serverName: targetLabel(x) })),
            )}
            empty={t('p11.wizard.noFindings')}
          />
          {gate.blocking.length === 0 && gate.highCodes.length > 0 && (
            <AckList codes={gate.highCodes} acked={acked} onChange={setAcked} />
          )}
          {nav('diff', {
            label: t('p11.wizard.toApproval'),
            disabled: !gate.canProceed,
            onClick: () => setStep('approval'),
          })}
          {gate.blocking.length > 0 && (
            <p className="m-0 text-[12px] text-crit" data-testid="no-override">
              {t('p11.block.noOverride')}
            </p>
          )}
        </Card>
      )}

      {step === 'approval' && v && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="wz-approval-h">
          <SectionTitle id="wz-approval-h">{t('p11.phase.approval')}</SectionTitle>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label={t('p11.wizard.canary')} hint={t('p11.wizard.canaryHint')}>
              {(p) => (
                <Select
                  {...p}
                  value={canary}
                  disabled={v.targets.length < 2}
                  onChange={(e) => setCanary(e.target.value)}
                >
                  {v.targets
                    .filter((x) => x.serverId)
                    .map((x) => (
                      <option key={x.serverId!} value={x.serverId!}>
                        {x.serverName}
                        {x.environment ? ` · ${x.environment}` : ''}
                      </option>
                    ))}
                </Select>
              )}
            </Field>
            <Field
              label={t('p11.wizard.batch')}
              hint={t('p11.wizard.batchHint', { min: BATCH_MIN, max: BATCH_MAX })}
              error={batchOk ? undefined : t('p11.wizard.batchErr')}
            >
              {(p) => (
                <Input
                  {...p}
                  type="number"
                  min={BATCH_MIN}
                  max={BATCH_MAX}
                  value={batchSize}
                  onChange={(e) => setBatchSize(e.target.value)}
                />
              )}
            </Field>
            <Field
              label={t('p11.wizard.rollback')}
              hint={t('p11.wizard.rollbackHint', { min: ROLLBACK_MIN_SEC, max: ROLLBACK_MAX_SEC })}
              error={rbOk ? undefined : t('p11.wizard.rollbackErr')}
            >
              {(p) => (
                <Input
                  {...p}
                  type="number"
                  min={ROLLBACK_MIN_SEC}
                  max={ROLLBACK_MAX_SEC}
                  value={rollbackAfter}
                  onChange={(e) => setRollbackAfter(e.target.value)}
                />
              )}
            </Field>
          </div>
          <Notice tone={prod ? 'warn' : 'info'} glyph={prod ? '▲' : '◆'} role="note">
            <span data-testid="approval-note">
              {prod ? t('p11.wizard.prodApproval') : t('p11.wizard.noApproval')}
            </span>
          </Notice>
          {gate.highCodes.length > 0 && (
            <p className="m-0 text-[12px] text-fg-muted">
              {t('p11.wizard.ackAgain', { codes: gate.highCodes.join(', ') })}
            </p>
          )}
          {serverBlocked && (
            <>
              <LockoutBlock
                lockout={serverBlocked.some((b) =>
                  b.findings.some((f) => f.code.startsWith('LOCKOUT_')),
                )}
                count={serverBlocked.reduce((n, b) => n + b.findings.length, 0)}
              />
              <FindingList
                items={serverBlocked.flatMap((b) =>
                  b.findings.map((f) => ({ ...f, serverName: b.serverName })),
                )}
              />
            </>
          )}
          {create.error && !serverBlocked && <ErrorState error={create.error} />}
          <div className="flex flex-wrap gap-2 border-t border-line-soft pt-3">
            <Button onClick={() => setStep('impact')}>{t('p11.wizard.back')}</Button>
            <GatedButton
              perm="policies.manage"
              variant="primary"
              data-testid="wizard-create"
              disabled={!gate.canProceed || !batchOk || !rbOk || create.isPending}
              onClick={() => create.mutate()}
            >
              {create.isPending
                ? t('common.saving')
                : prod
                  ? t('p11.wizard.createApproval')
                  : t('p11.wizard.create')}
            </GatedButton>
          </div>
        </Card>
      )}
    </div>
  );
}
