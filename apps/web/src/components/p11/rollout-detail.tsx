'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import { useAuth } from '@/lib/auth/auth-provider';
import { isApiError } from '@/lib/api/errors';
import { firewallRolloutsApi } from '@/lib/api/p11-endpoints';
import type {
  FirewallRolloutDetail,
  FirewallRolloutTarget,
  RolloutAction,
} from '@/lib/api/p11-types';
import {
  isProductionRollout,
  rolloutActions,
  rolloutDisplay,
  rolloutHighCodes,
  secondsLeft,
  shortSha,
} from '@/lib/p11-gates';
import { p11k, useFirewallRollout } from '@/lib/p11-queries';
import { envBadgeKey } from '@/lib/servers';
import { formatDateTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { ActionDialog } from '@/components/p3/action-dialog';
import { Button } from '@/components/ui/button';
import { Card, PageHeader } from '@/components/ui/card';
import { EnvBadge, OutlineTag, ToneBadge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { Tip } from '@/components/ui/tooltip';
import {
  AckList,
  BackendBadge,
  Countdown,
  FindingList,
  RolloutStatusBadge,
  SectionTitle,
  TargetStatusBadge,
} from './bits';
import { PhaseStepper, type Phase } from './rollout-wizard';

function Check({ ok, label }: { ok: boolean | null; label: string }) {
  const { t } = useI18n();
  const tone = ok === true ? 'ok' : ok === false ? 'crit' : 'off';
  return (
    <ToneBadge tone={tone} glyph={ok === true ? '✓' : ok === false ? '✕' : '○'} size="sm">
      {label}
      <span className="sr-only">
        :{' '}
        {ok === true
          ? t('p11.check.pass')
          : ok === false
            ? t('p11.check.fail')
            : t('p11.check.pending')}
      </span>
    </ToneBadge>
  );
}

function TargetRow({ x, now }: { x: FirewallRolloutTarget; now: number }) {
  const { t } = useI18n();
  const v = x.verification;
  return (
    <tr
      className="border-b border-line-subtle align-top"
      data-testid="target-row"
      data-server={x.serverName}
      data-status={x.status}
    >
      <td className="px-3 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {x.serverId ? (
            <Link href={`/servers/${x.serverId}/firewall`} className="font-mono">
              {x.serverName}
            </Link>
          ) : (
            <span className="font-mono">{x.serverName}</span>
          )}
          {x.environment && (
            <EnvBadge
              env={x.environment}
              label={t(envBadgeKey(x.environment))}
              className="px-1.5 py-0 text-[10.5px]"
            />
          )}
        </div>
        <BackendBadge kind={x.backendKind} />
      </td>
      <td className="px-3 py-2">
        <OutlineTag className="text-[11px]">
          {t(`p11.stage.${x.stage}` as MessageKey)}
          {x.stage === 'batch' ? ` #${x.position}` : ''}
        </OutlineTag>
      </td>
      <td className="px-3 py-2">
        <div className="flex flex-col gap-1">
          <TargetStatusBadge status={x.status} />
          {x.status === 'verifying' && <Countdown seconds={secondsLeft(x.deadline, now)} />}
        </div>
      </td>
      <td className="px-3 py-2">
        <div className="flex flex-wrap gap-1">
          <Check ok={v?.probeOk ?? null} label={t('p11.check.probe')} />
          <Check ok={v?.heartbeatAfterApply ?? null} label={t('p11.check.heartbeat')} />
          {(v?.sshTcp ?? []).length === 0 ? (
            <Check ok={null} label={t('p11.check.ssh')} />
          ) : (
            v!.sshTcp.map((x) => (
              <Check
                key={`${x.host}:${x.port}`}
                ok={x.ok}
                label={`${t('p11.check.ssh')} ${x.host}:${x.port}`}
              />
            ))
          )}
        </div>
      </td>
      <td className="px-3 py-2 font-mono text-[11.5px] text-fg-muted">
        {shortSha(x.previousSha256)} → {shortSha(x.appliedSha256)}
      </td>
      <td className="px-3 py-2 text-[12px]">
        {x.errorCode ? (
          <>
            <code className="font-mono text-crit">{x.errorCode}</code>
            {x.error && <div className="text-fg-muted">{x.error}</div>}
          </>
        ) : (
          <span className="text-fg-subtle">{t('common.dash')}</span>
        )}
      </td>
    </tr>
  );
}

function phaseOf(r: FirewallRolloutDetail): Phase {
  if (r.status === 'awaiting_approval' || r.status === 'ready' || r.status === 'blocked')
    return 'approval';
  if (r.status === 'running') {
    if (r.targets.some((x) => x.status === 'verifying')) return 'verify';
    return 'apply';
  }
  return 'commit';
}

function ApprovalPanel({ r, selfApproval }: { r: FirewallRolloutDetail; selfApproval: boolean }) {
  const { t, locale } = useI18n();
  if (!r.approvalRequired && !isProductionRollout(r))
    return <p className="m-0 text-[12.5px] text-fg-muted">{t('p11.approve.notRequired')}</p>;
  if (r.approvedBy)
    return (
      <Notice tone="ok" glyph="●" role="status">
        <span data-testid="approved-by">
          {t('p11.approve.approvedBy', {
            who: r.approvedByLabel ?? r.approvedBy,
            when: r.approvedAt ? formatDateTime(r.approvedAt, locale) : '—',
          })}
        </span>
      </Notice>
    );
  if (r.status !== 'awaiting_approval') return null;
  return (
    <Notice tone="warn" glyph="▲" role="status" title={t('p11.approve.waitingTitle')}>
      {selfApproval ? (
        <span data-testid="self-approval-note">{t('p11.approve.selfNote')}</span>
      ) : (
        t('p11.approve.waitingBody')
      )}
    </Notice>
  );
}

export function RolloutDetail({ id }: { id: string }) {
  const { t, locale } = useI18n();
  const { me, can } = useAuth();
  const qc = useQueryClient();
  const now = useNow(1000);
  const q = useFirewallRollout(id);
  const [dialog, setDialog] = useState<RolloutAction | null>(null);
  const [acked, setAcked] = useState<string[]>([]);

  if (q.isPending)
    return (
      <div
        className="flex flex-col gap-3 p-4 sm:p-6"
        role="status"
        aria-label={t('common.loading')}
      >
        <Skeleton className="h-7 w-72" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  if (q.isError || !q.data)
    return (
      <div className="p-4 sm:p-6">
        {isApiError(q.error) && q.error.status === 404 ? (
          <EmptyState title={t('p11.rollout.notFound')} body="" />
        ) : (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        )}
      </div>
    );

  const r = q.data;
  const d = rolloutDisplay(r);
  const acts = rolloutActions(r, me?.user.id);
  const high = rolloutHighCodes(r);
  const prod = isProductionRollout(r);
  const refresh = () => qc.invalidateQueries({ queryKey: p11k.all });
  const open = (a: RolloutAction) => {
    setAcked([]);
    setDialog(a);
  };
  const has = (a: RolloutAction) => acts.available.includes(a);
  const sorted = [...r.targets].sort(
    (a, b) =>
      (a.stage === 'canary' ? 0 : 1) - (b.stage === 'canary' ? 0 : 1) || a.position - b.position,
  );
  const findings = (r.plan ?? []).flatMap((p) =>
    p.preflight.findings
      .filter((f) => f.severity !== 'low')
      .map((f) => ({
        ...f,
        serverName: r.targets.find((x) => x.backendId === p.backendId)?.serverName ?? null,
      })),
  );
  const canaryPending = sorted.some((x) => x.stage === 'canary' && x.status !== 'committed');

  const simple = (a: 'resume' | 'retry' | 'restore' | 'cancel') => (
    <ActionDialog
      open={dialog === a}
      onOpenChange={(o) => setDialog(o ? a : null)}
      danger={a === 'restore' || a === 'cancel'}
      title={t(`p11.act.${a}.title` as MessageKey, { name: `${r.policyName} v${r.version}` })}
      body={t(`p11.act.${a}.body` as MessageKey, { s: r.rollbackAfterSec })}
      confirmLabel={t(`p11.act.${a}` as MessageKey)}
      needsStepUp={prod}
      onConfirm={async (token) => {
        await firewallRolloutsApi.action(r.id, a, token);
        await refresh();
      }}
    />
  );

  return (
    <div className="flex max-w-[1440px] flex-col gap-4 p-4 sm:p-6" data-testid="rollout-detail">
      <Link href="/firewall?tab=rollouts" className="self-start text-[13px]">
        {t('p11.backToRollouts')}
      </Link>
      <PageHeader
        mono
        title={`${r.policyName} v${r.version}`}
        crumb={t('p11.rollout.crumb', { id: r.id })}
        subtitle={t('p11.rollout.meta', {
          who: r.createdByLabel ?? r.createdBy,
          when: formatDateTime(r.createdAt, locale),
          s: r.rollbackAfterSec,
          n: r.batchSize,
        })}
        actions={<RolloutStatusBadge rollout={r} />}
      />
      <PhaseStepper current={phaseOf(r)} />
      {d.partial && (
        <Notice tone="warn" glyph="▲" role="alert" title={t('p11.partial.title')}>
          <span data-testid="partial-banner">
            {t('p11.partial.body', { committed: d.counts.committed, total: d.total })}
          </span>
        </Notice>
      )}
      {d.status === 'failed' && !d.partial && (
        <Notice tone="crit" glyph="✕" role="alert" title={t('p11.failed.title')}>
          {t('p11.failed.body')}
        </Notice>
      )}
      {d.status === 'completed' && (
        <Notice tone="ok" glyph="●" role="status">
          {t('p11.completed.body', { n: d.total })}
        </Notice>
      )}
      {(r.status === 'running' || r.status === 'restoring') && (
        <Notice tone="info" glyph="◌" role="status">
          {r.status === 'restoring'
            ? t('p11.restoring.body')
            : canaryPending && d.total > 1
              ? t('p11.running.canary')
              : t('p11.running.body', { s: r.rollbackAfterSec })}
        </Notice>
      )}

      <Card className="flex flex-col gap-3 p-4" aria-labelledby="fw-approval-h">
        <SectionTitle id="fw-approval-h">{t('p11.rollout.controls')}</SectionTitle>
        <ApprovalPanel r={r} selfApproval={acts.selfApproval} />
        <div className="flex flex-wrap gap-2">
          {r.status === 'awaiting_approval' &&
            (acts.selfApproval ? (
              <Tip content={t('p11.approve.selfNote')}>
                <span
                  tabIndex={0}
                  className="inline-flex rounded-md"
                  aria-describedby="fw-self-approve"
                >
                  <Button variant="primary" disabled data-testid="approve-self">
                    {t('p11.act.approve')}
                  </Button>
                  <span id="fw-self-approve" className="sr-only">
                    {t('p11.approve.selfNote')}
                  </span>
                </span>
              </Tip>
            ) : has('approve') ? (
              <Button variant="primary" onClick={() => open('approve')}>
                {t('p11.act.approve')}
              </Button>
            ) : (
              <span className="text-[12.5px] text-fg-muted">{t('p11.approve.noPerm')}</span>
            ))}
          {r.status === 'awaiting_approval' && can('policies.manage') && (
            <Tip content={t('p11.start.needsApproval')}>
              <span
                tabIndex={0}
                className="inline-flex rounded-md"
                aria-describedby="fw-start-blocked"
              >
                <Button disabled data-testid="start-blocked">
                  {t('p11.act.start')}
                </Button>
                <span id="fw-start-blocked" className="sr-only">
                  {t('p11.start.needsApproval')}
                </span>
              </span>
            </Tip>
          )}
          {has('start') && (
            <Button variant="primary" onClick={() => open('start')}>
              {t('p11.act.start')}
            </Button>
          )}
          {has('resume') && <Button onClick={() => open('resume')}>{t('p11.act.resume')}</Button>}
          {has('retry') && (
            <Button variant="primary" onClick={() => open('retry')}>
              {t('p11.act.retry')}
            </Button>
          )}
          {has('restore') && (
            <Button variant="danger" onClick={() => open('restore')}>
              {t('p11.act.restore')}
            </Button>
          )}
          {has('cancel') && (
            <Button variant="ghost" onClick={() => open('cancel')}>
              {t('p11.act.cancel')}
            </Button>
          )}
        </div>
        {prod && <p className="m-0 text-[12px] text-fg-muted">{t('p11.stepUpNote')}</p>}
        <div className="font-mono text-[11.5px] text-fg-muted">
          {t('p11.planHash')}: <span className="select-all">{r.planHash}</span>
        </div>
      </Card>

      {findings.length > 0 && (
        <Card className="flex flex-col gap-2 p-4" aria-labelledby="fw-pre-h">
          <SectionTitle id="fw-pre-h">{t('p11.rollout.findings')}</SectionTitle>
          <FindingList items={findings} />
          {r.acknowledgedRisks.length > 0 && (
            <p className="m-0 text-[12px] text-fg-muted">
              {t('p11.ack.recorded', { codes: r.acknowledgedRisks.join(', ') })}
            </p>
          )}
        </Card>
      )}

      <Card aria-labelledby="fw-targets-h">
        <div className="border-b border-line-soft px-4 py-3">
          <SectionTitle id="fw-targets-h">{t('p11.targets', { n: d.total })}</SectionTitle>
        </div>
        <div className="overflow-x-auto">
          <table
            className="w-full min-w-[820px] border-collapse text-[12.5px]"
            data-testid="targets-table"
          >
            <caption className="sr-only">{t('p11.targets', { n: d.total })}</caption>
            <thead>
              <tr className="border-b border-line text-left text-[11.5px] text-fg-muted uppercase">
                <th scope="col" className="px-3 py-2 font-medium">
                  {t('p11.col.target')}
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  {t('p11.col.stage')}
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  {t('p11.col.status')}
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  {t('p11.col.verification')}
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  {t('p11.col.sha')}
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  {t('p11.col.error')}
                </th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((x) => (
                <TargetRow key={x.id} x={x} now={now} />
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <ActionDialog
        open={dialog === 'approve'}
        onOpenChange={(o) => setDialog(o ? 'approve' : null)}
        title={t('p11.act.approve.title', { name: `${r.policyName} v${r.version}` })}
        body={t('p11.act.approve.body', { n: d.total, who: r.createdByLabel ?? r.createdBy })}
        confirmLabel={t('p11.act.approve')}
        needsStepUp
        onConfirm={async (token) => {
          await firewallRolloutsApi.approve(r, token!);
          await refresh();
        }}
      >
        <div className="font-mono text-[11.5px] text-fg-muted break-all">
          {t('p11.planHash')}: {r.planHash}
        </div>
      </ActionDialog>
      <ActionDialog
        open={dialog === 'start'}
        onOpenChange={(o) => setDialog(o ? 'start' : null)}
        title={t('p11.act.start.title', { name: `${r.policyName} v${r.version}` })}
        body={t('p11.act.start.body', { s: r.rollbackAfterSec })}
        confirmLabel={t('p11.act.start')}
        needsStepUp={prod}
        confirmDisabled={high.some((c) => !acked.includes(c))}
        onConfirm={async (token) => {
          await firewallRolloutsApi.start(r.id, acked, token);
          await refresh();
        }}
      >
        {high.length > 0 && <AckList codes={high} acked={acked} onChange={setAcked} />}
      </ActionDialog>
      {simple('resume')}
      {simple('retry')}
      {simple('restore')}
      {simple('cancel')}
    </div>
  );
}
