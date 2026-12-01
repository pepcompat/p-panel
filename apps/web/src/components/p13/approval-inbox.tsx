'use client';

import Link from 'next/link';
import { useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import type { MessageKey } from '@/i18n/en';
import { useI18n } from '@/i18n/provider';
import { useAuth } from '@/lib/auth/auth-provider';
import { authApi } from '@/lib/api/endpoints';
import { isApiError, type ApiError } from '@/lib/api/errors';
import { approvalsApi } from '@/lib/api/p13-endpoints';
import { AI_ENVIRONMENTS, type AiEnvironment, type ApprovalRequestView } from '@/lib/api/p13-types';
import { APPROVE_BLOCK_KEY, approvalGate, isAiRequest, shortHash } from '@/lib/p13-gates';
import { useApprovals } from '@/lib/p13-queries';
import { useRestores } from '@/lib/p6-queries';
import { formatDateTime, relativeTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Card, PageHeader } from '@/components/ui/card';
import { CopyButton } from '@/components/ui/copy-button';
import { Field } from '@/components/ui/form';
import { Segmented } from '@/components/ui/segmented';
import { TableSkeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, ForbiddenState, Notice } from '@/components/ui/states';
import { ActionDialog, wrap } from '@/components/p3/action-dialog';
import { StepUpField } from '@/components/p3/bits';
import { RestoresTable } from '@/components/p6/tables';
import { Table, Td, Th } from '@/components/preview/shared';
import {
  ApprovalStatusBadge,
  Env,
  ExpiryCountdown,
  HashValue,
  KV,
  KVList,
  RiskBadge,
} from './bits';

/** GET /approvals filters on one status at a time; "all" shows every state with its reason. */
const FILTERS = ['pending', 'all'] as const;
type Filter = (typeof FILTERS)[number];
const isFilter = (v: string | null): v is Filter =>
  !!v && (FILTERS as readonly string[]).includes(v);

/** Approval Inbox: every approval request (users' and AI clients'), one engine (GET /approvals). */
export function ApprovalInbox() {
  const { t } = useI18n();
  const { can } = useAuth();
  const router = useRouter();
  const pathname = usePathname() ?? '/approvals';
  const sp = useSearchParams();
  const filter: Filter = isFilter(sp.get('status')) ? (sp.get('status') as Filter) : 'pending';
  const selParam = sp.get('id');
  const q = useApprovals(filter === 'pending' ? { status: 'pending' } : {});
  const restores = useRestores({ status: 'awaiting_approval' });
  const now = useNow(15_000);
  const [localSel, setLocalSel] = useState<string | null>(null);
  const items = q.data?.items ?? [];
  const selId = localSel ?? selParam;
  const sel = items.find((x) => x.id === selId) ?? items[0] ?? null;
  const forbidden = !can('apps.read') || (isApiError(q.error) && q.error.status === 403);
  const setParams = (next: Record<string, string | null>) => {
    const p = new URLSearchParams(sp.toString());
    for (const [k, v] of Object.entries(next)) {
      if (v === null) p.delete(k);
      else p.set(k, v);
    }
    router.replace(`${pathname}?${p.toString()}`, { scroll: false });
  };

  return (
    <div className="flex max-w-[1440px] flex-col gap-4 p-4 sm:p-6" data-testid="approval-inbox">
      <PageHeader title={t('p13.appr.title')} subtitle={t('p13.appr.subtitle')} />
      {forbidden ? (
        <ForbiddenState
          perm="apps.read"
          requestId={isApiError(q.error) ? q.error.requestId : null}
        />
      ) : (
        <>
          {!can('approvals.decide') && (
            <Notice tone="neutral" role="note">
              {t('appr.noPerm')}
            </Notice>
          )}
          <div className="flex flex-wrap items-center gap-3">
            <Segmented
              label={t('p13.appr.filter')}
              value={filter}
              onChange={(v) => {
                setLocalSel(null);
                setParams({ status: v, id: null });
              }}
              options={FILTERS.map((f) => ({
                value: f,
                label: t(`p13.appr.filter.${f}` as MessageKey),
              }))}
            />
            <span className="text-[12.5px] text-fg-muted" aria-live="polite">
              {t('p13.appr.count', { n: q.data?.paginate.total ?? items.length })}
            </span>
          </div>
          {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
          {q.isPending ? (
            <TableSkeleton label={t('common.loading')} />
          ) : items.length === 0 ? (
            <EmptyState title={t('p13.appr.empty')} body={t('p13.appr.emptyBody')} />
          ) : (
            <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,380px)_minmax(0,1fr)]">
              <Card className="overflow-hidden">
                <ul className="m-0 list-none p-0" aria-label={t('p13.appr.listLabel')}>
                  {items.map((x) => (
                    <li key={x.id} className="border-t border-line-subtle first:border-t-0">
                      <button
                        type="button"
                        aria-pressed={x.id === sel?.id}
                        onClick={() => {
                          setLocalSel(x.id);
                          setParams({ id: x.id });
                        }}
                        data-testid="approval-item"
                        data-id={x.id}
                        data-status={x.status}
                        data-requester-kind={x.requestedBy.kind}
                        className={cn(
                          'flex w-full flex-col gap-1 border-0 px-4 py-3 text-left',
                          x.id === sel?.id ? 'bg-info-bg' : 'bg-surface hover:bg-surface-hover',
                        )}
                      >
                        <span className="flex flex-wrap items-center gap-2">
                          <span className="flex-1 font-mono text-[12.5px] font-medium">
                            {x.target.applicationName ?? x.subjectId}
                            <span className="font-sans font-normal text-fg-muted">
                              {' '}
                              ·{' '}
                              {t(
                                `p13.appr.action.${x.action === 'rollback' ? 'rollback' : 'deploy'}` as MessageKey,
                              )}
                            </span>
                          </span>
                          <ApprovalStatusBadge status={x.status} />
                        </span>
                        <span className="flex flex-wrap items-center gap-2 text-[12px] text-fg-muted">
                          <EnvAny env={x.environment} />
                          <RiskBadge risk={x.risk} size="sm" />
                          <RequesterTag a={x} />
                        </span>
                        <span className="flex flex-wrap items-center gap-2 text-[12px] text-fg-muted">
                          <code className="font-mono">{shortHash(x.planHash)}</code>
                          {x.status === 'pending' ? (
                            <ExpiryCountdown expiresAt={x.expiresAt} />
                          ) : (
                            <span>{relativeTime(x.decidedAt ?? x.createdAt, t, now)}</span>
                          )}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              </Card>
              {sel && <ApprovalDetail key={sel.id} a={sel} onChanged={() => void q.refetch()} />}
            </div>
          )}
          <h2 className="m-0 text-[15px] font-semibold">
            {t('appr.restores', { n: restores.data?.length ?? 0 })}
          </h2>
          {restores.isError && (
            <ErrorState error={restores.error} onRetry={() => void restores.refetch()} />
          )}
          {(restores.data ?? []).length === 0 ? (
            <p className="m-0 text-[13px] text-fg-muted">{t('appr.restoresEmpty')}</p>
          ) : (
            <RestoresTable restores={restores.data ?? []} />
          )}
          <h2 className="m-0 text-[15px] font-semibold">{t('appr.revisions')}</h2>
          <Notice tone="info" glyph="◆" role="note">
            {t('appr.revisionsNote')} <Link href="/applications">{t('nav.applications')} →</Link>
          </Notice>
        </>
      )}
    </div>
  );
}

function EnvAny({ env }: { env: string }) {
  return (AI_ENVIRONMENTS as readonly string[]).includes(env) ? (
    <Env env={env as AiEnvironment} />
  ) : (
    <span className="font-mono text-[12px]">{env}</span>
  );
}

function RequesterTag({ a }: { a: ApprovalRequestView }) {
  const { t } = useI18n();
  const { me } = useAuth();
  return (
    <span className="inline-flex items-center gap-1" data-testid="requester">
      {isAiRequest(a) && (
        <span className="rounded border border-dashed border-line-strong px-1 text-[10.5px] font-semibold text-fg-2">
          {t('p13.appr.aiTag')}
        </span>
      )}
      {a.requestedBy.label ?? a.requestedBy.id}
      {a.requestedBy.kind === 'user' && a.requestedBy.id === me?.user.id && ` · ${t('appr.yours')}`}
      {isAiRequest(a) && a.clientOwnerUserId === me?.user.id && ` · ${t('p13.appr.yourClient')}`}
    </span>
  );
}

function ApprovalDetail({ a, onChanged }: { a: ApprovalRequestView; onChanged: () => void }) {
  const { t, locale } = useI18n();
  const { me } = useAuth();
  const qc = useQueryClient();
  const now = useNow(1000);
  const [otp, setOtp] = useState('');
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState('');
  const gate = approvalGate(
    a,
    me ? { id: me.user.id, permissions: me.permissions, mfaEnabled: me.mfaEnabled } : null,
    now,
  );
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['approvals'] });
    void qc.invalidateQueries({ queryKey: ['deployments'], exact: false });
    void qc.invalidateQueries({ queryKey: ['p13'] });
    onChanged();
  };
  const approve = useMutation<unknown, ApiError>({
    mutationFn: wrap(async () => {
      const token = (await authApi.stepUp(otp)).stepUpToken;
      await approvalsApi.approve(a.id, a.planHash, token);
    }),
    onSuccess: () => {
      setOtp('');
      refresh();
    },
    onError: (e) => {
      if (e.status === 409) refresh();
    },
  });
  const ai = isAiRequest(a);
  const hash12 = a.planHash.slice(0, 12);
  return (
    <Card className="flex flex-col gap-3 p-4" data-testid="approval-detail" data-status={a.status}>
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="m-0 flex-1 text-[16px] font-semibold">
          {t('p13.appr.heading', {
            action: t(
              `p13.appr.action.${a.action === 'rollback' ? 'rollback' : 'deploy'}` as MessageKey,
            ),
            app: a.target.applicationName ?? a.subjectId,
          })}
        </h2>
        <ApprovalStatusBadge status={a.status} />
        <EnvAny env={a.environment} />
        <RiskBadge risk={a.risk} />
      </div>
      {ai && (
        <Notice tone="info" glyph="◆" role="note">
          <span>
            <b>{t('p13.actor.aiProposed')}.</b> {t('p13.appr.aiNote')}
          </span>
          {a.subjectType === 'deployment' && (
            <>
              {' '}
              <Link href={`/ai-mcp?tab=jobs&deployment=${encodeURIComponent(a.subjectId)}`}>
                {t('p13.appr.openJob')} →
              </Link>
            </>
          )}
        </Notice>
      )}
      {a.status === 'invalidated' && (
        <Notice tone="crit" glyph="✕" role="note" title={t('p13.appr.invalidatedTitle')}>
          <span data-testid="invalidated-reason">{a.invalidatedReason ?? t('common.dash')}</span>
        </Notice>
      )}
      {a.status === 'expired' && (
        <Notice tone="warn" glyph="◐" role="note" title={t('p13.appr.expiredTitle')}>
          <span data-testid="expired-reason">
            {a.invalidatedReason ?? t('p13.appr.expiredBody')}
          </span>
        </Notice>
      )}
      {a.status === 'consumed' && (
        <Notice tone="ok" glyph="●" role="note">
          <span data-testid="consumed-note">
            {t('p13.appr.consumed', {
              who: a.decidedByLabel ?? t('common.dash'),
              job: a.consumedByJobId ?? t('common.dash'),
            })}
          </span>
        </Notice>
      )}
      {a.status === 'approved' && (
        <Notice tone="ok" glyph="●" role="status">
          <span data-testid="approved-note">
            {t('p13.appr.approvedNote', { who: a.decidedByLabel ?? t('common.dash') })}
          </span>
        </Notice>
      )}
      {a.status === 'rejected' && (
        <Notice tone="neutral" glyph="○" role="note">
          {t('p13.appr.rejectedNote', {
            who: a.decidedByLabel ?? t('common.dash'),
            reason: a.rejectReason ?? t('common.dash'),
          })}
        </Notice>
      )}
      <section className="flex flex-col gap-2" data-testid="approval-panel">
        <KVList keyWidth={140}>
          <KV k={t('p13.appr.requester')}>
            <RequesterTag a={a} />
          </KV>
          {ai && a.clientOwnerLabel && <KV k={t('p13.appr.clientOwner')}>{a.clientOwnerLabel}</KV>}
          <KV k={t('p13.appr.target')}>
            <span className="font-mono text-[12.5px]">
              {a.target.serverName ?? t('common.dash')} /{' '}
              {a.target.applicationName ?? t('common.dash')}
              {a.target.route ? ` · ${a.target.route}` : ''}
            </span>
          </KV>
          <KV k={t('p13.appr.image')}>
            <HashValue value={a.artifact.image} label={t('p13.appr.image')} />
          </KV>
          <KV k={t('p13.appr.commit')}>
            <HashValue value={a.artifact.commitSha} label={t('p13.appr.commit')} />
          </KV>
          {a.expectedVersion && (
            <KV k={t('p13.appr.expectedVersion')} mono>
              {a.expectedVersion}
            </KV>
          )}
          <KV k={t('approval.planHash')}>
            <span className="inline-flex flex-wrap items-center gap-1.5">
              <code className="font-mono text-[12px] break-all" data-testid="plan-hash">
                {a.planHash}
              </code>
              <CopyButton
                text={a.planHash}
                ariaLabel={t('p13.copyValue', { what: t('approval.planHash') })}
              />
            </span>
          </KV>
          {a.reason && <KV k={t('p13.appr.reason')}>{a.reason}</KV>}
          <KV k={t('p13.appr.created')}>{formatDateTime(a.createdAt, locale)}</KV>
          {a.status === 'pending' ? (
            <KV k={t('approval.expires')}>
              <span className="inline-flex flex-wrap items-center gap-2">
                {formatDateTime(a.expiresAt, locale)}
                <ExpiryCountdown expiresAt={a.expiresAt} />
              </span>
            </KV>
          ) : (
            a.decidedAt && (
              <KV k={t('p13.appr.decided')}>
                {a.decidedByLabel ? `${a.decidedByLabel} · ` : ''}
                {formatDateTime(a.decidedAt, locale)}
              </KV>
            )
          )}
        </KVList>
        {a.plan && a.plan.summary.length > 0 && (
          <section className="flex flex-col gap-1">
            <h3 className="m-0 text-[13px] font-semibold">{t('p13.appr.plan')}</h3>
            <ol className="m-0 flex flex-col gap-0.5 pl-5 text-[13px]" data-testid="plan-summary">
              {a.plan.summary.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ol>
          </section>
        )}
        {a.plan && a.plan.changes.length > 0 && (
          <section className="flex flex-col gap-1">
            <h3 className="m-0 text-[13px] font-semibold">{t('p13.appr.changes')}</h3>
            <Table
              minWidth={520}
              head={
                <>
                  <Th>{t('p13.appr.change.field')}</Th>
                  <Th>{t('p13.appr.change.from')}</Th>
                  <Th>{t('p13.appr.change.to')}</Th>
                </>
              }
            >
              {a.plan.changes.map((c) => (
                <tr key={c.field} data-testid="plan-change">
                  <Td className="font-mono text-[12px]">{c.field}</Td>
                  <Td className="font-mono text-[12px] break-all text-fg-muted">
                    {c.from ? shortHash(c.from, 16) : t('common.dash')}
                  </Td>
                  <Td
                    className={cn(
                      'font-mono text-[12px] break-all',
                      c.from !== c.to && 'font-semibold',
                    )}
                  >
                    {c.to ? shortHash(c.to, 16) : t('common.dash')}
                    {c.from === c.to && (
                      <span className="font-sans text-fg-subtle"> · {t('p13.appr.unchanged')}</span>
                    )}
                  </Td>
                </tr>
              ))}
            </Table>
          </section>
        )}
        {gate.showApprove && (
          <div
            className="flex flex-col gap-2 border-t border-line-subtle pt-3"
            data-testid="approve-area"
          >
            {gate.block === 'requester' ? (
              <Notice tone="warn" glyph="◐" role="status">
                <span data-testid="waiting-approver" data-reason="requester">
                  {t(APPROVE_BLOCK_KEY.requester)}
                </span>
              </Notice>
            ) : gate.block && gate.block !== 'noMfa' ? (
              <Notice tone="warn" glyph="▲" role="status">
                <span data-testid="approve-blocked" data-reason={gate.block}>
                  {t(APPROVE_BLOCK_KEY[gate.block], { owner: a.clientOwnerLabel ?? '' })}
                </span>
              </Notice>
            ) : (
              <div className="flex flex-wrap items-end gap-2">
                <div className="min-w-[220px] flex-1">
                  <StepUpField value={otp} onChange={setOtp} hint={t('approval.stepUpHint')} />
                </div>
                <Button
                  variant="primary"
                  disabled={!gate.canApprove || !/^\d{6}$/.test(otp) || approve.isPending}
                  onClick={() => approve.mutate()}
                  data-testid="approve"
                >
                  {approve.isPending ? t('common.saving') : t('approval.approve', { hash: hash12 })}
                </Button>
              </div>
            )}
            {gate.canReject && (
              <div>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setRejecting(true)}
                  data-testid="reject"
                >
                  {t('p13.appr.reject')}
                </Button>
              </div>
            )}
            {approve.error && <ErrorState error={approve.error} />}
          </div>
        )}
      </section>
      <ActionDialog
        open={rejecting}
        onOpenChange={(o) => {
          setRejecting(o);
          if (!o) setReason('');
        }}
        title={t('p13.appr.rejectTitle')}
        body={t('p13.appr.rejectBody')}
        confirmLabel={t('p13.appr.rejectConfirm')}
        danger
        needsStepUp={false}
        confirmDisabled={reason.trim().length < 3}
        onConfirm={async () => {
          await approvalsApi.reject(a.id, reason.trim());
          refresh();
        }}
      >
        <Field label={t('p13.appr.rejectReason')}>
          {(p) => (
            <textarea
              {...p}
              rows={3}
              maxLength={500}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="w-full rounded-md border border-line-strong bg-surface px-2.5 py-2 text-[13.5px]"
            />
          )}
        </Field>
      </ActionDialog>
    </Card>
  );
}
