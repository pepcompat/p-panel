'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useQueries } from '@tanstack/react-query';
import type { MessageKey } from '@/i18n/en';
import { useI18n } from '@/i18n/provider';
import { mcpApi } from '@/lib/api/p13-endpoints';
import type { AiTimelineView } from '@/lib/api/p13-types';
import {
  ACTOR_KEY,
  JOB_OUTCOME_TONE,
  jobOutcome,
  redactForDisplay,
  timelineRows,
  type JobOutcome,
  type TimelineRow,
} from '@/lib/p13-gates';
import { p13k, useAiJobs, useAiTimeline } from '@/lib/p13-queries';
import { formatDateTime, relativeTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';
import { ToneBadge, toneText, type Tone } from '@/components/ui/badge';
import { Card } from '@/components/ui/card';
import { TableSkeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { ClientStatusBadge, Env, HashValue, KV, KVList } from './bits';

export function JobOutcomeBadge({ outcome }: { outcome: JobOutcome }) {
  const { t } = useI18n();
  return (
    <span data-testid="job-outcome" data-outcome={outcome}>
      <ToneBadge tone={JOB_OUTCOME_TONE[outcome]}>
        {t(`p13.outcome.${outcome}` as MessageKey)}
      </ToneBadge>
    </span>
  );
}

const STATE_TONE: Record<TimelineRow['state'], Tone> = {
  done: 'ok',
  current: 'info',
  pending: 'off',
  skipped: 'off',
  failed: 'crit',
  cancelled: 'off',
};
const STATE_GLYPH: Record<TimelineRow['state'], string> = {
  done: '●',
  current: '◌',
  pending: '○',
  skipped: '–',
  failed: '✕',
  cancelled: '⊘',
};

/** Requested → … → Verify → Completed/Failed/Rollback, with who did each step. */
export function AiTimeline({ entries }: { entries: AiTimelineView['entries'] }) {
  const { t, locale } = useI18n();
  const rows = timelineRows(entries);
  return (
    <ol
      className="m-0 flex list-none flex-col p-0"
      aria-label={t('p13.jobs.timeline')}
      data-testid="ai-timeline"
    >
      {rows.map((r) => {
        const title =
          r.stage === 'terminal'
            ? t(`p13.terminal.${r.outcome ?? 'in_progress'}` as MessageKey)
            : t(`p13.stage.${r.stage}` as MessageKey);
        const aiSide = r.actor === 'ai_proposed';
        const reached = r.state !== 'pending' && r.state !== 'skipped';
        return (
          <li
            key={r.stage}
            className="grid grid-cols-[24px_minmax(0,1fr)] gap-x-2 border-l-2 border-line-subtle pb-3 pl-2 last:pb-0"
            data-testid="timeline-step"
            data-stage={r.stage}
            data-state={r.state}
            data-actor={r.actor}
          >
            <span aria-hidden="true" className={cn('text-[14px]', toneText[STATE_TONE[r.state]])}>
              {STATE_GLYPH[r.state]}
            </span>
            <div className="flex min-w-0 flex-col gap-0.5">
              <span className="flex flex-wrap items-center gap-2">
                <b
                  className={cn(
                    'text-[13.5px] font-semibold',
                    !reached && 'font-normal text-fg-muted',
                  )}
                >
                  {title}
                </b>
                <span className="sr-only">{t(`p13.state.${r.state}` as MessageKey)}</span>
                {reached && (
                  <span
                    className={cn(
                      'rounded px-1.5 text-[11px] font-medium',
                      aiSide
                        ? 'border border-dashed border-line-strong text-fg-2'
                        : 'bg-chip-2 text-fg',
                    )}
                    data-testid="actor"
                  >
                    {t(ACTOR_KEY[r.actor])}
                  </span>
                )}
                {r.state === 'skipped' && (
                  <span className="text-[11.5px] text-fg-subtle">{t('p13.state.skipped')}</span>
                )}
                {(r.state === 'failed' || r.state === 'cancelled' || r.state === 'current') && (
                  <ToneBadge tone={STATE_TONE[r.state]} size="sm">
                    {t(`p13.state.${r.state}` as MessageKey)}
                  </ToneBadge>
                )}
              </span>
              {r.at && (
                <span className="text-[11.5px] text-fg-muted">
                  {formatDateTime(r.at, locale)}
                  {r.label && <span className="font-mono"> · {r.label}</span>}
                </span>
              )}
              {r.detail && (
                <span className="text-[12.5px] text-fg-2">
                  {String(redactForDisplay(r.detail))}
                </span>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

/** AI-requested deployments (from the deploy tool calls) with each one's Center timeline. */
export function JobsTab({
  initialId,
  onSelect,
}: {
  initialId?: string | null;
  onSelect?: (id: string) => void;
}) {
  const { t } = useI18n();
  const now = useNow(15_000);
  const q = useAiJobs();
  const [sel, setSel] = useState<string | null>(initialId ?? null);
  const items = q.data ?? [];
  const timelines = useQueries({
    queries: items.map((j) => ({
      queryKey: p13k.timeline(j.deploymentId),
      queryFn: () => mcpApi.timeline(j.deploymentId),
      staleTime: 10_000,
      retry: false,
    })),
  });
  const current = sel ?? items[0]?.deploymentId ?? null;
  return (
    <div className="flex flex-col gap-3">
      <Notice tone="info" glyph="◆" role="note">
        {t('p13.jobs.legend')}
      </Notice>
      {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
      {q.isPending ? (
        <TableSkeleton label={t('common.loading')} />
      ) : items.length === 0 && !current ? (
        <EmptyState title={t('p13.jobs.empty')} />
      ) : (
        <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,360px)_minmax(0,1fr)]">
          <Card className="overflow-hidden">
            <ul className="m-0 list-none p-0" aria-label={t('p13.jobs.listLabel')}>
              {items.map((j, i) => {
                const tl = timelines[i]?.data;
                return (
                  <li key={j.deploymentId} className="border-t border-line-subtle first:border-t-0">
                    <button
                      type="button"
                      aria-pressed={j.deploymentId === current}
                      onClick={() => {
                        setSel(j.deploymentId);
                        onSelect?.(j.deploymentId);
                      }}
                      data-testid="job-row"
                      data-id={j.deploymentId}
                      className={cn(
                        'flex w-full flex-col gap-0.5 border-0 px-4 py-2.5 text-left',
                        j.deploymentId === current
                          ? 'bg-info-bg'
                          : 'bg-surface hover:bg-surface-hover',
                      )}
                    >
                      <span className="flex flex-wrap items-center gap-2">
                        <span className="flex-1 font-mono text-[12.5px] font-medium">
                          {tl?.applicationName ??
                            tl?.approval?.target.applicationName ??
                            j.deploymentId.slice(0, 8)}
                        </span>
                        {tl && <JobOutcomeBadge outcome={jobOutcome(tl.entries)} />}
                      </span>
                      <span className="text-[12px] text-fg-muted">
                        {j.clientName ?? j.clientId} · <code className="font-mono">{j.tool}</code> ·{' '}
                        {relativeTime(j.createdAt, t, now)}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </Card>
          {current && <JobDetail deploymentId={current} />}
        </div>
      )}
    </div>
  );
}

function JobDetail({ deploymentId }: { deploymentId: string }) {
  const { t } = useI18n();
  const q = useAiTimeline(deploymentId);
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!q.data) return <TableSkeleton rows={4} label={t('common.loading')} />;
  const j = q.data;
  const outcome = jobOutcome(j.entries);
  const app = j.applicationName ?? j.approval?.target.applicationName ?? deploymentId;
  const env = j.environment ?? (j.approval?.environment as typeof j.environment) ?? null;
  return (
    <Card className="flex flex-col gap-3 p-4" data-testid="job-detail" data-outcome={outcome}>
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="m-0 flex-1 text-[15px] font-semibold">{t('p13.jobs.heading', { app })}</h3>
        {env && <Env env={env} />}
        <JobOutcomeBadge outcome={outcome} />
      </div>
      {outcome === 'cancelled_by_revocation' && (
        <Notice tone="neutral" glyph="⊘" role="note">
          <span data-testid="cancelled-note">{t('p13.jobs.cancelledNote')}</span>
        </Notice>
      )}
      <KVList keyWidth={130}>
        <KV k={t('p13.jobs.client')}>
          <span className="inline-flex flex-wrap items-center gap-2">
            {j.requestedBy.label ?? j.requestedBy.id ?? t('common.dash')}
            {j.clientStatus && j.clientStatus !== 'active' && (
              <ClientStatusBadge status={j.clientStatus} />
            )}
          </span>
        </KV>
        <KV k={t('p13.appr.target')}>
          {j.serverName ?? j.approval?.target.serverName ?? t('common.dash')}
        </KV>
        <KV k={t('p13.appr.image')}>
          <HashValue value={j.artifact.image} label={t('p13.appr.image')} />
        </KV>
        <KV k={t('p13.appr.commit')}>
          <HashValue value={j.artifact.commitSha} label={t('p13.appr.commit')} />
        </KV>
        {j.approval && (
          <KV k={t('p13.jobs.approval')}>
            <Link href={`/approvals?id=${encodeURIComponent(j.approval.id)}&status=all`}>
              {t('p13.jobs.openApproval')} →
            </Link>
          </KV>
        )}
        <KV k={t('p13.jobs.calls')} mono>
          {j.invocations.map((i) => i.tool).join(', ') || t('common.dash')}
        </KV>
      </KVList>
      <AiTimeline entries={j.entries} />
      <section className="flex flex-col gap-1">
        <h4 className="m-0 text-[13px] font-semibold">{t('p13.jobs.logs')}</h4>
        {j.logs?.length ? (
          <pre
            className="m-0 max-h-[220px] overflow-auto rounded-md bg-terminal p-3 font-mono text-[12px] text-terminal-fg"
            data-testid="job-logs"
          >
            {j.logs.map((l) => String(redactForDisplay(l))).join('\n')}
          </pre>
        ) : (
          <span className="text-[12.5px] text-fg-muted">{t('p13.jobs.noLogs')}</span>
        )}
      </section>
    </Card>
  );
}
