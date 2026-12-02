'use client';

import Link from 'next/link';
import { useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import type { Environment, NginxRevisionListItem } from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import { useAuth } from '@/lib/auth/auth-provider';
import { revisionsApi } from '@/lib/api/endpoints';
import { envBadgeKey } from '@/lib/servers';
import { relativeTime } from '@/lib/time';
import { Button } from '@/components/ui/button';
import { EnvBadge } from '@/components/ui/badge';
import { TableSkeleton } from '@/components/ui/skeleton';
import { ErrorState, Notice } from '@/components/ui/states';
import { Table, Td, Th } from '@/components/preview/shared';

export const REVISIONS_PAGE_SIZE = 20;
const ENVS: readonly string[] = ['production', 'uat', 'development'];

/** One page of the fleet-wide revision list (`GET /nginx-revisions`, §16), awaiting approval only. */
export function loadPendingRevisions(page: number) {
  return revisionsApi.list({
    status: 'awaiting_approval',
    page,
    limit: REVISIONS_PAGE_SIZE,
    sort: 'created_at',
    order: 'desc',
  });
}

/**
 * Nginx revision approvals in the Approval Inbox. One scoped fleet query; the decision itself stays
 * on the application's Nginx tab (step-up + diff review live there).
 */
export function RevisionApprovals({ now }: { now: number }) {
  const { t } = useI18n();
  const { can } = useAuth();
  const [page, setPage] = useState(1);
  const allowed = can('nginx.read');
  const q = useQuery({
    queryKey: ['p14', 'pending-nginx-revisions', page],
    queryFn: () => loadPendingRevisions(page),
    enabled: allowed,
    refetchInterval: 30_000,
    placeholderData: keepPreviousData,
  });
  const total = q.data?.paginate.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / REVISIONS_PAGE_SIZE));
  const items: NginxRevisionListItem[] = q.data?.items ?? [];
  return (
    <section className="flex flex-col gap-2" data-testid="revision-approvals">
      <h2 className="m-0 text-[15px] font-semibold">{t('p14.appr.revisions', { n: total })}</h2>
      {!allowed ? null : q.isPending ? (
        <TableSkeleton rows={2} label={t('common.loading')} />
      ) : q.isError && !q.data ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : items.length === 0 ? (
        <p className="m-0 text-[13px] text-fg-muted">{t('p14.appr.revisionsEmpty')}</p>
      ) : (
        <Table
          minWidth={760}
          head={
            <>
              <Th>{t('p14.appr.col.app')}</Th>
              <Th>{t('p14b.appr.col.server')}</Th>
              <Th>{t('p14.appr.col.revision')}</Th>
              <Th>{t('p14b.appr.col.createdBy')}</Th>
              <Th>{t('p14.appr.col.requested')}</Th>
              <Th />
            </>
          }
        >
          {items.map((r) => (
            <tr
              key={r.id}
              className="border-t border-line-subtle"
              data-testid="pending-revision"
              data-revision-id={r.id}
            >
              <Td className="font-mono text-[12.5px]">{r.applicationName}</Td>
              <Td>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[12.5px]">{r.serverName}</span>
                  {ENVS.includes(r.serverEnvironment) ? (
                    <EnvBadge
                      env={r.serverEnvironment as Environment}
                      label={t(envBadgeKey(r.serverEnvironment as Environment))}
                    />
                  ) : (
                    <span className="font-mono text-[11.5px] text-fg-muted">
                      {r.serverEnvironment}
                    </span>
                  )}
                </div>
              </Td>
              <Td className="font-mono text-[12px]">{r.id.slice(0, 8)}</Td>
              <Td className="text-[12.5px]">
                {r.createdByLabel ?? (
                  <span className="font-mono text-[11.5px] text-fg-muted">{r.createdBy}</span>
                )}
              </Td>
              <Td className="text-[12.5px] text-fg-muted">{relativeTime(r.createdAt, t, now)}</Td>
              <Td>
                <div className="flex flex-col items-start gap-1">
                  <Link href={`/applications/${r.applicationId}/nginx`}>
                    {t('p14.appr.review')} →
                  </Link>
                  <span
                    className="text-[11.5px] text-fg-muted"
                    data-testid="revision-can-approve"
                    data-can={String((r.allowedActions ?? []).includes('approve'))}
                  >
                    {(r.allowedActions ?? []).includes('approve')
                      ? t('p14b.appr.canApprove')
                      : t('p14b.appr.otherApprover')}
                  </span>
                </div>
              </Td>
            </tr>
          ))}
        </Table>
      )}
      {allowed && total > REVISIONS_PAGE_SIZE && (
        <nav aria-label={t('p14.pagination')} className="flex items-center gap-3 text-[13px]">
          <Button size="sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
            ← {t('common.previous')}
          </Button>
          <span aria-live="polite">{t('common.page', { page, pages })}</span>
          <Button size="sm" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>
            {t('common.next')} →
          </Button>
        </nav>
      )}
      <Notice tone="info" glyph="◆" role="note">
        {t('p14.appr.revisionsNote')}
      </Notice>
    </section>
  );
}
