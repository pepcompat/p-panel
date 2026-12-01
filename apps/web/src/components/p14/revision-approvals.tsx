'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { useI18n } from '@/i18n/provider';
import { useAuth } from '@/lib/auth/auth-provider';
import { applicationsApi } from '@/lib/api/endpoints';
import type { Application, NginxRevision } from '@/lib/api/p3-types';
import { relativeTime } from '@/lib/time';
import { TableSkeleton } from '@/components/ui/skeleton';
import { ErrorState, Notice } from '@/components/ui/states';
import { Table, Td, Th } from '@/components/preview/shared';

/** Nginx revision application kinds (only these have an Nginx tab). */
const NGINX_KINDS = new Set(['nginx_static', 'nginx_php', 'nginx_proxy']);
/** Upper bound on per-application reads (the Center has no fleet-wide revision list yet). */
export const MAX_NGINX_APPS = 50;

export interface PendingRevision {
  app: Pick<Application, 'id' | 'name' | 'serverId'>;
  revision: NginxRevision;
}

/**
 * P14 UX parity: fold Nginx revision approvals into the Approval Inbox. Composed from
 * `GET /applications` + `GET /applications/:id/nginx/revisions` (capped at MAX_NGINX_APPS); the
 * decision itself stays on the application's Nginx tab (step-up + diff review live there).
 */
export async function loadPendingRevisions(): Promise<{
  items: PendingRevision[];
  truncated: boolean;
}> {
  const apps = (await applicationsApi.list()).items.filter((a) => NGINX_KINDS.has(a.kind));
  const scan = apps.slice(0, MAX_NGINX_APPS);
  const lists = await Promise.all(
    scan.map(async (a) => {
      try {
        return { a, revs: (await applicationsApi.revisions(a.id)).items };
      } catch {
        return { a, revs: [] as NginxRevision[] };
      }
    }),
  );
  const items = lists
    .flatMap(({ a, revs }) =>
      revs
        .filter((r) => r.status === 'awaiting_approval')
        .map((revision) => ({ app: { id: a.id, name: a.name, serverId: a.serverId }, revision })),
    )
    .sort((x, y) => y.revision.createdAt.localeCompare(x.revision.createdAt));
  return { items, truncated: apps.length > scan.length };
}

export function RevisionApprovals({ now }: { now: number }) {
  const { t } = useI18n();
  const { can } = useAuth();
  const q = useQuery({
    queryKey: ['p14', 'pending-nginx-revisions'],
    queryFn: loadPendingRevisions,
    enabled: can('apps.read'),
    refetchInterval: 30_000,
  });
  return (
    <section className="flex flex-col gap-2" data-testid="revision-approvals">
      <h2 className="m-0 text-[15px] font-semibold">
        {t('p14.appr.revisions', { n: q.data?.items.length ?? 0 })}
      </h2>
      {q.isPending && can('apps.read') ? (
        <TableSkeleton rows={2} label={t('common.loading')} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : (q.data?.items.length ?? 0) === 0 ? (
        <p className="m-0 text-[13px] text-fg-muted">{t('p14.appr.revisionsEmpty')}</p>
      ) : (
        <Table
          minWidth={560}
          head={
            <>
              <Th>{t('p14.appr.col.app')}</Th>
              <Th>{t('p14.appr.col.revision')}</Th>
              <Th>{t('p14.appr.col.requested')}</Th>
              <Th />
            </>
          }
        >
          {q.data!.items.map(({ app, revision }) => (
            <tr
              key={revision.id}
              className="border-t border-line-subtle"
              data-testid="pending-revision"
            >
              <Td className="font-mono text-[12.5px]">{app.name}</Td>
              <Td className="font-mono text-[12px]">{revision.id.slice(0, 8)}</Td>
              <Td className="text-[12.5px] text-fg-muted">
                {relativeTime(revision.createdAt, t, now)}
              </Td>
              <Td>
                <Link href={`/applications/${app.id}/nginx`}>{t('p14.appr.review')} →</Link>
              </Td>
            </tr>
          ))}
        </Table>
      )}
      <Notice tone="info" glyph="◆" role="note">
        {t('p14.appr.revisionsNote')}
        {q.data?.truncated ? ` ${t('p14.appr.truncated', { n: MAX_NGINX_APPS })}` : ''}
      </Notice>
    </section>
  );
}
