'use client';

import Link from 'next/link';
import type { Server } from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import type {
  FirewallRolloutTarget,
  FirewallServerSummary,
  FirewallServerView,
} from '@/lib/api/p11-types';
import { useFirewallServerSummaries } from '@/lib/p11-queries';
import { useServers } from '@/lib/queries';
import { ENV_DISPLAY_ORDER, envBadgeKey } from '@/lib/servers';
import { relativeTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { EnvBadge, ToneBadge } from '@/components/ui/badge';
import { CardSkeletonGrid, Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { BackendBadge, CapabilityBadges, TargetStatusBadge } from './bits';

export function DriftBadge({ drift, reviewed }: { drift: boolean; reviewed: boolean }) {
  const { t } = useI18n();
  if (!drift)
    return (
      <ToneBadge tone="ok" size="sm">
        <span data-testid="drift" data-drift="none">
          {t('p11.drift.none')}
        </span>
      </ToneBadge>
    );
  return (
    <ToneBadge tone={reviewed ? 'warn' : 'crit'} size="sm">
      <span data-testid="drift" data-drift={reviewed ? 'reviewed' : 'unreviewed'}>
        {reviewed ? t('p11.drift.reviewed') : t('p11.drift.detected')}
      </span>
    </ToneBadge>
  );
}

/** Last rollout target that touched a backend: status, link to the rollout, time, error. */
export function LastApply({ last, now }: { last: FirewallRolloutTarget | null; now: number }) {
  const { t } = useI18n();
  if (!last) return <span className="text-fg-subtle">{t('p11.lastApply.never')}</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <TargetStatusBadge status={last.status} />
      <Link href={`/firewall/rollouts/${last.rolloutId}`} className="text-[12px]">
        {t('p11.lastApply.rollout')}
      </Link>
      <span className="text-fg-muted">{relativeTime(last.updatedAt, t, now)}</span>
      {last.errorCode && <code className="text-[11.5px] text-crit">{last.errorCode}</code>}
    </span>
  );
}

export const externalCount = (v: FirewallServerView) =>
  v.observation
    ? v.observation.external.ufw.length +
      v.observation.external.nftables.reduce(
        (n, tb) => n + tb.chains.reduce((m, c) => m + (c.ruleCount ?? 0), 0),
        0,
      )
    : 0;

/** Last apply of a backend from the fleet summary: status, link to the rollout, time. */
function LastApplySummary({
  last,
  now,
}: {
  last: FirewallServerSummary['lastApply'];
  now: number;
}) {
  const { t } = useI18n();
  if (!last) return <span className="text-fg-subtle">{t('p11.lastApply.never')}</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <TargetStatusBadge status={last.status} />
      <Link href={`/firewall/rollouts/${last.rolloutId}`} className="text-[12px]">
        {t('p11.lastApply.rollout')}
      </Link>
      <span className="text-fg-muted">{relativeTime(last.at, t, now)}</span>
    </span>
  );
}

function ServerFwCard({
  server,
  v,
  pending,
  error,
  now,
}: {
  server: Server;
  v: FirewallServerSummary | undefined;
  pending: boolean;
  error: unknown;
  now: number;
}) {
  const { t } = useI18n();
  return (
    <article
      aria-labelledby={`fw-${server.id}`}
      data-testid="fw-server-card"
      data-server={server.name}
      className="flex flex-col gap-2.5 rounded-lg border border-line bg-surface px-4 py-3.5"
    >
      <div className="flex flex-wrap items-center gap-2">
        <h3
          id={`fw-${server.id}`}
          className="m-0 flex-1 truncate font-mono text-[14px] font-medium"
        >
          <Link
            href={`/servers/${server.id}/firewall`}
            className="text-fg no-underline hover:text-accent-text"
          >
            {server.name}
          </Link>
        </h3>
        <EnvBadge
          env={server.environment}
          label={t(envBadgeKey(server.environment))}
          className="px-1.5 py-0 text-[10.5px]"
        />
      </div>
      {pending ? (
        <Skeleton className="h-16 w-full" />
      ) : error || !v ? (
        <ErrorState error={error} />
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-1.5">
            <BackendBadge kind={v.backend?.kind ?? null} />
            <DriftBadge drift={v.drift} reviewed={!!v.driftReviewedAt} />
          </div>
          {v.backend && <CapabilityBadges caps={v.backend.capabilities} compact />}
          <dl className="m-0 grid grid-cols-[92px_minmax(0,1fr)] gap-x-2.5 gap-y-1 text-[12.5px]">
            <dt className="text-fg-muted">{t('p11.counts')}</dt>
            <dd className="m-0" data-testid="rule-counts">
              {t('p11.counts.value', v.ruleCounts)}
            </dd>
            <dt className="text-fg-muted">{t('p11.lastApply')}</dt>
            <dd className="m-0">
              <LastApplySummary last={v.lastApply} now={now} />
            </dd>
            <dt className="text-fg-muted">{t('p11.inspected')}</dt>
            <dd className="m-0">
              {v.lastInspectedAt ? relativeTime(v.lastInspectedAt, t, now) : t('common.dash')}
            </dd>
          </dl>
          {!v.backend && <p className="m-0 text-[12px] text-crit">{t('p11.backend.noneBody')}</p>}
        </>
      )}
    </article>
  );
}

export function ServersTab() {
  const { t } = useI18n();
  const now = useNow(15_000);
  const servers = useServers();
  const list = (servers.data?.items ?? []).filter((s) => s.status !== 'revoked');
  // one request for the whole fleet (GET /firewall/servers)
  const summaries = useFirewallServerSummaries();
  const byId = new Map((summaries.data ?? []).map((x) => [x.serverId, x]));
  if (servers.isPending) return <CardSkeletonGrid label={t('common.loading')} />;
  if (servers.isError)
    return <ErrorState error={servers.error} onRetry={() => void servers.refetch()} />;
  if (!list.length)
    return <EmptyState title={t('p11.servers.empty')} body={t('p11.servers.emptyBody')} />;
  const drifted = list.filter((s) => {
    const x = byId.get(s.id);
    return x?.drift && !x.driftReviewedAt;
  }).length;
  return (
    <div className="flex flex-col gap-4">
      <p className="m-0 text-[12.5px] text-fg-muted">
        {t('p11.servers.intro')}
        {drifted > 0 && (
          <span className="ml-1 font-medium text-crit">
            {t('p11.servers.drifted', { n: drifted })}
          </span>
        )}
      </p>
      {ENV_DISPLAY_ORDER.map((env) => {
        const group = list.filter((s) => s.environment === env);
        if (!group.length) return null;
        return (
          <section key={env} aria-labelledby={`fw-env-${env}`} className="flex flex-col gap-2">
            <h2 id={`fw-env-${env}`} className="m-0 text-[13px] font-semibold text-fg-3">
              {t(envBadgeKey(env))} · {group.length}
            </h2>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
              {group.map((s) => (
                <ServerFwCard
                  key={s.id}
                  server={s}
                  v={byId.get(s.id)}
                  pending={summaries.isPending}
                  error={summaries.error}
                  now={now}
                />
              ))}
            </div>
          </section>
        );
      })}
    </div>
  );
}
