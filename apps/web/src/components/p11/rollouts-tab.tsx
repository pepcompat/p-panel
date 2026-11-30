'use client';

import Link from 'next/link';
import { useI18n } from '@/i18n/provider';
import { useAuth } from '@/lib/auth/auth-provider';
import { useFirewallRollouts } from '@/lib/p11-queries';
import { isProductionRollout, rolloutDisplay } from '@/lib/p11-gates';
import { relativeTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { Card } from '@/components/ui/card';
import { ToneBadge } from '@/components/ui/badge';
import { TableSkeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { RolloutStatusBadge } from './bits';

export function RolloutsTab() {
  const { t } = useI18n();
  const { me } = useAuth();
  const now = useNow(10_000);
  const q = useFirewallRollouts();
  return (
    <Card aria-labelledby="fw-rollouts-h" data-testid="rollout-list">
      <div className="border-b border-line-soft px-4 py-3">
        <h2 id="fw-rollouts-h" className="m-0 text-[15px] font-semibold">
          {t('p11.rollouts.title')}
        </h2>
      </div>
      {q.isPending ? (
        <TableSkeleton label={t('common.loading')} />
      ) : q.isError ? (
        <div className="p-4">
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        </div>
      ) : !q.data.length ? (
        <EmptyState title={t('p11.rollouts.empty')} body={t('p11.rollouts.emptyBody')} />
      ) : (
        <ul className="m-0 list-none p-0">
          {q.data.map((r) => {
            const d = rolloutDisplay(r);
            return (
              <li
                key={r.id}
                className="flex flex-wrap items-center gap-2 border-t border-line-subtle px-4 py-3 text-[13px] first:border-0"
                data-testid="rollout-row"
                data-rollout={r.id}
              >
                <Link href={`/firewall/rollouts/${r.id}`} className="font-mono font-medium">
                  {r.policyName} v{r.version}
                </Link>
                <RolloutStatusBadge rollout={r} />
                {isProductionRollout(r) && (
                  <ToneBadge tone="warn" glyph={false} size="sm">
                    {t('p11.rollout.production')}
                  </ToneBadge>
                )}
                {r.status === 'awaiting_approval' && r.createdBy === me?.user.id && (
                  <span className="text-[12px] text-warn">▲ {t('p11.approve.waitingOther')}</span>
                )}
                <span className="flex-1" />
                <span className="text-[12px] text-fg-muted">
                  {t('p11.rollout.targetsSummary', {
                    committed: d.counts.committed,
                    total: d.total,
                  })}
                </span>
                <span className="text-[12px] text-fg-muted">
                  {t('p11.rollout.by', { who: r.createdByLabel ?? r.createdBy })} ·{' '}
                  {relativeTime(r.createdAt, t, now)}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}
