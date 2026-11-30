'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import type { Server } from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import { useAuth } from '@/lib/auth/auth-provider';
import type { ApiError } from '@/lib/api/errors';
import { firewallServersApi } from '@/lib/api/p11-endpoints';
import type { FirewallServerView } from '@/lib/api/p11-types';
import { p11k, useFirewallServer, useFirewallServerSummaries } from '@/lib/p11-queries';
import { shortSha } from '@/lib/p11-gates';
import { formatDateTime, relativeTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { ActionDialog, wrap } from '@/components/p3/action-dialog';
import { Card } from '@/components/ui/card';
import { ToneBadge } from '@/components/ui/badge';
import { Field } from '@/components/ui/form';
import { GatedButton } from '@/components/ui/gated-button';
import { Skeleton } from '@/components/ui/skeleton';
import { ErrorState, Notice } from '@/components/ui/states';
import {
  BackendBadge,
  CapabilityBadges,
  OriginBadge,
  RuleDiffView,
  RuleTable,
  SectionTitle,
} from './bits';
import { DriftBadge, LastApply } from './servers-tab';
import type { MessageKey } from '@/i18n/en';

function DriftReview({ v }: { v: FirewallServerView }) {
  const { t, locale } = useI18n();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState('');
  if (!v.drift.drift) return null;
  if (v.drift.reviewed)
    return (
      <Notice tone="warn" glyph="▲" role="status" title={t('p11.drift.reviewedTitle')}>
        <span data-testid="drift-reviewed">
          {t('p11.drift.reviewedBody', {
            who: v.observation?.driftReviewedByLabel ?? '—',
            when: v.observation?.driftReviewedAt
              ? formatDateTime(v.observation.driftReviewedAt, locale)
              : '—',
          })}
        </span>
      </Notice>
    );
  return (
    <Notice
      tone="crit"
      glyph="✕"
      role="alert"
      title={t('p11.drift.bannerTitle')}
      action={
        <GatedButton
          size="sm"
          variant="danger"
          perm="policies.manage"
          onClick={() => setOpen(true)}
        >
          {t('p11.drift.review')}
        </GatedButton>
      }
    >
      <span data-testid="drift-banner">{t('p11.drift.bannerBody')}</span>
      <ActionDialog
        open={open}
        onOpenChange={(o) => {
          setOpen(o);
          if (!o) setNote('');
        }}
        title={t('p11.drift.reviewTitle', { name: v.serverName })}
        body={t('p11.drift.reviewBody')}
        confirmLabel={t('p11.drift.reviewConfirm')}
        needsStepUp
        confirmDisabled={note.trim().length < 3}
        onConfirm={async (token) => {
          await firewallServersApi.reviewDrift(v.serverId, note.trim(), token!);
          await qc.invalidateQueries({ queryKey: p11k.all });
        }}
      >
        {v.diff && <RuleDiffView diff={v.diff} testId="drift-diff" />}
        <Field label={t('p11.drift.note')} hint={t('p11.drift.noteHint')}>
          {(p) => (
            <textarea
              {...p}
              rows={2}
              maxLength={500}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              className="w-full rounded-md border border-line-strong bg-surface px-2.5 py-2 text-[14px] text-fg"
            />
          )}
        </Field>
      </ActionDialog>
    </Notice>
  );
}

function ExternalRules({ v }: { v: FirewallServerView }) {
  const { t } = useI18n();
  const ext = v.observation?.external;
  if (!ext) return null;
  const empty = !ext.nftables.length && !ext.ufw.length;
  return (
    <Card aria-labelledby="fw-ext-h" data-testid="external-rules">
      <div className="flex flex-wrap items-center gap-2 border-b border-line-soft px-4 py-3">
        <SectionTitle id="fw-ext-h">{t('p11.external.title')}</SectionTitle>
        <OriginBadge origin="external" />
      </div>
      <p className="m-0 px-4 pt-3 text-[12.5px] text-fg-muted">{t('p11.external.intro')}</p>
      {empty ? (
        <p className="m-0 px-4 py-3 text-[13px] text-fg-muted">{t('p11.external.none')}</p>
      ) : (
        <ul className="m-0 flex list-none flex-col gap-1.5 px-4 py-3 text-[12.5px]">
          {ext.nftables.map((tb) => (
            <li key={`${tb.family}-${tb.table}`} data-testid="external-table">
              <code className="font-mono">
                table {tb.family} {tb.table}
              </code>{' '}
              <span className="text-fg-muted">
                ·{' '}
                {tb.chains
                  .map(
                    (c) =>
                      `${c.name}${c.hook ? ` (${c.hook}${c.policy ? `, ${c.policy}` : ''})` : ''}: ${c.ruleCount}`,
                  )
                  .join(' · ')}
              </span>
            </li>
          ))}
          {ext.ufw.map((u) => (
            <li key={u.number} data-testid="external-ufw">
              <code className="font-mono">
                ufw [{u.number}] {u.rule}
              </code>
              {!u.normalized && (
                <span className="ml-1.5 text-[11.5px] text-fg-subtle">{t('p11.external.raw')}</span>
              )}
            </li>
          ))}
        </ul>
      )}
      {(v.observation?.externalChanges.added.length ?? 0) +
        (v.observation?.externalChanges.removed.length ?? 0) >
        0 && (
        <div
          className="flex flex-col gap-1 border-t border-line-subtle px-4 py-3 text-[12.5px]"
          data-testid="external-changes"
        >
          <span className="font-medium">{t('p11.external.changes')}</span>
          {v.observation!.externalChanges.added.map((x) => (
            <code key={`a-${x}`} className="font-mono text-[12px] text-fg-3">
              + {x}
            </code>
          ))}
          {v.observation!.externalChanges.removed.map((x) => (
            <code key={`r-${x}`} className="font-mono text-[12px] text-fg-3">
              − {x}
            </code>
          ))}
        </div>
      )}
    </Card>
  );
}

export function ServerFirewallTab({ server }: { server: Server }) {
  const { t } = useI18n();
  const { can } = useAuth();
  const qc = useQueryClient();
  const now = useNow(10_000);
  const q = useFirewallServer(server.id);
  const inspect = useMutation<unknown, ApiError>({
    mutationFn: wrap(() => firewallServersApi.inspect(server.id)),
    onSuccess: () => {
      // the inspect job settles shortly; refresh twice
      setTimeout(() => void qc.invalidateQueries({ queryKey: p11k.servers }), 1200);
      void qc.invalidateQueries({ queryKey: p11k.servers });
    },
  });
  if (q.isPending)
    return (
      <div className="flex flex-col gap-3" role="status" aria-label={t('common.loading')}>
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  const v = q.data;
  const det = v.detection;
  const external = v.observation?.external;
  const inSync =
    !!v.diff &&
    !v.diff.added.length &&
    !v.diff.removed.length &&
    !v.diff.changed.length &&
    !v.diff.moved.length;
  return (
    <div className="flex flex-col gap-4" data-testid="server-firewall">
      <DriftReview v={v} />
      {!v.backend && (
        <Notice tone="crit" glyph="✕" role="status" title={t('p11.backend.none')}>
          {t('p11.backend.noneBody')}
        </Notice>
      )}
      <Card className="flex flex-col gap-3 p-4" aria-labelledby="fw-backend-h">
        <div className="flex flex-wrap items-center gap-2">
          <SectionTitle id="fw-backend-h">{t('p11.server.backend')}</SectionTitle>
          <BackendBadge kind={v.backend?.kind ?? null} />
          <DriftBadge drift={v.drift.drift} reviewed={v.drift.reviewed} />
          <span className="flex-1" />
          {v.backend && (
            <GatedButton
              size="sm"
              perm="policies.manage"
              disabled={inspect.isPending}
              onClick={() => inspect.mutate()}
            >
              {inspect.isPending ? t('p11.server.inspecting') : t('p11.server.inspect')}
            </GatedButton>
          )}
        </div>
        {v.backend && <CapabilityBadges caps={v.backend.capabilities} />}
        <dl className="m-0 grid grid-cols-[120px_minmax(0,1fr)] gap-x-3 gap-y-1 text-[12.5px]">
          <dt className="text-fg-muted">{t('p11.server.detected')}</dt>
          <dd className="m-0 font-mono text-[12px]">
            {det
              ? `nftables ${det.nftables?.available ? (det.nftables.version ?? '✓') : '✕'} · ufw ${
                  det.ufw?.available
                    ? `${det.ufw.version ?? ''} ${det.ufw.active ? 'active' : 'inactive'}`
                    : '✕'
                } · iptables ${det.iptablesMode ?? '—'}`
              : t('common.dash')}
          </dd>
          <dt className="text-fg-muted">{t('p11.inspected')}</dt>
          <dd className="m-0">
            {v.observation ? relativeTime(v.observation.inspectedAt, t, now) : t('common.dash')}
          </dd>
          <dt className="text-fg-muted">{t('p11.server.lastApplied')}</dt>
          <dd className="m-0">
            {v.drift.lastAppliedSha256 ? (
              <code className="font-mono text-[11.5px] text-fg-muted">
                sha256:{shortSha(v.drift.lastAppliedSha256)}
              </code>
            ) : (
              t('p11.lastApply.never')
            )}
          </dd>
          <dt className="text-fg-muted">{t('p11.lastApply')}</dt>
          <dd className="m-0">
            <LastApply last={v.lastRolloutTarget} now={now} />
          </dd>
          <dt className="text-fg-muted">{t('p11.server.layers')}</dt>
          <dd className="m-0 flex flex-wrap gap-1.5" data-testid="layers">
            {v.desired.layers.length === 0
              ? t('p11.server.noLayers')
              : v.desired.layers.map((l, i) => (
                  <Link
                    key={l.policyId}
                    href={`/firewall/policies/${l.policyId}`}
                    className="font-mono text-[12px]"
                  >
                    {i + 1}. {l.policyName ?? l.policyId} v{l.version} ·{' '}
                    {t(`p11.scope.${l.scopeType}` as MessageKey)} ·{' '}
                    {t('p11.assign.priority', { n: l.priority })}
                  </Link>
                ))}
          </dd>
        </dl>
        {inspect.error && <ErrorState error={inspect.error} />}
        {!can('policies.manage') && (
          <p className="m-0 text-[12px] text-fg-muted">{t('p11.server.readOnly')}</p>
        )}
      </Card>

      <Card className="flex flex-col gap-2 p-4" aria-labelledby="fw-dvo-h">
        <div className="flex flex-wrap items-center gap-2">
          <SectionTitle id="fw-dvo-h">{t('p11.server.desiredVsObserved')}</SectionTitle>
          {v.diff && (
            <ToneBadge tone={inSync ? 'ok' : 'warn'} size="sm">
              <span data-testid="sync-state" data-sync={inSync}>
                {inSync ? t('p11.server.inSync') : t('p11.server.pending')}
              </span>
            </ToneBadge>
          )}
        </div>
        {v.diff ? (
          <RuleDiffView diff={v.diff} testId="server-diff" />
        ) : (
          <span className="text-[12.5px] text-fg-muted">{t('p11.wizard.noObservation')}</span>
        )}
      </Card>

      <Card aria-labelledby="fw-rules-h">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-soft px-4 py-3">
          <SectionTitle id="fw-rules-h">{t('p11.server.rules')}</SectionTitle>
          <span className="text-[12px] text-fg-muted">{t('p11.server.rulesOrder')}</span>
        </div>
        <RuleTable
          rules={v.desired.rules}
          caption={t('p11.server.rules')}
          extraRows={(external?.ufw ?? [])
            .filter((u) => u.normalized)
            .map((u) => (
              <tr key={`ext-${u.number}`} className="border-b border-line-subtle align-top">
                <td className="px-3 py-1.5 font-mono">ufw [{u.number}]</td>
                <td className="px-3 py-1.5" colSpan={5}>
                  <code className="font-mono">{u.rule}</code>
                </td>
                <td className="px-3 py-1.5">
                  <OriginBadge origin="external" />
                </td>
              </tr>
            ))}
        />
      </Card>

      <ExternalRules v={v} />

      {v.observation && (
        <Card aria-labelledby="fw-obs-h">
          <div className="flex flex-wrap items-center gap-2 border-b border-line-soft px-4 py-3">
            <SectionTitle id="fw-obs-h">{t('p11.server.observed')}</SectionTitle>
            <code className="font-mono text-[11.5px] text-fg-muted">
              sha256:{shortSha(v.observation.ppanelSha256)}
            </code>
          </div>
          <RuleTable
            rules={v.observation.ppanelRules}
            caption={t('p11.server.observed')}
            showOrigin={false}
            testId="observed-rules"
          />
        </Card>
      )}
    </div>
  );
}

/** Server card: one line with backend, rule counts and drift / last apply problems (from the fleet list). */
export function FirewallLine({ server }: { server: Server }) {
  const { t } = useI18n();
  const q = useFirewallServerSummaries();
  const v = q.data?.find((x) => x.serverId === server.id);
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-[12px]" data-testid="fw-line">
      <span className="w-[52px] shrink-0 text-fg-muted">{t('p11.card.fw')}</span>
      {!v ? (
        <span className="text-fg-subtle">
          {q.isError ? t('p11.card.unknown') : t('common.dash')}
        </span>
      ) : !v.backend ? (
        <span className="text-fg-subtle">{t('p11.backend.none')}</span>
      ) : (
        <>
          <span className="font-mono">{v.backend.kind}</span>
          <span className="text-fg-muted">
            ·{' '}
            {t('p11.card.rules', {
              n: v.ruleCounts.policy,
              ext: v.ruleCounts.external,
            })}
          </span>
          {v.drift && !v.driftReviewedAt ? (
            <Link href={`/servers/${server.id}/firewall`} className="font-medium text-crit">
              ✕ {t('p11.drift.detected')}
            </Link>
          ) : v.lastApply && v.lastApply.status !== 'committed' ? (
            <span className="text-warn">
              ▲ {t(`p11.target.status.${v.lastApply.status}` as MessageKey)}
            </span>
          ) : null}
        </>
      )}
    </div>
  );
}
