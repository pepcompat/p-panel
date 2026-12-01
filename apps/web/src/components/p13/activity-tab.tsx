'use client';

import Link from 'next/link';
import { useState } from 'react';
import type { MessageKey } from '@/i18n/en';
import { useI18n } from '@/i18n/provider';
import type { InvocationOutcome, McpInvocationView } from '@/lib/api/p13-types';
import { redactForDisplay } from '@/lib/p13-gates';
import { useInvocation, useInvocations, useMcpClients } from '@/lib/p13-queries';
import { formatDateTime, relativeTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';
import { ToneBadge, type Tone } from '@/components/ui/badge';
import { Card } from '@/components/ui/card';
import { CopyButton } from '@/components/ui/copy-button';
import { Field, Select } from '@/components/ui/form';
import { TableSkeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { KV, KVList } from './bits';

const OUTCOME_TONE: Record<InvocationOutcome, Tone> = {
  ok: 'ok',
  denied: 'crit',
  error: 'warn',
  pending: 'info',
};
/** Error codes the UI explains in plain language (contract §7); others show the code only. */
const KNOWN_DENIALS = [
  'FORBIDDEN_TOOL',
  'POLICY_DENIED',
  'SCOPE_DENIED',
  'CLIENT_DISABLED',
  'AI_CANNOT_APPROVE',
  'RATE_LIMITED',
  'IDEMPOTENCY_CONFLICT',
  'ALREADY_DEPLOYED',
  'ORIGIN_FORBIDDEN',
] as const;
const denialKey = (code: string | null): MessageKey | null =>
  code && (KNOWN_DENIALS as readonly string[]).includes(code)
    ? (`p13.err.${code}` as MessageKey)
    : null;

export function OutcomeBadge({ outcome }: { outcome: InvocationOutcome }) {
  const { t } = useI18n();
  return (
    <span data-testid="outcome" data-outcome={outcome}>
      <ToneBadge tone={OUTCOME_TONE[outcome]} size="sm">
        {t(`p13.act.outcome.${outcome}` as MessageKey)}
      </ToneBadge>
    </span>
  );
}

export function ActivityTab({
  initialId,
  onSelect,
}: {
  initialId?: string | null;
  onSelect?: (id: string) => void;
}) {
  const { t } = useI18n();
  const now = useNow(30_000);
  const clients = useMcpClients();
  const [clientId, setClientId] = useState('');
  const [outcome, setOutcome] = useState('');
  const [sel, setSel] = useState<string | null>(initialId ?? null);
  const q = useInvocations({
    limit: 50,
    ...(clientId ? { client_id: clientId } : {}),
    ...(outcome ? { outcome } : {}),
  });
  const items = q.data?.items ?? [];
  const pick = (id: string) => {
    setSel(id);
    onSelect?.(id);
  };
  return (
    <div className="flex flex-col gap-3">
      <div className="grid gap-3 sm:grid-cols-[260px_200px]">
        <Field label={t('p13.act.client')}>
          {(p) => (
            <Select {...p} value={clientId} onChange={(e) => setClientId(e.target.value)}>
              <option value="">{t('p13.act.allClients')}</option>
              {(clients.data ?? []).map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t('p13.act.outcome')}>
          {(p) => (
            <Select {...p} value={outcome} onChange={(e) => setOutcome(e.target.value)}>
              <option value="">{t('p13.act.allOutcomes')}</option>
              {(['ok', 'denied', 'error'] as const).map((o) => (
                <option key={o} value={o}>
                  {t(`p13.act.outcome.${o}` as MessageKey)}
                </option>
              ))}
            </Select>
          )}
        </Field>
      </div>
      {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
      {q.isPending ? (
        <TableSkeleton label={t('common.loading')} />
      ) : items.length === 0 ? (
        <EmptyState title={t('p13.act.empty')} />
      ) : (
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <Card className="overflow-hidden">
            <ul className="m-0 list-none p-0" aria-label={t('p13.act.listLabel')}>
              {items.map((x) => (
                <li key={x.id} className="border-t border-line-subtle first:border-t-0">
                  <button
                    type="button"
                    aria-pressed={x.id === sel}
                    onClick={() => pick(x.id)}
                    data-testid="invocation-row"
                    data-id={x.id}
                    data-outcome={x.outcome}
                    className={cn(
                      'flex w-full flex-col gap-0.5 border-0 px-4 py-2.5 text-left',
                      x.id === sel ? 'bg-info-bg' : 'bg-surface hover:bg-surface-hover',
                    )}
                  >
                    <span className="flex flex-wrap items-center gap-2">
                      <code className="flex-1 font-mono text-[12.5px] font-medium">{x.tool}</code>
                      <OutcomeBadge outcome={x.outcome} />
                    </span>
                    <span className="text-[12px] text-fg-muted">
                      {x.clientName ?? x.clientId} · {relativeTime(x.createdAt, t, now)}
                      {x.errorCode && ` · ${x.errorCode}`}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </Card>
          {sel ? (
            <InvocationDetail id={sel} />
          ) : (
            <p className="m-0 text-[13px] text-fg-muted">{t('p13.act.select')}</p>
          )}
        </div>
      )}
    </div>
  );
}

function InvocationDetail({ id }: { id: string }) {
  const { t, locale } = useI18n();
  const q = useInvocation(id);
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!q.data) return <TableSkeleton rows={4} label={t('common.loading')} />;
  const x: McpInvocationView = q.data;
  const input = JSON.stringify(redactForDisplay(x.inputRedacted), null, 2);
  return (
    <Card
      className="flex flex-col gap-3 p-4"
      data-testid="invocation-detail"
      data-outcome={x.outcome}
    >
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="m-0 flex-1 font-mono text-[14px] font-semibold">{x.tool}</h3>
        <OutcomeBadge outcome={x.outcome} />
      </div>
      <KVList keyWidth={150}>
        <KV k={t('p13.act.client')}>{x.clientName ?? x.clientId}</KV>
        <KV k={t('p13.act.time')}>{formatDateTime(x.createdAt, locale)}</KV>
        <KV k={t('p13.act.duration')}>
          {x.durationMs === null ? t('common.dash') : t('p13.act.ms', { n: x.durationMs })}
        </KV>
        <KV k={t('p13.act.correlation')} mono>
          <span className="inline-flex flex-wrap items-center gap-1.5" data-testid="correlation-id">
            {x.correlationId}
            <CopyButton
              text={x.correlationId}
              ariaLabel={t('p13.copyValue', { what: t('p13.act.correlation') })}
            />
          </span>
        </KV>
        <KV k={t('p13.act.idempotency')} mono>
          <span data-testid="idempotency-key">{x.idempotencyKey ?? t('common.dash')}</span>
        </KV>
        <KV k={t('p13.act.centerCalls')}>{x.centerCalls}</KV>
        <KV k={t('p13.act.session')} mono>
          {x.sessionId ?? t('common.dash')}
        </KV>
        {x.resourceType && (
          <KV k={t('p13.act.resource')} mono>
            {x.resourceType} {x.resourceId}
          </KV>
        )}
        {x.jobId && (
          <KV k={t('p13.act.job')} mono>
            {x.jobId}
          </KV>
        )}
        {x.errorCode && (
          <KV k={t('p13.act.errorCode')} mono>
            {x.errorCode}
            {x.errorCategory && ` (${x.errorCategory})`}
          </KV>
        )}
      </KVList>
      {x.outcome === 'denied' && (
        <Notice tone="crit" glyph="✕" role="note" title={t('p13.act.denied')}>
          <div className="mt-1 flex flex-col gap-1" data-testid="denied-evidence">
            <span>
              <code className="font-mono">{x.errorCode ?? t('common.dash')}</code>
              {denialKey(x.errorCode) && <> — {t(denialKey(x.errorCode)!)}</>}
            </span>
            {x.deniedEvidence?.reason && <span>{x.deniedEvidence.reason}</span>}
            {x.deniedEvidence?.requiredScope && (
              <span>
                {t('p13.act.requiredScope')}:{' '}
                <code className="font-mono">{x.deniedEvidence.requiredScope}</code>
              </span>
            )}
            {x.deniedEvidence?.grantedScopes && (
              <span>
                {t('p13.act.grantedScopes')}:{' '}
                <code className="font-mono">{x.deniedEvidence.grantedScopes.join(' ')}</code>
              </span>
            )}
            {x.deniedEvidence?.environment && (
              <span>
                {t('p13.act.env')}: {t(`env.${x.deniedEvidence.environment}` as MessageKey)}
              </span>
            )}
            {x.deniedEvidence?.policyMode && (
              <span>
                {t('p13.act.policy')}:{' '}
                {x.deniedEvidence.policyMode === 'none'
                  ? t('p13.act.noPolicy')
                  : t(`p13.mode.${x.deniedEvidence.policyMode}` as MessageKey)}
              </span>
            )}
            <span className="text-fg-muted">{t('p13.act.deniedAudited')}</span>
          </div>
        </Notice>
      )}
      <section className="flex flex-col gap-1">
        <h4 className="m-0 text-[13px] font-semibold">{t('p13.act.input')}</h4>
        <pre
          className="m-0 overflow-x-auto rounded-md bg-terminal p-3 font-mono text-[12px] text-terminal-fg"
          data-testid="invocation-input"
        >
          {input}
        </pre>
      </section>
      <section className="flex flex-col gap-1">
        <h4 className="m-0 text-[13px] font-semibold">{t('p13.act.output')}</h4>
        <p className="m-0 text-[13px]">
          {x.outputSummary ? String(redactForDisplay(x.outputSummary)) : t('common.dash')}
        </p>
      </section>
      {x.resourceType === 'deployment' && x.resourceId && (
        <Link
          href={`/ai-mcp?tab=jobs&deployment=${encodeURIComponent(x.resourceId)}`}
          className="text-[13px]"
        >
          {t('p13.act.openJob')} →
        </Link>
      )}
    </Card>
  );
}
