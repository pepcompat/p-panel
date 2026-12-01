'use client';

import type { ReactNode } from 'react';
import type { MessageKey } from '@/i18n/en';
import { useI18n } from '@/i18n/provider';
import type {
  AiEnvironment,
  ApprovalStatus,
  McpClientStatus,
  PolicyMode,
  ToolRisk,
} from '@/lib/api/p13-types';
import {
  APPROVAL_STATUS_TONE,
  CLIENT_STATUS_TONE,
  POLICY_MODE_TONE,
  RISK_TONE,
  countdown,
  groupScopes,
  scopeLabelKey,
  scopeRisk,
  shortHash,
} from '@/lib/p13-gates';
import { envBadgeKey } from '@/lib/servers';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';
import { EnvBadge, ToneBadge } from '@/components/ui/badge';
import { CopyButton } from '@/components/ui/copy-button';

export function RiskBadge({ risk, size }: { risk: ToolRisk; size?: 'sm' | 'md' }) {
  const { t } = useI18n();
  return (
    <span data-testid="risk" data-risk={risk}>
      <ToneBadge tone={RISK_TONE[risk]} size={size}>
        {t(`p13.risk.${risk}` as MessageKey)}
      </ToneBadge>
    </span>
  );
}

export function ClientStatusBadge({ status }: { status: McpClientStatus }) {
  const { t } = useI18n();
  return (
    <span data-testid="client-status" data-status={status}>
      <ToneBadge tone={CLIENT_STATUS_TONE[status]}>
        {t(`p13.status.${status}` as MessageKey)}
      </ToneBadge>
    </span>
  );
}

export function ApprovalStatusBadge({ status }: { status: ApprovalStatus }) {
  const { t } = useI18n();
  return (
    <span data-testid="approval-status" data-status={status}>
      <ToneBadge tone={APPROVAL_STATUS_TONE[status]}>
        {t(`p13.appr.status.${status}` as MessageKey)}
      </ToneBadge>
    </span>
  );
}

export function ModeBadge({ mode }: { mode: PolicyMode }) {
  const { t } = useI18n();
  return (
    <span data-testid="policy-mode" data-mode={mode}>
      <ToneBadge tone={POLICY_MODE_TONE[mode]} size="sm">
        {t(`p13.mode.${mode}` as MessageKey)}
      </ToneBadge>
    </span>
  );
}

export function Env({ env }: { env: AiEnvironment }) {
  const { t } = useI18n();
  return <EnvBadge env={env} label={t(envBadgeKey(env))} />;
}

/** Scope chip: the raw scope, its plain-language meaning and its risk. */
export function ScopeChip({ scope, plain }: { scope: string; plain?: boolean }) {
  const { t } = useI18n();
  const risk = scopeRisk(scope);
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded border border-line px-1.5 py-px text-[12px]"
      data-testid="scope-chip"
      data-scope={scope}
      title={t(scopeLabelKey(scope))}
    >
      <code className="font-mono text-[11.5px]">{scope}</code>
      {plain && <span className="text-fg-muted">{t(scopeLabelKey(scope))}</span>}
      {risk !== 'READ' && <RiskBadge risk={risk} size="sm" />}
    </span>
  );
}

/** Scopes grouped by area with plain-language explanations (cards, consent, review). */
export function ScopeGroups({ scopes, compact }: { scopes: readonly string[]; compact?: boolean }) {
  const { t } = useI18n();
  return (
    <div className="flex flex-col gap-2" data-testid="scope-groups">
      {groupScopes(scopes).map(([g, xs]) => (
        <div key={g} className="flex flex-col gap-1">
          <span className="text-[11.5px] font-semibold tracking-wide text-fg-muted uppercase">
            {t(`p13.scopeGroup.${g}` as MessageKey)}
          </span>
          {compact ? (
            <div className="flex flex-wrap gap-1">
              {xs.map((s) => (
                <ScopeChip key={s} scope={s} />
              ))}
            </div>
          ) : (
            <ul className="m-0 flex list-none flex-col gap-1 p-0">
              {xs.map((s) => (
                <li
                  key={s}
                  className="flex flex-wrap items-center gap-2 text-[13px]"
                  data-testid="scope-row"
                  data-scope={s}
                >
                  <code className="font-mono text-[12px]">{s}</code>
                  <RiskBadge risk={scopeRisk(s)} size="sm" />
                  <span className="text-fg-2">{t(scopeLabelKey(s))}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </div>
  );
}

/** Short hash with the full value copyable and readable by screen readers. */
export function HashValue({ value, label }: { value: string | null | undefined; label: string }) {
  const { t } = useI18n();
  if (!value) return <span className="text-fg-subtle">{t('common.dash')}</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <code className="font-mono text-[12px]" title={value}>
        <span aria-hidden="true">{shortHash(value)}…</span>
        <span className="sr-only">{value}</span>
      </code>
      <CopyButton text={value} ariaLabel={t('p13.copyValue', { what: label })} />
    </span>
  );
}

export function ExpiryCountdown({ expiresAt, live = true }: { expiresAt: string; live?: boolean }) {
  const { t } = useI18n();
  const now = useNow(1000);
  const c = countdown(expiresAt, now);
  return (
    <span
      className={cn(
        'font-mono text-[12px]',
        c.expired ? 'text-crit' : c.totalSec < 600 && 'text-warn',
      )}
      data-testid="expiry"
      data-expired={c.expired}
    >
      {c.expired || !live ? t('p13.appr.expiredShort') : t('p13.appr.expiresIn', { t: c.label })}
    </span>
  );
}

export function KV({ k, children, mono }: { k: ReactNode; children: ReactNode; mono?: boolean }) {
  return (
    <div className="contents">
      <dt className="text-fg-muted">{k}</dt>
      <dd className={cn('m-0 min-w-0 break-words', mono && 'font-mono text-[12.5px] break-all')}>
        {children}
      </dd>
    </div>
  );
}

export function KVList({ children, keyWidth = 140 }: { children: ReactNode; keyWidth?: number }) {
  return (
    <dl
      className="m-0 grid gap-x-3 gap-y-1.5 text-[13px]"
      style={{ gridTemplateColumns: `${keyWidth}px minmax(0,1fr)` }}
    >
      {children}
    </dl>
  );
}
