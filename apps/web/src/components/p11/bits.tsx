'use client';

import type { ReactNode } from 'react';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import type {
  BackendKind,
  CapabilityKey,
  EffectiveRule,
  FirewallCapabilities,
  FirewallRule,
  PlanFinding,
  ResolvedFirewallRule,
  PlanRisk,
  RuleOrigin,
  TargetStatus,
} from '@/lib/api/p11-types';
import { CAPABILITY_KEYS } from '@/lib/api/p11-types';
import {
  RISK_TONE,
  SEVERITY_TONE,
  findingExplainKey,
  isManagementCode,
  rolloutDisplay,
  targetTone,
  type RolloutLike,
} from '@/lib/p11-gates';
import { addressText, ruleAddresses } from '@/lib/firewall/rule-schema';
import { OutlineTag, ToneBadge, type Tone } from '@/components/ui/badge';
import { Notice } from '@/components/ui/states';
import { cn } from '@/lib/utils';

export type Labels = {
  server?: (id: string) => string | null;
  group?: (id: string) => string | null;
};

export function RolloutStatusBadge({ rollout }: { rollout: RolloutLike }) {
  const { t } = useI18n();
  const d = rolloutDisplay(rollout);
  const live = d.status === 'running' || d.status === 'restoring';
  return (
    <ToneBadge tone={d.tone} glyph={live ? '◌' : undefined} size="sm">
      <span data-testid="rollout-status" data-status={d.status} data-tone={d.tone}>
        {t(`p11.rollout.status.${d.status}` as MessageKey)}
        {d.partial && d.total > 0 ? ` · ${d.counts.committed}/${d.total}` : ''}
      </span>
    </ToneBadge>
  );
}

export function TargetStatusBadge({ status }: { status: TargetStatus }) {
  const { t } = useI18n();
  const live = status === 'applying' || status === 'verifying' || status === 'restoring';
  return (
    <ToneBadge tone={targetTone(status)} glyph={live ? '◌' : undefined} size="sm">
      <span data-testid="target-status" data-status={status}>
        {t(`p11.target.status.${status}` as MessageKey)}
      </span>
    </ToneBadge>
  );
}

export function BackendBadge({ kind }: { kind: BackendKind | null }) {
  const { t } = useI18n();
  if (!kind)
    return (
      <ToneBadge tone="crit" size="sm">
        {t('p11.backend.none')}
      </ToneBadge>
    );
  return (
    <OutlineTag className="font-mono text-[11px]">
      <span data-testid="backend-kind">{t(`p11.backend.${kind}` as MessageKey)}</span>
    </OutlineTag>
  );
}

/** Supported capabilities as small chips; unsupported ones listed crossed out for honesty. */
export function CapabilityBadges({
  caps,
  compact,
}: {
  caps: FirewallCapabilities;
  compact?: boolean;
}) {
  const { t } = useI18n();
  const known = CAPABILITY_KEYS.filter((k) => caps[k] !== undefined);
  if (!known.length) return <span className="text-[12px] text-fg-subtle">{t('common.dash')}</span>;
  const on = known.filter((k) => caps[k]);
  const off = known.filter((k) => caps[k] === false);
  return (
    <ul className="m-0 flex list-none flex-wrap gap-1 p-0" aria-label={t('p11.capabilities')}>
      {on.map((k) => (
        <li key={k}>
          <span className="inline-flex rounded bg-chip px-1.5 text-[11px] text-fg-3">
            {t(`p11.cap.${k}` as MessageKey)}
          </span>
        </li>
      ))}
      {!compact &&
        off.map((k: CapabilityKey) => (
          <li key={k}>
            <span className="inline-flex rounded border border-dashed border-line-strong px-1.5 text-[11px] text-fg-subtle line-through">
              <span className="sr-only">{t('p11.cap.unsupported')}: </span>
              {t(`p11.cap.${k}` as MessageKey)}
            </span>
          </li>
        ))}
    </ul>
  );
}

const ORIGIN_TONE: Record<RuleOrigin, Tone> = { baseline: 'off', policy: 'info', external: 'warn' };
export function OriginBadge({ origin, title }: { origin: RuleOrigin; title?: string | null }) {
  const { t } = useI18n();
  return (
    <ToneBadge tone={ORIGIN_TONE[origin]} glyph={false} size="sm">
      <span data-testid="rule-origin" data-origin={origin}>
        {t(`p11.origin.${origin}` as MessageKey)}
        {title ? ` · ${title}` : ''}
      </span>
    </ToneBadge>
  );
}

export function RiskBadge({ risk }: { risk: PlanRisk }) {
  const { t } = useI18n();
  return (
    <ToneBadge tone={RISK_TONE[risk]} size="sm">
      <span data-testid="risk" data-risk={risk}>
        {t(`p11.risk.${risk}` as MessageKey)}
      </span>
    </ToneBadge>
  );
}

export function SeverityBadge({ severity }: { severity: PlanFinding['severity'] }) {
  const { t } = useI18n();
  return (
    <ToneBadge tone={SEVERITY_TONE[severity]} size="sm">
      {t(`p11.severity.${severity}` as MessageKey)}
    </ToneBadge>
  );
}

/** One finding: code, server message, our explanation (management paths called out). */
export function FindingItem({
  f,
  serverName,
  children,
}: {
  f: PlanFinding;
  serverName?: string | null;
  children?: ReactNode;
}) {
  const { t } = useI18n();
  const key = findingExplainKey(f.code);
  return (
    <li
      className="flex flex-col gap-1 border-t border-line-subtle py-2 first:border-0"
      data-testid="finding"
      data-code={f.code}
      data-severity={f.severity}
    >
      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        <SeverityBadge severity={f.severity} />
        <code className="font-mono text-[12px] font-semibold">{f.code}</code>
        {serverName && <span className="font-mono text-[12px] text-fg-muted">{serverName}</span>}
        {f.ruleId && (
          <span className="text-[12px] text-fg-muted">
            {t('p11.finding.rule', { id: f.ruleId })}
          </span>
        )}
        {f.flow && <span className="font-mono text-[12px] text-fg-muted">{f.flow}</span>}
      </div>
      <div className="text-[12.5px] text-fg-2">{f.message}</div>
      {key && <div className="text-[12px] text-fg-muted">{t(key)}</div>}
      {isManagementCode(f.code) && (
        <div className="text-[12px] font-medium text-crit">{t('p11.finding.mgmtPath')}</div>
      )}
      {children}
    </li>
  );
}

export function FindingList({
  items,
  empty,
}: {
  items: Array<PlanFinding & { serverName?: string | null }>;
  empty?: string;
}) {
  if (!items.length) return empty ? <p className="m-0 text-[13px] text-fg-muted">{empty}</p> : null;
  return (
    <ul className="m-0 list-none p-0">
      {items.map((f, i) => (
        <FindingItem
          key={`${f.code}-${f.ruleId ?? ''}-${f.serverName ?? ''}-${i}`}
          f={f}
          serverName={f.serverName}
        />
      ))}
    </ul>
  );
}

/** The hard block shown whenever a plan has blocking findings (no override exists). */
export function LockoutBlock({ lockout, count }: { lockout: boolean; count: number }) {
  const { t } = useI18n();
  return (
    <Notice
      tone="crit"
      glyph="✕"
      role="alert"
      title={lockout ? t('p11.block.lockoutTitle') : t('p11.block.title', { n: count })}
    >
      <span data-testid="plan-blocked">
        {lockout ? t('p11.block.lockoutBody') : t('p11.block.body')}
      </span>
    </Notice>
  );
}

function verdict(r: FirewallRule) {
  return r.action === 'allow' ? 'ok' : 'crit';
}

/** Structured rule table (never raw nft/ufw text for pPanel rules). */
export function RuleTable({
  rules,
  labels,
  caption,
  showOrigin = true,
  testId = 'rule-table',
  extraRows,
}: {
  rules: Array<FirewallRule | ResolvedFirewallRule | EffectiveRule>;
  labels?: Labels;
  caption: string;
  showOrigin?: boolean;
  testId?: string;
  extraRows?: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[640px] border-collapse text-[12.5px]" data-testid={testId}>
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr className="border-b border-line text-left text-[11.5px] text-fg-muted uppercase">
            <th scope="col" className="px-3 py-2 font-medium">
              {t('p11.col.rule')}
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              {t('p11.col.action')}
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              {t('p11.col.direction')}
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              {t('p11.col.protoPort')}
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              {t('p11.col.peer')}
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              {t('p11.col.iface')}
            </th>
            {showOrigin && (
              <th scope="col" className="px-3 py-2 font-medium">
                {t('p11.col.origin')}
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {rules.map((x, i) => {
            const eff = 'rule' in x && 'origin' in x ? (x as EffectiveRule) : null;
            const r: FirewallRule = eff ? eff.rule : (x as FirewallRule);
            return (
              <tr
                key={`${r.id}-${i}`}
                className="border-b border-line-subtle align-top"
                data-testid="rule-row"
                data-rule={r.id}
              >
                <td className="px-3 py-1.5">
                  <div className="font-mono">{r.id}</div>
                  {r.comment && <div className="text-[11.5px] text-fg-muted">{r.comment}</div>}
                </td>
                <td className="px-3 py-1.5">
                  <ToneBadge tone={verdict(r)} glyph={false} size="sm">
                    {t(`p11.action.${r.action}` as MessageKey)}
                  </ToneBadge>
                </td>
                <td className="px-3 py-1.5">{t(`p11.dir.${r.direction}` as MessageKey)}</td>
                <td className="px-3 py-1.5 font-mono">
                  {r.protocol}
                  {r.ports ? `/${r.ports}` : ''}
                </td>
                <td className="px-3 py-1.5 font-mono break-all">
                  {addressText(ruleAddresses(r), labels)}
                </td>
                <td className="px-3 py-1.5 font-mono">{r.interface ?? t('common.dash')}</td>
                {showOrigin && (
                  <td className="px-3 py-1.5">
                    {eff ? (
                      <OriginBadge
                        origin={eff.origin}
                        title={
                          eff.origin === 'policy'
                            ? `${eff.policyName ?? ''}${eff.version ? ` v${eff.version}` : ''}`
                            : null
                        }
                      />
                    ) : (
                      <OriginBadge origin="policy" />
                    )}
                  </td>
                )}
              </tr>
            );
          })}
          {extraRows}
        </tbody>
      </table>
    </div>
  );
}

const ruleLine = (r: FirewallRule | ResolvedFirewallRule) =>
  `${r.id}: ${r.action} ${r.direction} ${r.protocol}${r.ports ? `/${r.ports}` : ''} ${addressText(ruleAddresses(r))}${r.interface ? ` if=${r.interface}` : ''}`;

/** Rule-level diff (added / removed / changed by id). */
type AnyRule = FirewallRule | ResolvedFirewallRule;
export function RuleDiffView({
  diff,
  testId = 'rule-diff',
}: {
  diff: {
    added: AnyRule[];
    removed: AnyRule[];
    changed: Array<{ id: string; before: AnyRule; after: AnyRule; fields?: string[] }>;
    moved?: string[];
    unchanged?: number;
  };
  testId?: string;
}) {
  const { t } = useI18n();
  const none =
    !diff.added.length && !diff.removed.length && !diff.changed.length && !diff.moved?.length;
  return (
    <div className="flex flex-col gap-1 font-mono text-[12px]" data-testid={testId}>
      {none && <span className="font-sans text-[12.5px] text-fg-muted">{t('p11.diff.none')}</span>}
      {diff.added.map((r) => (
        <div
          key={`a-${r.id}`}
          className="rounded bg-ok-bg px-2 py-0.5 text-ok"
          data-testid="diff-added"
        >
          <span className="sr-only">{t('p11.diff.added')}: </span>+ {ruleLine(r)}
        </div>
      ))}
      {diff.removed.map((r) => (
        <div
          key={`r-${r.id}`}
          className="rounded bg-crit-bg px-2 py-0.5 text-crit"
          data-testid="diff-removed"
        >
          <span className="sr-only">{t('p11.diff.removed')}: </span>− {ruleLine(r)}
        </div>
      ))}
      {diff.changed.map((c) => (
        <div
          key={`c-${c.id}`}
          className="rounded bg-warn-bg px-2 py-0.5 text-warn"
          data-testid="diff-changed"
        >
          <span className="sr-only">{t('p11.diff.changed')}: </span>~ {ruleLine(c.before)} →{' '}
          {ruleLine(c.after)}
        </div>
      ))}
      {(diff.moved ?? []).map((id) => (
        <div
          key={`m-${id}`}
          className="rounded bg-info-bg px-2 py-0.5 text-info"
          data-testid="diff-moved"
        >
          <span className="sr-only">{t('p11.diff.moved')}: </span>↕ {id}
        </div>
      ))}
      {diff.unchanged !== undefined && diff.unchanged > 0 && (
        <span className="font-sans text-[12px] text-fg-muted">
          {t('p11.diff.unchanged', { n: diff.unchanged })}
        </span>
      )}
    </div>
  );
}

export function Countdown({ seconds }: { seconds: number | null }) {
  const { t } = useI18n();
  if (seconds === null) return null;
  return (
    <span className={cn('font-mono text-[12px]', seconds < 30 ? 'text-warn' : 'text-fg-muted')}>
      {t('p11.rollbackIn', { s: seconds })}
    </span>
  );
}

export function SectionTitle({ id, children }: { id?: string; children: ReactNode }) {
  return (
    <h2 id={id} className="m-0 text-[15px] font-semibold">
      {children}
    </h2>
  );
}

/** Explicit acknowledgement of each high-risk finding code (sent as acknowledgedRisks). */
export function AckList({
  codes,
  acked,
  onChange,
}: {
  codes: string[];
  acked: string[];
  onChange: (v: string[]) => void;
}) {
  const { t } = useI18n();
  return (
    <fieldset
      className="m-0 flex flex-col gap-1.5 rounded-md border border-notice-line bg-notice-bg px-3 pt-1 pb-2.5"
      data-testid="ack-list"
    >
      <legend className="px-1 text-[12.5px] font-medium">{t('p11.ack.legend')}</legend>
      {codes.map((c) => (
        <label key={c} className="flex items-start gap-2 text-[13px]">
          <input
            type="checkbox"
            className="mt-1"
            checked={acked.includes(c)}
            onChange={(e) =>
              onChange(e.target.checked ? [...acked, c] : acked.filter((x) => x !== c))
            }
          />
          <span>{t('p11.ack.item', { code: c })}</span>
        </label>
      ))}
    </fieldset>
  );
}
