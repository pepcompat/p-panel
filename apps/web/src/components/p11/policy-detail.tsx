'use client';

import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { ENVIRONMENTS } from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import { useAuth } from '@/lib/auth/auth-provider';
import { isApiError, type ApiError } from '@/lib/api/errors';
import { firewallPoliciesApi } from '@/lib/api/p11-endpoints';
import type {
  AssignmentScope,
  FirewallPolicyDetail,
  FirewallPolicyVersion,
  FirewallPolicyVersionSummary,
  PolicyDefaults,
  FirewallRule,
} from '@/lib/api/p11-types';
import {
  p11k,
  useCloudFirewalls,
  useFirewallPolicy,
  usePolicyDiff,
  usePolicyVersion,
} from '@/lib/p11-queries';
import { useGroups } from '@/lib/p9-queries';
import { useServers } from '@/lib/queries';
import { envBadgeKey } from '@/lib/servers';
import { formatDateTime } from '@/lib/time';
import { shortSha } from '@/lib/p11-gates';
import { ActionDialog, wrap } from '@/components/p3/action-dialog';
import { Card, PageHeader } from '@/components/ui/card';
import { OutlineTag, ToneBadge } from '@/components/ui/badge';
import { Field, Input, Select } from '@/components/ui/form';
import { GatedButton } from '@/components/ui/gated-button';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { RuleDiffView, RuleTable, SectionTitle, type Labels } from './bits';
import { RuleEditor, type RefOption } from './rule-editor';
import { cn } from '@/lib/utils';

function useRefOptions() {
  const servers = useServers();
  const groups = useGroups();
  const serverOpts: RefOption[] = (servers.data?.items ?? [])
    .filter((s) => s.status !== 'revoked')
    .map((s) => ({ id: s.id, label: s.name }));
  const groupOpts: RefOption[] = (groups.data ?? []).map((g) => ({ id: g.id, label: g.name }));
  const labels: Labels = {
    server: (id) => serverOpts.find((x) => x.id === id)?.label ?? null,
    group: (id) => groupOpts.find((x) => x.id === id)?.label ?? null,
  };
  return { serverOpts, groupOpts, labels };
}

function DefaultsLine({ d }: { d: PolicyDefaults }) {
  const { t } = useI18n();
  return (
    <span className="text-[12.5px]" data-testid="defaults">
      {t('p11.defaults.inbound')}: <b>{t(`p11.defaults.${d.inbound}` as MessageKey)}</b> ·{' '}
      {t('p11.defaults.outbound')}: <b>{t(`p11.defaults.${d.outbound}` as MessageKey)}</b>
    </span>
  );
}

function Assignments({ p }: { p: FirewallPolicyDetail }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const { serverOpts, groupOpts } = useRefOptions();
  const cloud = useCloudFirewalls();
  const scopes: AssignmentScope[] =
    p.targetKind === 'cloud' ? ['cloud_firewall'] : ['environment', 'group', 'server'];
  const [scopeType, setScopeType] = useState<AssignmentScope>(scopes[0]!);
  const [scopeId, setScopeId] = useState('');
  const [priority, setPriority] = useState('100');
  const [removing, setRemoving] = useState<string | null>(null);
  const opts: RefOption[] =
    scopeType === 'environment'
      ? ENVIRONMENTS.map((e) => ({ id: e, label: t(envBadgeKey(e)) }))
      : scopeType === 'group'
        ? groupOpts
        : scopeType === 'server'
          ? serverOpts
          : (cloud.data ?? []).map((c) => ({
              id: c.backendId,
              label: `${c.name} · ${c.integrationName ?? ''}`,
            }));
  const refresh = () => qc.invalidateQueries({ queryKey: p11k.all });
  const add = useMutation<unknown, ApiError>({
    mutationFn: wrap(() =>
      firewallPoliciesApi.assign(p.id, { scopeType, scopeId, priority: Number(priority) }),
    ),
    onSuccess: async () => {
      setScopeId('');
      await refresh();
    },
  });
  const fe = add.error?.fieldErrors ?? {};
  const sorted = [...p.assignments].sort(
    (a, b) =>
      ['server', 'cloud_firewall', 'group', 'environment'].indexOf(a.scopeType) -
        ['server', 'cloud_firewall', 'group', 'environment'].indexOf(b.scopeType) ||
      a.priority - b.priority,
  );
  const archived = !!p.archivedAt;
  return (
    <Card aria-labelledby="fw-assign-h" className="flex flex-col" data-testid="assignments">
      <div className="border-b border-line-soft px-4 py-3">
        <SectionTitle id="fw-assign-h">{t('p11.assign.title')}</SectionTitle>
      </div>
      <p className="m-0 px-4 pt-3 text-[12.5px] text-fg-muted">{t('p11.precedence')}</p>
      {sorted.length === 0 ? (
        <p className="m-0 px-4 py-3 text-[13px] text-fg-muted">{t('p11.assign.empty')}</p>
      ) : (
        <ul className="m-0 list-none px-4 py-2">
          {sorted.map((a) => (
            <li
              key={a.id}
              className="flex flex-wrap items-center gap-2 border-t border-line-subtle py-2 text-[13px] first:border-0"
              data-testid="assignment-row"
            >
              <OutlineTag className="text-[11px]">
                {t(`p11.scope.${a.scopeType}` as MessageKey)}
              </OutlineTag>
              <span className="font-mono">{a.scopeLabel ?? a.scopeId}</span>
              <span className="text-[12px] text-fg-muted">
                {t('p11.assign.priority', { n: a.priority })}
              </span>
              <span className="flex-1" />
              <GatedButton
                size="xs"
                variant="ghost"
                perm="policies.manage"
                disabled={archived}
                onClick={() => setRemoving(a.id)}
              >
                {t('p11.assign.remove')}
              </GatedButton>
              <ActionDialog
                open={removing === a.id}
                onOpenChange={(o) => setRemoving(o ? a.id : null)}
                danger
                title={t('p11.assign.removeTitle', { scope: a.scopeLabel ?? a.scopeId })}
                body={t('p11.assign.removeBody')}
                confirmLabel={t('p11.assign.remove')}
                needsStepUp={false}
                onConfirm={async () => {
                  await firewallPoliciesApi.unassign(a.id);
                  await refresh();
                }}
              />
            </li>
          ))}
        </ul>
      )}
      {!archived && (
        <form
          noValidate
          className="grid gap-2 border-t border-line-soft px-4 py-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)_100px_auto] sm:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            if (scopeId) add.mutate();
          }}
        >
          <Field label={t('p11.assign.scopeType')} error={fe.scopeType}>
            {(fp) => (
              <Select
                {...fp}
                value={scopeType}
                onChange={(e) => {
                  setScopeType(e.target.value as AssignmentScope);
                  setScopeId('');
                }}
              >
                {scopes.map((s) => (
                  <option key={s} value={s}>
                    {t(`p11.scope.${s}` as MessageKey)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t('p11.assign.scope')} error={fe.scopeId}>
            {(fp) => (
              <Select {...fp} value={scopeId} onChange={(e) => setScopeId(e.target.value)}>
                <option value="">{t('p11.rule.pick')}</option>
                {opts.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.label}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t('p11.assign.priorityLabel')} error={fe.priority}>
            {(fp) => (
              <Input
                {...fp}
                type="number"
                min={0}
                max={10000}
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
              />
            )}
          </Field>
          <GatedButton type="submit" perm="policies.manage" disabled={!scopeId || add.isPending}>
            {t('p11.assign.add')}
          </GatedButton>
          {add.error && !Object.keys(fe).length && (
            <ErrorState error={add.error} className="sm:col-span-4" />
          )}
        </form>
      )}
    </Card>
  );
}

function VersionPanel({
  p,
  v,
  labels,
}: {
  p: FirewallPolicyDetail;
  v: FirewallPolicyVersionSummary;
  labels: Labels;
}) {
  const { t, locale } = useI18n();
  const full = usePolicyVersion(p.id, v.version);
  const prev = p.versions.find((x) => x.version < v.version)?.version ?? null;
  const [from, setFrom] = useState<number | null>(prev);
  useEffect(() => setFrom(prev), [prev, v.version]);
  const diff = usePolicyDiff(p.id, from, v.version);
  return (
    <Card aria-labelledby="fw-ver-h" className="flex flex-col" data-testid="version-panel">
      <div className="flex flex-wrap items-center gap-2 border-b border-line-soft px-4 py-3">
        <SectionTitle id="fw-ver-h">{t('p11.policy.version', { n: v.version })}</SectionTitle>
        <code className="font-mono text-[11.5px] text-fg-muted" title={v.sha256}>
          sha256:{shortSha(v.sha256)}
        </code>
        <span className="flex-1" />
        {!p.archivedAt && (
          <Link
            href={`/firewall/rollouts/new?policy=${encodeURIComponent(p.id)}&version=${encodeURIComponent(v.id)}`}
            className="text-[13px]"
          >
            {t('p11.policy.planRollout')}
          </Link>
        )}
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 px-4 py-2 text-[12.5px] text-fg-muted">
        <span>{t('p11.version.by', { who: v.createdByLabel ?? v.createdBy ?? '—' })}</span>
        <span>{formatDateTime(v.createdAt, locale)}</span>
        {v.note && <span>“{v.note}”</span>}
        <DefaultsLine d={v.defaults} />
      </div>
      {full.isPending ? (
        <Skeleton className="mx-4 my-2 h-24" />
      ) : full.isError ? (
        <div className="px-4 py-2">
          <ErrorState error={full.error} onRetry={() => void full.refetch()} />
        </div>
      ) : (
        <RuleTable
          rules={full.data.rules}
          labels={labels}
          caption={t('p11.policy.version', { n: v.version })}
          showOrigin={false}
        />
      )}
      <div className="flex flex-col gap-2 border-t border-line-soft px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="m-0 text-[13.5px] font-semibold">{t('p11.diff.title')}</h3>
          <label className="flex items-center gap-1.5 text-[12.5px] text-fg-3">
            {t('p11.diff.compareWith')}
            <Select
              value={from ?? ''}
              onChange={(e) => setFrom(e.target.value ? Number(e.target.value) : null)}
              className="w-auto py-1"
            >
              <option value="">{t('common.dash')}</option>
              {p.versions
                .filter((x) => x.version !== v.version)
                .map((x) => (
                  <option key={x.id} value={x.version}>
                    v{x.version}
                  </option>
                ))}
            </Select>
          </label>
        </div>
        {from === null ? (
          <span className="text-[12.5px] text-fg-muted">{t('p11.diff.first')}</span>
        ) : diff.isPending ? (
          <Skeleton className="h-10 w-full" />
        ) : diff.isError ? (
          <ErrorState error={diff.error} />
        ) : (
          <>
            {diff.data.defaults.changed && (
              <span className="text-[12.5px] text-warn" data-testid="defaults-changed">
                {t('p11.diff.defaults', {
                  before: `${diff.data.defaults.from.inbound}/${diff.data.defaults.from.outbound}`,
                  after: `${diff.data.defaults.to.inbound}/${diff.data.defaults.to.outbound}`,
                })}
              </span>
            )}
            <RuleDiffView diff={diff.data.rules} testId="version-diff" />
          </>
        )}
      </div>
    </Card>
  );
}

export function PolicyDetail({ id }: { id: string }) {
  const { t, locale } = useI18n();
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useFirewallPolicy(id);
  const { serverOpts, groupOpts, labels } = useRefOptions();
  const [sel, setSel] = useState<number | null>(null);
  const [editing, setEditing] = useState(false);
  const [archiving, setArchiving] = useState(false);
  const p = q.data;
  const latestFull = usePolicyVersion(id, p?.versions[0]?.version ?? null);
  const current = useMemo(
    () => (p ? (p.versions.find((v) => v.version === sel) ?? p.versions[0] ?? null) : null),
    [p, sel],
  );
  const save = useMutation<
    FirewallPolicyVersion,
    ApiError,
    { rules: FirewallRule[]; defaults: PolicyDefaults; note: string }
  >({
    mutationFn: (v) =>
      wrap(() =>
        firewallPoliciesApi.createVersion(id, {
          rules: v.rules,
          defaults: v.defaults,
          ...(v.note ? { note: v.note } : {}),
        }),
      )(),
    onSuccess: async (v) => {
      setEditing(false);
      setSel(v.version);
      await qc.invalidateQueries({ queryKey: p11k.all });
    },
  });

  if (q.isPending)
    return (
      <div
        className="flex flex-col gap-3 p-4 sm:p-6"
        role="status"
        aria-label={t('common.loading')}
      >
        <Skeleton className="h-7 w-72" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  if (q.isError || !p)
    return (
      <div className="p-4 sm:p-6">
        {isApiError(q.error) && q.error.status === 404 ? (
          <EmptyState title={t('p11.policy.notFound')} body="" />
        ) : (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        )}
      </div>
    );

  const cloud = p.targetKind === 'cloud';
  return (
    <div className="flex max-w-[1440px] flex-col gap-4 p-4 sm:p-6">
      <Link href="/firewall?tab=policies" className="self-start text-[13px]">
        {t('p11.backToPolicies')}
      </Link>
      <PageHeader
        mono
        title={p.name}
        crumb={t(`p11.policy.kind.${p.targetKind}` as MessageKey)}
        subtitle={p.description ?? undefined}
        actions={
          <div className="flex flex-wrap gap-2">
            <GatedButton
              perm="policies.manage"
              variant="primary"
              disabled={!!p.archivedAt || editing}
              onClick={() => setEditing(true)}
            >
              {t('p11.version.new')}
            </GatedButton>
            <GatedButton
              perm="policies.manage"
              variant="ghost"
              disabled={!!p.archivedAt}
              onClick={() => setArchiving(true)}
            >
              {t('p11.policy.archive')}
            </GatedButton>
          </div>
        }
      />
      {p.archivedAt && (
        <Notice tone="warn" glyph="○" role="status">
          {t('p11.policy.archived', { when: formatDateTime(p.archivedAt, locale) })}
        </Notice>
      )}
      {editing && can('policies.manage') && (!p.versions.length || latestFull.data) && (
        <Card className="flex flex-col gap-3 p-4" aria-labelledby="fw-edit-h">
          <SectionTitle id="fw-edit-h">
            {t('p11.version.newTitle', { n: (p.versions[0]?.version ?? 0) + 1 })}
          </SectionTitle>
          <p className="m-0 text-[12.5px] text-fg-muted">{t('p11.version.immutable')}</p>
          <RuleEditor
            initialRules={latestFull.data?.rules ?? []}
            initialDefaults={latestFull.data?.defaults ?? { inbound: 'accept', outbound: 'accept' }}
            cloud={cloud}
            servers={serverOpts}
            groups={groupOpts}
            pending={save.isPending}
            onCancel={() => {
              setEditing(false);
              save.reset();
            }}
            onSubmit={(v) => save.mutate(v)}
          />
          {save.error && <ErrorState error={save.error} />}
        </Card>
      )}
      <div className="grid items-start gap-4 lg:grid-cols-[220px_minmax(0,1fr)]">
        <Card aria-labelledby="fw-versions-h" className="overflow-hidden">
          <div className="border-b border-line-soft px-4 py-3">
            <SectionTitle id="fw-versions-h">{t('p11.versions')}</SectionTitle>
          </div>
          {p.versions.length === 0 ? (
            <p className="m-0 px-4 py-3 text-[13px] text-fg-muted">{t('p11.versions.empty')}</p>
          ) : (
            <ul className="m-0 list-none p-0">
              {p.versions.map((v) => {
                const on = v.id === current?.id;
                return (
                  <li key={v.id}>
                    <button
                      type="button"
                      aria-pressed={on}
                      onClick={() => setSel(v.version)}
                      className={cn(
                        'flex w-full flex-col items-start border-0 border-t border-line-subtle px-4 py-2 text-left first:border-t-0',
                        on ? 'bg-info-bg' : 'bg-surface hover:bg-surface-hover',
                      )}
                    >
                      <span className="flex items-center gap-1.5 font-mono text-[13px]">
                        v{v.version}
                        {v === p.versions[0] && (
                          <ToneBadge tone="info" glyph={false} size="sm">
                            {t('p11.version.latest')}
                          </ToneBadge>
                        )}
                      </span>
                      <span className="text-[11.5px] text-fg-muted">
                        {t('p11.version.rules', { n: v.ruleCount })} ·{' '}
                        {formatDateTime(v.createdAt, locale)}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </Card>
        <div className="flex flex-col gap-4">
          {current ? <VersionPanel p={p} v={current} labels={labels} /> : null}
          <Assignments p={p} />
        </div>
      </div>
      <ActionDialog
        open={archiving}
        onOpenChange={setArchiving}
        danger
        title={t('p11.policy.archiveTitle', { name: p.name })}
        body={t('p11.policy.archiveBody')}
        confirmLabel={t('p11.policy.archive')}
        needsStepUp={false}
        onConfirm={async () => {
          await firewallPoliciesApi.archive(p.id);
          await qc.invalidateQueries({ queryKey: p11k.all });
        }}
      />
    </div>
  );
}
