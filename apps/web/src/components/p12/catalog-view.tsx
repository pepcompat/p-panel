'use client';

import Link from 'next/link';
import { useMemo, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import { pluginsApi } from '@/lib/api/p12-endpoints';
import { PLUGIN_CATEGORIES, type CatalogEntry } from '@/lib/api/p12-types';
import { notInstallableReason } from '@/lib/p12-gates';
import { p12k, useCatalog } from '@/lib/p12-queries';
import { useAuth } from '@/lib/auth/auth-provider';
import { ActionDialog } from '@/components/p3/action-dialog';
import { OutlineTag, ToneBadge } from '@/components/ui/badge';
import { Card, Page, PageHeader } from '@/components/ui/card';
import { Field, Input, Select } from '@/components/ui/form';
import { GatedButton } from '@/components/ui/gated-button';
import { CardSkeletonGrid } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { cn } from '@/lib/utils';
import { RiskBadge, ScopeBadge, SupportBadge, TrustBadge, osText } from './bits';

type Avail = 'all' | 'installable' | 'not';

function PluginCard({ e }: { e: CatalogEntry }) {
  const { t } = useI18n();
  const { me } = useAuth();
  const why = notInstallableReason(e);
  const def = e.versions.find((v) => v.default) ?? e.versions[0];
  const canInstall = (me?.permissions ?? []).includes('plugins.install');
  return (
    <Card
      as="article"
      className="flex flex-col gap-2 p-3.5"
      data-testid="plugin-card"
      data-plugin={e.id}
      data-installable={!why}
      aria-labelledby={`pl-${e.id}`}
    >
      <div className="flex items-start gap-2">
        <h3 id={`pl-${e.id}`} className="m-0 flex-1 text-[14.5px] font-semibold">
          <Link href={`/plugins/${e.id}`}>{e.name}</Link>
        </h3>
        {def && <span className="font-mono text-[11.5px] text-fg-muted">{def.id}</span>}
      </div>
      <p className="m-0 text-[12.5px] text-fg-3">{e.summary}</p>
      <div className="flex flex-wrap gap-1.5">
        <SupportBadge support={e.support} />
        <TrustBadge trust={e.trust} />
        {e.risk && <RiskBadge risk={e.risk} />}
        {e.scope && <ScopeBadge scope={e.scope} />}
      </div>
      <dl className="m-0 grid grid-cols-[86px_minmax(0,1fr)] gap-x-2 gap-y-0.5 text-[12px]">
        <dt className="text-fg-muted">{t('p12.card.os')}</dt>
        <dd className="m-0">{e.os?.length ? osText(e.os) : t('common.dash')}</dd>
        <dt className="text-fg-muted">{t('p12.card.installedOn')}</dt>
        <dd className="m-0" data-testid="installed-on">
          {t('p12.card.servers', { n: e.installedOn })}
          {(e.attentionOn ?? 0) > 0 && (
            <span className="ml-1.5 font-medium text-crit">
              ✕ {t('p12.card.attention', { n: e.attentionOn ?? 0 })}
            </span>
          )}
        </dd>
      </dl>
      <div className="mt-auto border-t border-line-subtle pt-2">
        {why ? (
          <p className="m-0 text-[12px] text-fg-muted" data-testid="not-installable">
            <span aria-hidden="true">○ </span>
            {t(why)}
            {e.trust === 'untrusted' && e.trustError && (
              <span
                className="mt-0.5 block font-mono text-[11.5px] text-crit"
                data-testid="trust-error"
              >
                {e.trustError}
                {e.trustDetail ? `: ${e.trustDetail}` : ''}
              </span>
            )}
          </p>
        ) : canInstall ? (
          <Link
            href={`/plugins/${e.id}/install`}
            className="inline-flex min-h-8 items-center rounded-md bg-accent-strong px-3 text-[12.5px] text-on-accent no-underline hover:text-on-accent hover:no-underline hover:brightness-110"
            data-testid="install-link"
          >
            {t('p12.install')}
          </Link>
        ) : (
          <GatedButton size="sm" perm="plugins.install" variant="primary">
            {t('p12.install')}
          </GatedButton>
        )}
      </div>
    </Card>
  );
}

export function CatalogView() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const q = useCatalog();
  const [cat, setCat] = useState<string>('all');
  const [search, setSearch] = useState('');
  const [avail, setAvail] = useState<Avail>('all');
  const [reload, setReload] = useState(false);
  const all = useMemo(() => q.data ?? [], [q.data]);
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const e of all) if (e.category) c[e.category] = (c[e.category] ?? 0) + 1;
    return c;
  }, [all]);
  const needle = search.trim().toLowerCase();
  const list = all.filter(
    (e) =>
      (cat === 'all' || e.category === cat) &&
      (avail === 'all' || (avail === 'installable') === !notInstallableReason(e)) &&
      (!needle ||
        e.name.toLowerCase().includes(needle) ||
        e.id.includes(needle) ||
        e.summary.toLowerCase().includes(needle)),
  );
  const cats = PLUGIN_CATEGORIES.filter((c) => counts[c]);
  return (
    <Page>
      <PageHeader
        title={t('nav.plugins')}
        subtitle={t('p12.catalog.subtitle')}
        actions={
          <GatedButton perm="plugins.install" size="sm" onClick={() => setReload(true)}>
            {t('p12.catalog.reload')}
          </GatedButton>
        }
      />
      <Notice tone="info" glyph="◆" role="note">
        {t('p12.catalog.principle')}
      </Notice>
      <div className="flex flex-wrap items-end gap-3">
        <Field label={t('p12.catalog.search')} className="w-[min(100%,280px)]">
          {(p) => (
            <Input
              {...p}
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t('p12.catalog.searchPh')}
            />
          )}
        </Field>
        <Field label={t('p12.catalog.show')} className="w-[220px]">
          {(p) => (
            <Select {...p} value={avail} onChange={(e) => setAvail(e.target.value as Avail)}>
              <option value="all">{t('p12.catalog.show.all')}</option>
              <option value="installable">{t('p12.catalog.show.installable')}</option>
              <option value="not">{t('p12.catalog.show.not')}</option>
            </Select>
          )}
        </Field>
      </div>
      <div className="flex flex-wrap gap-1.5" role="group" aria-label={t('p12.catalog.categories')}>
        {(['all', ...cats] as string[]).map((c) => (
          <button
            key={c}
            type="button"
            aria-pressed={c === cat}
            onClick={() => setCat(c)}
            className={cn(
              'min-h-8 rounded-full border px-3 text-[12.5px]',
              c === cat
                ? 'border-sidebar bg-sidebar text-sidebar-fg-strong'
                : 'border-line-strong bg-surface',
            )}
          >
            {c === 'all' ? t('p12.cat.all') : t(`p12.cat.${c}` as MessageKey)}{' '}
            <span className="font-mono text-[11px] opacity-70">
              {c === 'all' ? all.length : counts[c]}
            </span>
          </button>
        ))}
      </div>
      {q.isPending ? (
        <CardSkeletonGrid count={6} label={t('common.loading')} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : list.length === 0 ? (
        <EmptyState title={t('p12.catalog.empty')} body={t('p12.catalog.emptyBody')} />
      ) : (
        [...cats, ...(cat === 'all' && list.some((e) => !e.category) ? ['other'] : [])]
          .filter((c) => cat === 'all' || c === cat)
          .map((c) => {
            const items = list.filter((e) => (e.category ?? 'other') === c);
            if (!items.length) return null;
            return (
              <section key={c} aria-labelledby={`cat-${c}`} className="flex flex-col gap-2">
                <h2
                  id={`cat-${c}`}
                  className="m-0 flex items-center gap-2 text-[15px] font-semibold"
                >
                  {t(`p12.cat.${c}` as MessageKey)}
                  <OutlineTag>{items.length}</OutlineTag>
                </h2>
                <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,270px),1fr))] gap-3">
                  {items.map((e) => (
                    <PluginCard key={e.id} e={e} />
                  ))}
                </div>
              </section>
            );
          })
      )}
      <p className="m-0 text-[12px] text-fg-muted">
        <ToneBadge tone="off" size="sm">
          {t('p12.support.unsupported')}
        </ToneBadge>{' '}
        {t('p12.catalog.unsupportedNote')}
      </p>
      <ActionDialog
        open={reload}
        onOpenChange={setReload}
        title={t('p12.catalog.reloadTitle')}
        body={t('p12.catalog.reloadBody')}
        confirmLabel={t('p12.catalog.reload')}
        needsStepUp
        onConfirm={async (token) => {
          await pluginsApi.reload(token!);
          await qc.invalidateQueries({ queryKey: p12k.all });
        }}
      />
    </Page>
  );
}
