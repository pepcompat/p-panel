'use client';

import Link from 'next/link';
import type { Server } from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import { PLUGIN_ACTIONS, type InstallationRow } from '@/lib/api/p12-types';
import { installDisplay } from '@/lib/p12-gates';
import { useCatalog, useServerPlugins } from '@/lib/p12-queries';
import { OutlineTag } from '@/components/ui/badge';
import { Card } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { SectionTitle } from './bits';
import { InstallationCard } from './installations';

/** Plugin id → catalog name (falls back to the id). */
function usePluginNames() {
  const cat = useCatalog();
  return (id: string) => cat.data?.find((e) => e.id === id)?.name ?? id;
}

export function ServerSoftwareTab({ server }: { server: Server }) {
  const { t } = useI18n();
  const q = useServerPlugins(server.id);
  const names = usePluginNames();
  if (q.isPending) return <Skeleton className="h-48 w-full" />;
  if (q.isError || !q.data) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  const v = q.data;
  const rows: InstallationRow[] = v.installations.map((i) => ({
    ...i,
    environment: server.environment,
    pluginName: names(i.pluginId),
  }));
  const manual = rows.filter((i) => i.state === 'requires_manual_recovery');
  return (
    <div className="flex flex-col gap-4" data-testid="server-software">
      {manual.length > 0 && (
        <Notice tone="crit" glyph="✕" role="alert" title={t('p12.sw.manualTitle')}>
          {manual.map((i) => names(i.pluginId)).join(', ')} — {t('p12.detail.manualBody')}
        </Notice>
      )}
      <Card className="flex flex-col gap-3 p-4" aria-labelledby="sw-inst-h">
        <div className="flex flex-wrap items-center gap-2">
          <SectionTitle id="sw-inst-h">{t('p12.sw.installed')}</SectionTitle>
          <OutlineTag>{v.installations.length}</OutlineTag>
          <Link href="/plugins" className="ml-auto text-[13px]">
            {t('p12.sw.catalog')}
          </Link>
        </div>
        {rows.length === 0 ? (
          <EmptyState title={t('p12.sw.empty')} body={t('p12.sw.emptyBody')} />
        ) : (
          rows.map((i) => (
            <InstallationCard key={i.id} inst={i} actions={PLUGIN_ACTIONS} showPlugin />
          ))
        )}
      </Card>
      <Card className="flex flex-col gap-2 p-4" aria-labelledby="sw-adapters-h">
        <SectionTitle id="sw-adapters-h">{t('p12.sw.adapters')}</SectionTitle>
        <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.sw.adaptersIntro')}</p>
        <div className="flex flex-wrap gap-1.5" data-testid="adapters">
          {v.adapters?.length ? (
            v.adapters.map((a) => <OutlineTag key={a}>{a}</OutlineTag>)
          ) : (
            <span className="text-[12.5px] text-fg-muted">{t('common.dash')}</span>
          )}
        </div>
      </Card>
    </div>
  );
}

/** Server card line: installed plugin count; manual recovery / failed states called out. */
export function SoftwareLine({ server }: { server: Server }) {
  const { t } = useI18n();
  const q = useServerPlugins(server.id);
  const names = usePluginNames();
  const list = q.data?.installations ?? [];
  const manual = list.filter((i) => i.state === 'requires_manual_recovery');
  const failing = list.filter((i) => {
    const d = installDisplay(i);
    return i.state !== 'requires_manual_recovery' && (d.tone === 'crit' || d.tone === 'warn');
  });
  const installed = list.filter((i) => i.state === 'installed').length;
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-[12px]" data-testid="sw-line">
      <span className="w-[52px] shrink-0 text-fg-muted">{t('p12.card.sw')}</span>
      {!q.data ? (
        <span className="text-fg-subtle">
          {q.isError ? t('p11.card.unknown') : t('common.dash')}
        </span>
      ) : (
        <>
          <Link href={`/servers/${server.id}/software`} className="text-fg-2">
            {t('p12.card.installed', { n: installed })}
          </Link>
          {manual.length > 0 ? (
            <Link
              href={`/servers/${server.id}/software`}
              className="font-medium text-crit"
              data-testid="sw-manual"
            >
              ✕{' '}
              {t('p12.card.manual', {
                names: manual.map((i) => names(i.pluginId)).join(', '),
              })}
            </Link>
          ) : failing.length > 0 ? (
            <span className="text-warn">
              ▲{' '}
              {failing
                .map(
                  (i) =>
                    `${names(i.pluginId)}: ${t(`p12.state.${installDisplay(i).state}` as MessageKey)}`,
                )
                .join(' · ')}
            </span>
          ) : null}
        </>
      )}
    </div>
  );
}
