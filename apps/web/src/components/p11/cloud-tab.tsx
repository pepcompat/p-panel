'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useI18n } from '@/i18n/provider';
import { firewallCloudApi } from '@/lib/api/p11-endpoints';
import { FIREWALL_BACKEND_CAPABILITIES } from '@ppanel/shared-contracts';
import type { CloudFirewall } from '@/lib/api/p11-types';
import { p11k, useCloudFirewalls } from '@/lib/p11-queries';
import { ActionDialog } from '@/components/p3/action-dialog';
import { Card } from '@/components/ui/card';
import { OutlineTag, ToneBadge } from '@/components/ui/badge';
import { GatedButton } from '@/components/ui/gated-button';
import { CardSkeletonGrid } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { BackendBadge, CapabilityBadges, SectionTitle } from './bits';

function WriteToggle({
  integrationId,
  name,
  enabled,
}: {
  integrationId: string;
  name: string;
  enabled: boolean;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  return (
    <div
      className="flex flex-wrap items-center gap-2"
      data-testid="cloud-write"
      data-integration={name}
    >
      <ToneBadge tone={enabled ? 'warn' : 'off'} size="sm">
        <span data-testid="cloud-write-state" data-enabled={enabled}>
          {enabled ? t('p11.cloud.writeOn') : t('p11.cloud.writeOff')}
        </span>
      </ToneBadge>
      <GatedButton
        size="sm"
        variant={enabled ? 'secondary' : 'danger'}
        perm="policies.manage"
        onClick={() => setOpen(true)}
      >
        {enabled ? t('p11.cloud.disableWrite') : t('p11.cloud.enableWrite')}
      </GatedButton>
      <ActionDialog
        open={open}
        onOpenChange={setOpen}
        danger={!enabled}
        title={
          enabled ? t('p11.cloud.disableTitle', { name }) : t('p11.cloud.enableTitle', { name })
        }
        body={enabled ? t('p11.cloud.disableBody') : t('p11.cloud.enableBody')}
        confirmLabel={enabled ? t('p11.cloud.disableWrite') : t('p11.cloud.enableConfirm')}
        needsStepUp
        onConfirm={async (token) => {
          await firewallCloudApi.setWrite(integrationId, !enabled, token!);
          await qc.invalidateQueries({ queryKey: p11k.all });
        }}
      >
        {!enabled && (
          <Notice tone="crit" glyph="▲" role="alert">
            {t('p11.cloud.enableWarning')}
          </Notice>
        )}
      </ActionDialog>
    </div>
  );
}

function CloudCard({ c }: { c: CloudFirewall }) {
  const { t } = useI18n();
  const mapped = new Set(c.servers.map((x) => x.dropletId));
  return (
    <Card
      as="article"
      aria-labelledby={`do-${c.backendId}`}
      className="flex flex-col"
      data-testid="cloud-fw"
      data-name={c.name}
    >
      <div className="flex flex-wrap items-center gap-2 border-b border-line-soft px-4 py-3">
        <h3 id={`do-${c.backendId}`} className="m-0 font-mono text-[14px] font-medium">
          {c.name}
        </h3>
        <BackendBadge kind="do_cloud" />
        <ToneBadge tone={c.managed ? 'info' : 'off'} glyph={false} size="sm">
          {c.managed ? t('p11.cloud.managed') : t('p11.cloud.unmanaged')}
        </ToneBadge>
        {!c.firewallWrite && (
          <ToneBadge tone="off" size="sm">
            {t('p11.cloud.readOnly')}
          </ToneBadge>
        )}
        <span className="flex-1" />
        <code className="font-mono text-[11px] text-fg-muted">{c.firewallId}</code>
      </div>
      <div className="flex flex-col gap-2 px-4 py-3 text-[12.5px]">
        <CapabilityBadges caps={FIREWALL_BACKEND_CAPABILITIES.do_cloud} />
        <dl className="m-0 grid grid-cols-[110px_minmax(0,1fr)] gap-x-3 gap-y-1">
          <dt className="text-fg-muted">{t('p11.cloud.rulesCount')}</dt>
          <dd className="m-0" data-testid="cloud-rule-counts">
            {t('p11.cloud.rulesValue', {
              inbound: c.inboundRuleCount,
              outbound: c.outboundRuleCount,
            })}
          </dd>
          <dt className="text-fg-muted">{t('p11.cloud.droplets')}</dt>
          <dd className="m-0 flex flex-wrap items-center gap-1.5">
            {c.servers.map((x) => (
              <Link
                key={x.dropletId}
                href={`/servers/${x.serverId}/firewall`}
                className="font-mono"
              >
                {x.serverName}
              </Link>
            ))}
            {c.dropletIds
              .filter((d) => !mapped.has(d))
              .map((d) => (
                <OutlineTag key={d}>{t('p14.droplet', { id: d })}</OutlineTag>
              ))}
            {c.servers.length + c.dropletIds.length === 0 && t('common.dash')}
          </dd>
          <dt className="text-fg-muted">{t('p11.cloud.tags')}</dt>
          <dd className="m-0 flex flex-wrap gap-1">
            {c.tags.length
              ? c.tags.map((x) => <OutlineTag key={x}>{x}</OutlineTag>)
              : t('common.dash')}
          </dd>
          <dt className="text-fg-muted">{t('p11.cloud.status')}</dt>
          <dd className="m-0">{c.status ?? t('common.dash')}</dd>
        </dl>
      </div>
      <p className="m-0 border-t border-line-subtle px-4 py-2 text-[12px] text-fg-muted">
        {t('p11.cloud.implicitDeny')}
      </p>
    </Card>
  );
}

export function CloudTab() {
  const { t } = useI18n();
  const q = useCloudFirewalls();
  if (q.isPending) return <CardSkeletonGrid count={2} label={t('common.loading')} />;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  const integrations = [...new Map(q.data.map((c) => [c.integrationId, c])).values()];
  return (
    <div className="flex flex-col gap-4">
      <Notice tone="info" glyph="◆" role="note">
        {t('p11.cloud.intro')}
      </Notice>
      {integrations.length === 0 && (
        <EmptyState title={t('p11.cloud.empty')} body={t('p11.cloud.emptyBody')} />
      )}
      {integrations.map((i) => (
        <section
          key={i.integrationId}
          aria-labelledby={`do-int-${i.integrationId}`}
          className="flex flex-col gap-3"
        >
          <div className="flex flex-wrap items-center gap-3">
            <SectionTitle id={`do-int-${i.integrationId}`}>
              {t('p11.cloud.integration', { name: i.integrationName ?? i.integrationId })}
            </SectionTitle>
            <WriteToggle
              integrationId={i.integrationId}
              name={i.integrationName ?? i.integrationId}
              enabled={i.firewallWrite}
            />
          </div>
          <div className="grid gap-3 xl:grid-cols-2">
            {q.data
              .filter((c) => c.integrationId === i.integrationId)
              .map((c) => (
                <CloudCard key={c.backendId} c={c} />
              ))}
          </div>
        </section>
      ))}
    </div>
  );
}
