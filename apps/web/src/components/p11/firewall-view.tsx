'use client';

import Link from 'next/link';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useI18n } from '@/i18n/provider';
import { useAuth } from '@/lib/auth/auth-provider';
import { useFirewallRollouts } from '@/lib/p11-queries';
import { PageHeader } from '@/components/ui/card';
import { Notice } from '@/components/ui/states';
import { TabStrip } from '@/components/p10/bits';
import { ServersTab } from './servers-tab';
import { PoliciesTab } from './policies-tab';
import { RolloutsTab } from './rollouts-tab';
import { CloudTab } from './cloud-tab';

export const FIREWALL_TABS = ['servers', 'policies', 'rollouts', 'cloud'] as const;
export type FirewallTab = (typeof FIREWALL_TABS)[number];
const isTab = (v: string | null): v is FirewallTab =>
  !!v && (FIREWALL_TABS as readonly string[]).includes(v);

/** Firewall: host backends per server, shared policies, rollouts and DigitalOcean Cloud Firewalls. */
export function FirewallView() {
  const { t } = useI18n();
  const { me, can } = useAuth();
  const router = useRouter();
  const pathname = usePathname() ?? '/firewall';
  const sp = useSearchParams();
  const tab: FirewallTab = isTab(sp.get('tab')) ? (sp.get('tab') as FirewallTab) : 'servers';
  const rollouts = useFirewallRollouts();
  const waiting = (rollouts.data ?? []).filter(
    (r) => r.status === 'awaiting_approval' && r.createdBy !== me?.user.id,
  ).length;
  const labels: Record<FirewallTab, string> = {
    servers: t('p11.tab.servers'),
    policies: t('p11.tab.policies'),
    rollouts: t('p11.tab.rollouts'),
    cloud: t('p11.tab.cloud'),
  };
  return (
    <div className="flex max-w-[1440px] flex-col gap-4 p-4 sm:p-6">
      <PageHeader
        title={t('nav.firewall')}
        subtitle={t('p11.subtitle')}
        actions={
          can('policies.manage') ? (
            <Link
              href="/firewall/rollouts/new"
              className="inline-flex min-h-9 items-center rounded-md bg-accent-strong px-3.5 text-[13.5px] font-medium text-on-accent no-underline hover:text-on-accent hover:no-underline hover:brightness-110"
            >
              {t('p11.newRollout')}
            </Link>
          ) : undefined
        }
      />
      <Notice tone="neutral" glyph="◆" role="note">
        {t('p11.principles')}
      </Notice>
      <TabStrip
        label={t('p11.sections')}
        idPrefix="fw"
        value={tab}
        onChange={(v) => router.replace(`${pathname}?tab=${v}`, { scroll: false })}
        tabs={FIREWALL_TABS.map((v) => ({
          value: v,
          label: labels[v],
          extra:
            v === 'rollouts' && waiting > 0 && can('approvals.decide') ? (
              <span
                className="rounded-full bg-warn-bg px-1.5 font-mono text-[11px] text-warn"
                aria-label={t('p11.rollout.pendingCount', { n: waiting })}
              >
                {waiting}
              </span>
            ) : undefined,
        }))}
      />
      <div id={`fw-panel-${tab}`} role="tabpanel" aria-labelledby={`fw-tab-${tab}`}>
        {tab === 'servers' && <ServersTab />}
        {tab === 'policies' && <PoliciesTab />}
        {tab === 'rollouts' && <RolloutsTab />}
        {tab === 'cloud' && <CloudTab />}
      </div>
    </div>
  );
}
