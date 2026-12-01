'use client';

import { useCallback } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useI18n } from '@/i18n/provider';
import { useAuth } from '@/lib/auth/auth-provider';
import { PageHeader } from '@/components/ui/card';
import { ForbiddenState, Notice } from '@/components/ui/states';
import { TabStrip } from '@/components/p10/bits';
import { ActivityTab } from './activity-tab';
import { AgentsTab } from './agents-tab';
import { ConnectionsTab } from './connections-tab';
import { JobsTab } from './jobs-tab';
import { PoliciesTab } from './policies-tab';
import { ToolsTab } from './tools-tab';

export const AI_TABS = ['connections', 'agents', 'tools', 'policies', 'activity', 'jobs'] as const;
export type AiTab = (typeof AI_TABS)[number];
const isTab = (v: string | null): v is AiTab => !!v && (AI_TABS as readonly string[]).includes(v);

/** AI & MCP: connection, AI clients, tool catalog, policies, tool activity and AI job timelines. */
export function AiMcpView() {
  const { t } = useI18n();
  const { can } = useAuth();
  const router = useRouter();
  const pathname = usePathname() ?? '/ai-mcp';
  const sp = useSearchParams();
  const tab: AiTab = isTab(sp.get('tab')) ? (sp.get('tab') as AiTab) : 'connections';
  const go = useCallback(
    (next: AiTab, extra: Record<string, string> = {}) => {
      const p = new URLSearchParams({ tab: next, ...extra });
      router.replace(`${pathname}?${p.toString()}`, { scroll: false });
    },
    [router, pathname],
  );
  const labels: Record<AiTab, string> = {
    connections: t('p13.tab.connections'),
    agents: t('p13.tab.agents'),
    tools: t('p13.tab.tools'),
    policies: t('p13.tab.policies'),
    activity: t('p13.tab.activity'),
    jobs: t('p13.tab.jobs'),
  };
  return (
    <div className="flex max-w-[1440px] flex-col gap-4 p-4 sm:p-6" data-testid="ai-mcp">
      <PageHeader title={t('p13.title')} subtitle={t('p13.subtitle')} />
      {!can('ai.admin') ? (
        <ForbiddenState perm="ai.admin" />
      ) : (
        <>
          <Notice tone="neutral" glyph="◆" role="note">
            {t('p13.gate')}
          </Notice>
          <TabStrip
            label={t('p13.sections')}
            idPrefix="ai"
            value={tab}
            onChange={(v) => go(v)}
            tabs={AI_TABS.map((v) => ({ value: v, label: labels[v] }))}
          />
          <div id={`ai-panel-${tab}`} role="tabpanel" aria-labelledby={`ai-tab-${tab}`}>
            {tab === 'connections' && <ConnectionsTab />}
            {tab === 'agents' && <AgentsTab />}
            {tab === 'tools' && <ToolsTab />}
            {tab === 'policies' && <PoliciesTab />}
            {tab === 'activity' && (
              <ActivityTab
                initialId={sp.get('inv')}
                onSelect={(id) => go('activity', { inv: id })}
              />
            )}
            {tab === 'jobs' && (
              <JobsTab
                initialId={sp.get('deployment')}
                onSelect={(id) => go('jobs', { deployment: id })}
              />
            )}
          </div>
        </>
      )}
    </div>
  );
}
