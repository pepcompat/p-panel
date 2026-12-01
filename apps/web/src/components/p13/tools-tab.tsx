'use client';

import { useMemo, useState } from 'react';
import type { MessageKey } from '@/i18n/en';
import { useI18n } from '@/i18n/provider';
import {
  LATER_TOOL_RISK,
  MCP_LATER_TOOLS,
  MCP_SCOPES,
  TOOL_RISKS,
  toolInputs,
  type ToolRisk,
} from '@/lib/api/p13-types';
import { useMcpClients, useMcpTools, useToolAllowances } from '@/lib/p13-queries';
import { Card } from '@/components/ui/card';
import { Field, Input, Select } from '@/components/ui/form';
import { OutlineTag } from '@/components/ui/badge';
import { TableSkeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { RiskBadge } from './bits';

interface Row {
  name: string;
  kind: 'read' | 'mutation';
  risk: ToolRisk;
  scopes: readonly string[];
  exposed: boolean;
  clients: string[];
}

/** Searchable tool catalog: risk class, scopes, inputs and which clients may use each tool. */
export function ToolsTab() {
  const { t } = useI18n();
  const tools = useMcpTools();
  const clients = useMcpClients();
  const active = useMemo(
    () => (clients.data ?? []).filter((c) => c.status === 'active'),
    [clients.data],
  );
  const allowances = useToolAllowances(active.map((c) => c.id));
  const [q, setQ] = useState('');
  const [risk, setRisk] = useState<'' | ToolRisk>('');
  const [scope, setScope] = useState('');

  const rows: Row[] = useMemo(() => {
    const allowedBy = new Map<string, string[]>();
    allowances.forEach((r, i) => {
      for (const x of r.data ?? [])
        if (x.allowed) allowedBy.set(x.name, [...(allowedBy.get(x.name) ?? []), active[i]!.name]);
    });
    const live: Row[] = (tools.data ?? []).map((x) => ({
      name: x.name,
      kind: x.kind,
      risk: x.risk,
      scopes: x.scopes,
      exposed: true,
      clients: allowedBy.get(x.name) ?? [],
    }));
    const later: Row[] = MCP_LATER_TOOLS.map((name) => ({
      name,
      kind: 'mutation',
      risk: LATER_TOOL_RISK[name] ?? 'HIGH',
      scopes: [],
      exposed: false,
      clients: [],
    }));
    return [...live, ...later];
  }, [tools.data, allowances, active]);

  const needle = q.trim().toLowerCase();
  const items = rows.filter(
    (x) =>
      (!needle || x.name.toLowerCase().includes(needle)) &&
      (!risk || x.risk === risk) &&
      (!scope || x.scopes.includes(scope)),
  );
  return (
    <div className="flex flex-col gap-3">
      <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_180px_220px]">
        <Field label={t('p13.tools.search')}>
          {(p) => (
            <Input
              {...p}
              type="search"
              value={q}
              placeholder={t('p13.tools.searchPh')}
              onChange={(e) => setQ(e.target.value)}
            />
          )}
        </Field>
        <Field label={t('p13.tools.risk')}>
          {(p) => (
            <Select {...p} value={risk} onChange={(e) => setRisk(e.target.value as '' | ToolRisk)}>
              <option value="">{t('p13.tools.allRisks')}</option>
              {TOOL_RISKS.map((r) => (
                <option key={r} value={r}>
                  {t(`p13.risk.${r}` as MessageKey)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t('p13.tools.scope')}>
          {(p) => (
            <Select {...p} value={scope} onChange={(e) => setScope(e.target.value)}>
              <option value="">{t('p13.tools.anyScope')}</option>
              {MCP_SCOPES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </Select>
          )}
        </Field>
      </div>
      <Notice tone="neutral" glyph="◆" role="note">
        {t('p13.tools.untrusted')}
      </Notice>
      <p className="m-0 text-[12.5px] text-fg-muted" aria-live="polite">
        {t('p13.tools.count', { n: items.length })}
      </p>
      {tools.isError && <ErrorState error={tools.error} onRetry={() => void tools.refetch()} />}
      {tools.isPending ? (
        <TableSkeleton label={t('common.loading')} />
      ) : items.length === 0 ? (
        <EmptyState title={t('p13.tools.empty')} />
      ) : (
        <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,360px),1fr))] gap-3">
          {items.map((x) => {
            const inputs = toolInputs(x.name);
            return (
              <Card
                as="article"
                key={x.name}
                className="flex flex-col gap-2 p-4"
                data-testid="tool-card"
                data-tool={x.name}
                data-risk={x.risk}
                data-exposed={x.exposed}
                aria-label={x.name}
              >
                <div className="flex flex-wrap items-center gap-2">
                  <code className="flex-1 font-mono text-[13px] font-semibold break-all">
                    {x.name}
                  </code>
                  <RiskBadge risk={x.risk} />
                </div>
                <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
                  <OutlineTag>{t(`p13.tools.kind.${x.kind}` as MessageKey)}</OutlineTag>
                  {x.scopes.map((s) => (
                    <OutlineTag key={s}>{s}</OutlineTag>
                  ))}
                  {!x.exposed && (
                    <span className="text-fg-muted" data-testid="not-exposed">
                      {t('p13.tools.notExposed')}
                    </span>
                  )}
                </div>
                {inputs.length > 0 && (
                  <div className="text-[12.5px]" data-testid="tool-inputs">
                    <span className="text-fg-muted">{t('p13.tools.inputs')}: </span>
                    {inputs.map((f, i) => (
                      <span key={f.name}>
                        {i > 0 && ', '}
                        <code className="font-mono">{f.name}</code>
                        {!f.required && (
                          <span className="text-fg-subtle"> ({t('p13.tools.optional')})</span>
                        )}
                      </span>
                    ))}
                  </div>
                )}
                {x.exposed && (
                  <div className="text-[12.5px]" data-testid="tool-clients">
                    <span className="text-fg-muted">{t('p13.tools.allowed')}: </span>
                    {x.clients.length ? x.clients.join(', ') : t('p13.tools.allowedNone')}
                  </div>
                )}
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
