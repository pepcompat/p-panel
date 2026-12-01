'use client';

import { useState } from 'react';
import type { MessageKey } from '@/i18n/en';
import { useI18n } from '@/i18n/provider';
import { isApiError } from '@/lib/api/errors';
import { buildSnippets, type Snippets } from '@/lib/p13-gates';
import { useMcpClients, useMcpServerInfo } from '@/lib/p13-queries';
import { relativeTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { ToneBadge } from '@/components/ui/badge';
import { Card } from '@/components/ui/card';
import { CopyButton } from '@/components/ui/copy-button';
import { Field, Select } from '@/components/ui/form';
import { CardSkeletonGrid } from '@/components/ui/skeleton';
import { ErrorState, Notice } from '@/components/ui/states';
import { KV, KVList } from './bits';

const SNIPPETS: Array<keyof Snippets> = ['claudeCode', 'codex', 'generic', 'token'];
const PLACEHOLDER_INFO = {
  endpointUrl: '<PPANEL_MCP_URL>',
  resource: '<PPANEL_MCP_URL>',
  issuer: '<PPANEL_PUBLIC_API_URL>/api/v1/oauth',
};

export function ConnectionsTab() {
  const { t } = useI18n();
  const now = useNow(15_000);
  const info = useMcpServerInfo();
  const clients = useMcpClients();
  const [clientId, setClientId] = useState('');
  // GET /mcp/server-info is web-requested: without it, say so and keep placeholder snippets
  const unpublished = isApiError(info.error) && info.error.status === 404;
  if (info.isError && !unpublished)
    return <ErrorState error={info.error} onRetry={() => void info.refetch()} />;
  if (!info.data && !unpublished) return <CardSkeletonGrid count={2} label={t('common.loading')} />;
  const d = info.data ?? null;
  const active = (clients.data ?? []).filter((c) => c.status === 'active');
  const client = active.find((c) => c.id === clientId) ?? null;
  const snippets = buildSnippets(d ?? PLACEHOLDER_INFO, client);
  const shown = SNIPPETS.filter(
    (k) => k !== 'token' || !client || client.grantTypes.includes('client_credentials'),
  );
  return (
    <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,420px),1fr))] items-start gap-4">
      {!d ? (
        <Notice tone="warn" glyph="▲" role="status" title={t('p13.conn.endpoint')}>
          <span data-testid="server-info-missing">{t('p13.conn.unpublished')}</span>
        </Notice>
      ) : (
        <Card className="flex flex-col gap-3 p-4" data-testid="mcp-endpoint">
          <div className="flex items-center gap-2">
            <h2 className="m-0 flex-1 text-[15px] font-semibold">{t('p13.conn.endpoint')}</h2>
            <ToneBadge
              tone={d.status === 'reachable' ? 'ok' : d.status === 'unreachable' ? 'crit' : 'off'}
            >
              {t(`p13.conn.status.${d.status}` as MessageKey)}
            </ToneBadge>
          </div>
          <KVList keyWidth={150}>
            <KV k={t('p13.conn.url')} mono>
              <span className="inline-flex flex-wrap items-center gap-1.5">
                {d.endpointUrl}
                <CopyButton
                  text={d.endpointUrl}
                  ariaLabel={t('p13.copyValue', { what: t('p13.conn.url') })}
                />
              </span>
            </KV>
            <KV k={t('p13.conn.transport')}>
              {d.transport === 'streamable_http' ? t('p13.conn.streamableHttp') : d.transport}
            </KV>
            <KV k={t('p13.conn.protocols')} mono>
              {d.protocolVersions.join(', ')}
            </KV>
            <KV k={t('p13.conn.auth')}>
              <ul className="m-0 list-none p-0">
                {d.authMethods.map((m) => (
                  <li key={m}>
                    {m === 'client_credentials' || m === 'authorization_code_pkce'
                      ? t(`p13.conn.auth.${m}` as MessageKey)
                      : m}
                  </li>
                ))}
              </ul>
            </KV>
            <KV k={t('p13.conn.issuer')} mono>
              {d.issuer}
            </KV>
            <KV k={t('p13.conn.resource')} mono>
              {d.resource}
            </KV>
            <KV k={t('p13.conn.lastVerified')}>{relativeTime(d.lastVerifiedAt, t, now)}</KV>
            <KV k={t('p13.conn.limits')}>
              {t('p13.conn.limitsValue', {
                rpm: d.limits.requestsPerMinute,
                mpm: d.limits.mutationsPerMinute,
                kib: d.limits.bodyLimitKiB,
              })}
            </KV>
          </KVList>
          <Notice tone="neutral" glyph="◆" role="note">
            {t('p13.gate')}
          </Notice>
        </Card>
      )}
      <Card className="flex flex-col gap-3 p-4" data-testid="mcp-snippets">
        <h2 className="m-0 text-[15px] font-semibold">{t('p13.conn.snippets')}</h2>
        <Notice tone="info" glyph="◆" role="note">
          {t('p13.conn.snippetsNote')}
        </Notice>
        <Field label={t('p13.conn.forClient')}>
          {(p) => (
            <Select {...p} value={clientId} onChange={(e) => setClientId(e.target.value)}>
              <option value="">{t('p13.conn.anyClient')}</option>
              {active.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        {shown.map((k) => (
          <section key={k} className="flex flex-col gap-1.5" data-testid="snippet" data-kind={k}>
            <div className="flex items-center gap-2">
              <h3 className="m-0 flex-1 text-[13px] font-semibold">
                {t(`p13.conn.snip.${k}` as MessageKey)}
              </h3>
              <CopyButton
                text={snippets[k]}
                ariaLabel={t('p13.conn.copySnippet', {
                  name: t(`p13.conn.snip.${k}` as MessageKey),
                })}
              />
            </div>
            <pre className="m-0 overflow-x-auto rounded-md bg-terminal p-3 font-mono text-[12px] whitespace-pre text-terminal-fg">
              {snippets[k]}
            </pre>
          </section>
        ))}
        <span className="text-[12px] text-fg-muted">{t('p13.conn.never')}</span>
      </Card>
    </div>
  );
}
