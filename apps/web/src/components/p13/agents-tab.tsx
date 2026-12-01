'use client';

import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import type { MessageKey } from '@/i18n/en';
import { useI18n } from '@/i18n/provider';
import { mcpApi } from '@/lib/api/p13-endpoints';
import type { McpClientStatusResult, McpClientView } from '@/lib/api/p13-types';
import { clientActions, highestRisk, type ClientAction } from '@/lib/p13-gates';
import { p13k, useMcpClients } from '@/lib/p13-queries';
import { relativeTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Field, Input } from '@/components/ui/form';
import { CardSkeletonGrid } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { ActionDialog } from '@/components/p3/action-dialog';
import { ClientStatusBadge, Env, KV, KVList, RiskBadge, ScopeGroups } from './bits';
import { ClientWizard } from './client-wizard';
import { OneTimeSecretPanel, useOneTimeSecret } from './one-time-secret';

type Pending = { client: McpClientView; action: ClientAction } | null;

export function AgentsTab() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const q = useMcpClients();
  const now = useNow(30_000);
  const [creating, setCreating] = useState(false);
  const [pending, setPending] = useState<Pending>(null);
  const [typed, setTyped] = useState('');
  const [result, setResult] = useState<string | null>(null);
  const secret = useOneTimeSecret();

  const upsert = (c: McpClientView) => {
    // only the public client view goes into the cache — never the secret
    qc.setQueryData<McpClientView[]>(p13k.clients, (xs) =>
      xs ? [c, ...xs.filter((x) => x.id !== c.id)] : [c],
    );
    void qc.invalidateQueries({ queryKey: p13k.all });
    void qc.invalidateQueries({ queryKey: ['approvals'] });
  };

  const run = async (p: NonNullable<Pending>, token?: string) => {
    if (p.action === 'rotate') {
      const r = await mcpApi.rotateSecret(p.client.id, token!);
      upsert(r.client);
      secret.reveal({
        clientId: r.client.id,
        clientName: r.client.name,
        secret: r.clientSecret ?? null,
      });
      return;
    }
    const r: McpClientStatusResult = await mcpApi.setStatus(p.client.id, p.action, token);
    upsert(r.client);
    setResult(
      p.action === 'enable'
        ? t('p13.agents.enabled', { name: r.client.name })
        : [
            t('p13.agents.result', {
              name: r.client.name,
              jobs: r.cancelledDeployments?.length ?? 0,
            }),
            r.invalidatedApprovals !== undefined
              ? t('p13.agents.resultApprovals', { n: r.invalidatedApprovals })
              : '',
          ]
            .filter(Boolean)
            .join(' '),
    );
  };

  const clients = q.data ?? [];
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <p className="m-0 flex-1 text-[13px] text-fg-muted">{t('p13.agents.ownerNote')}</p>
        {!creating && (
          <Button variant="primary" onClick={() => setCreating(true)} data-testid="new-client">
            {t('p13.agents.new')}
          </Button>
        )}
      </div>
      {secret.revealed && <OneTimeSecretPanel revealed={secret.revealed} onDone={secret.clear} />}
      {result && (
        <Notice
          tone="info"
          glyph="◆"
          role="status"
          action={
            <Button size="sm" onClick={() => setResult(null)}>
              {t('common.close')}
            </Button>
          }
        >
          <span data-testid="client-action-result">{result}</span>
        </Notice>
      )}
      {creating && (
        <ClientWizard
          onCancel={() => setCreating(false)}
          onCreated={(c, s) => {
            setCreating(false);
            upsert(c);
            secret.reveal({ clientId: c.id, clientName: c.name, secret: s });
          }}
        />
      )}
      {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
      {q.isPending ? (
        <CardSkeletonGrid count={3} label={t('common.loading')} />
      ) : clients.length === 0 ? (
        <EmptyState title={t('p13.agents.empty')} body={t('p13.agents.emptyBody')} />
      ) : (
        <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,360px),1fr))] items-start gap-3">
          {clients.map((c) => (
            <Card
              as="article"
              key={c.id}
              className="flex flex-col gap-3 p-4"
              data-testid="client-card"
              data-client={c.id}
              data-status={c.status}
              aria-label={c.name}
            >
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="m-0 flex-1 text-[15px] font-semibold">{c.name}</h3>
                <ClientStatusBadge status={c.status} />
              </div>
              <KVList keyWidth={120}>
                <KV k={t('p13.agents.kind')}>{t(`p13.kind.${c.kind}` as MessageKey)}</KV>
                <KV k={t('p13.agents.owner')}>{c.ownerLabel ?? c.ownerUserId}</KV>
                <KV k={t('p13.agents.signIn')}>
                  {c.grantTypes.map((g) => t(`p13.grant.${g}` as MessageKey)).join(' · ')}
                </KV>
                <KV k={t('p13.agents.environments')}>
                  <span className="flex flex-wrap gap-1">
                    {c.environments.map((e) => (
                      <Env key={e} env={e} />
                    ))}
                  </span>
                </KV>
                <KV k={t('p13.agents.groups')}>
                  {c.serverGroupNames?.length
                    ? c.serverGroupNames.join(', ')
                    : c.serverGroupIds.length
                      ? c.serverGroupIds.join(', ')
                      : t('p13.agents.groupsAll')}
                </KV>
                <KV k={t('p13.agents.risk')}>
                  <RiskBadge risk={highestRisk(c.scopes)} />
                </KV>
                <KV k={t('p13.agents.secret')}>
                  {c.grantTypes.includes('client_credentials')
                    ? !c.hasSecret
                      ? t('p13.agents.secretGone')
                      : c.secretRotatedAt
                        ? t('p13.agents.secretSet', {
                            when: relativeTime(c.secretRotatedAt, t, now),
                          })
                        : t('p13.agents.secretSetPlain')
                    : t('p13.agents.secretNone')}
                </KV>
                <KV k={t('p13.agents.lastActivity')}>{relativeTime(c.lastUsedAt, t, now)}</KV>
                {c.status === 'revoked' && c.revokedAt && (
                  <KV k={t('p13.status.revoked')}>{relativeTime(c.revokedAt, t, now)}</KV>
                )}
                {c.status === 'disabled' && c.disabledAt && (
                  <KV k={t('p13.status.disabled')}>{relativeTime(c.disabledAt, t, now)}</KV>
                )}
              </KVList>
              <details>
                <summary className="cursor-pointer text-[12.5px] text-link">
                  {t('p13.agents.scopes', { n: c.scopes.length })}
                </summary>
                <div className="mt-2">
                  <ScopeGroups scopes={c.scopes} />
                </div>
              </details>
              {clientActions(c).length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {clientActions(c).map((a) => (
                    <Button
                      key={a}
                      size="sm"
                      variant={a === 'revoke' ? 'danger' : 'secondary'}
                      onClick={() => {
                        setTyped('');
                        setPending({ client: c, action: a });
                      }}
                      data-testid={`client-${a}`}
                    >
                      {t(`p13.agents.action.${a}` as MessageKey)}
                    </Button>
                  ))}
                </div>
              )}
            </Card>
          ))}
        </div>
      )}
      {pending && (
        <ActionDialog
          open
          onOpenChange={(o) => !o && setPending(null)}
          title={t(`p13.agents.${pending.action}Title` as MessageKey, {
            name: pending.client.name,
          })}
          body={t(`p13.agents.${pending.action}Body` as MessageKey)}
          confirmLabel={t(`p13.agents.confirm.${pending.action}` as MessageKey)}
          danger={pending.action === 'revoke' || pending.action === 'disable'}
          needsStepUp={pending.action !== 'enable'}
          confirmDisabled={pending.action === 'revoke' && typed !== pending.client.name}
          onConfirm={(token) => run(pending, token)}
        >
          {pending.action === 'revoke' && (
            <Field label={t('p13.agents.revokeConfirm', { name: pending.client.name })}>
              {(p) => (
                <Input
                  {...p}
                  value={typed}
                  autoComplete="off"
                  onChange={(e) => setTyped(e.target.value)}
                />
              )}
            </Field>
          )}
        </ActionDialog>
      )}
    </div>
  );
}
