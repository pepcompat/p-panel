'use client';

import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import type { MessageKey } from '@/i18n/en';
import { useI18n } from '@/i18n/provider';
import { mcpApi } from '@/lib/api/p13-endpoints';
import {
  AI_ENVIRONMENTS,
  POLICY_MODES,
  type AiEnvironment,
  type AiPolicyView,
  type McpClientView,
  type McpToolName,
  type PolicyMode,
} from '@/lib/api/p13-types';
import { toolsForScopes } from '@/lib/p13-gates';
import { useApplications } from '@/lib/p3-queries';
import { p13k, useAiPolicies, useMcpClients, useMcpTools } from '@/lib/p13-queries';
import { relativeTime } from '@/lib/time';
import { Button } from '@/components/ui/button';
import { Field, Select } from '@/components/ui/form';
import { Segmented } from '@/components/ui/segmented';
import { TableSkeleton } from '@/components/ui/skeleton';
import { ErrorState, Notice } from '@/components/ui/states';
import { ActionDialog } from '@/components/p3/action-dialog';
import { Table, Td, Th } from '@/components/preview/shared';
import { ClientStatusBadge, ModeBadge, RiskBadge } from './bits';

type Editing =
  | { kind: 'new'; client: McpClientView; env: AiEnvironment }
  | { kind: 'edit'; client: McpClientView; policy: AiPolicyView }
  | null;

export function PoliciesTab() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const clients = useMcpClients();
  const policies = useAiPolicies();
  const [editing, setEditing] = useState<Editing>(null);
  const [removing, setRemoving] = useState<AiPolicyView | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const rows = (clients.data ?? []).filter((c) => c.status !== 'revoked');
  const err = clients.error ?? policies.error;
  return (
    <div className="flex flex-col gap-3">
      <Notice tone="neutral" glyph="◆" role="note">
        {t('p13.pol.intro')}
      </Notice>
      {saved && (
        <Notice tone="ok" glyph="●" role="status">
          <span data-testid="policy-saved">{saved}</span>
        </Notice>
      )}
      {err ? <ErrorState error={err} onRetry={() => void policies.refetch()} /> : null}
      {clients.isPending || policies.isPending ? (
        <TableSkeleton label={t('common.loading')} />
      ) : (
        <Table
          minWidth={900}
          head={
            <>
              <Th>{t('p13.pol.client')}</Th>
              {AI_ENVIRONMENTS.map((e) => (
                <Th key={e}>{t(`env.${e}` as MessageKey)}</Th>
              ))}
            </>
          }
        >
          {rows.map((c) => (
            <tr key={c.id} data-testid="policy-row" data-client={c.id}>
              <Td className="align-top">
                <div className="flex flex-col gap-1">
                  <b className="font-medium">{c.name}</b>
                  <ClientStatusBadge status={c.status} />
                </div>
              </Td>
              {AI_ENVIRONMENTS.map((env) => {
                const ps = (policies.data ?? []).filter(
                  (p) => p.clientId === c.id && p.environment === env,
                );
                const allowed = c.environments.includes(env);
                return (
                  <Td key={env} className="align-top">
                    <div
                      className="flex flex-col gap-2"
                      data-testid="policy-cell"
                      data-env={env}
                      data-count={ps.length}
                    >
                      {!allowed ? (
                        <span className="text-[12px] text-fg-subtle">
                          {t('p13.pol.notAllowed')}
                        </span>
                      ) : ps.length === 0 ? (
                        <span className="text-[12px] text-fg-muted" data-testid="no-policy">
                          {t('p13.pol.none')}
                        </span>
                      ) : (
                        ps.map((p) => (
                          <div
                            key={p.id}
                            className="flex flex-col gap-1 rounded border border-line-subtle p-2"
                            data-testid="policy"
                            data-policy={p.id}
                          >
                            <div className="flex flex-wrap items-center gap-1.5">
                              <ModeBadge mode={p.mode} />
                              <span className="text-[12px]">
                                {p.applicationId
                                  ? (p.applicationName ?? p.applicationId)
                                  : t('p13.pol.allApps')}
                              </span>
                            </div>
                            <span className="font-mono text-[11.5px] break-all text-fg-muted">
                              {p.tools.length ? p.tools.join(', ') : t('p13.pol.noToolsSet')}
                            </span>
                            <Button
                              size="xs"
                              variant="chip"
                              className="self-start"
                              onClick={() => {
                                setSaved(null);
                                setEditing({ kind: 'edit', client: c, policy: p });
                              }}
                              aria-label={t('p13.pol.editLabel', {
                                client: c.name,
                                env: t(`env.${env}` as MessageKey),
                              })}
                              data-testid="policy-edit"
                            >
                              {t('p13.pol.edit')}
                            </Button>
                          </div>
                        ))
                      )}
                      {allowed && c.status === 'active' && (
                        <Button
                          size="xs"
                          variant="link"
                          className="self-start"
                          onClick={() => {
                            setSaved(null);
                            setEditing({ kind: 'new', client: c, env });
                          }}
                          aria-label={t('p13.pol.addLabel', {
                            client: c.name,
                            env: t(`env.${env}` as MessageKey),
                          })}
                          data-testid="policy-add"
                        >
                          + {t('p13.pol.add')}
                        </Button>
                      )}
                    </div>
                  </Td>
                );
              })}
            </tr>
          ))}
        </Table>
      )}
      {editing && (
        <PolicyEditor
          editing={editing}
          onClose={() => setEditing(null)}
          onDelete={(p) => {
            setEditing(null);
            setRemoving(p);
          }}
          onSaved={(p) => {
            setEditing(null);
            setSaved(t('p13.pol.savedMsg', { mode: t(`p13.mode.${p.mode}` as MessageKey) }));
            void qc.invalidateQueries({ queryKey: p13k.policies });
          }}
        />
      )}
      {removing && (
        <ActionDialog
          open
          onOpenChange={(o) => !o && setRemoving(null)}
          title={t('p13.pol.deleteTitle')}
          body={t('p13.pol.deleteBody')}
          confirmLabel={t('p13.pol.deleteConfirm')}
          danger
          needsStepUp
          onConfirm={async (token) => {
            await mcpApi.deletePolicy(removing.id, token!);
            setSaved(t('p13.pol.deleted'));
            void qc.invalidateQueries({ queryKey: p13k.policies });
          }}
        />
      )}
    </div>
  );
}

function PolicyEditor({
  editing,
  onClose,
  onSaved,
  onDelete,
}: {
  editing: NonNullable<Editing>;
  onClose: () => void;
  onSaved: (p: AiPolicyView) => void;
  onDelete: (p: AiPolicyView) => void;
}) {
  const { t } = useI18n();
  const tools = useMcpTools();
  const apps = useApplications();
  const env = editing.kind === 'new' ? editing.env : editing.policy.environment;
  const init = editing.kind === 'edit' ? editing.policy : null;
  const [mode, setMode] = useState<PolicyMode>(init?.mode ?? 'dry_run');
  const [sel, setSel] = useState<McpToolName[]>(init?.tools ?? []);
  const [appId, setAppId] = useState<string>(init?.applicationId ?? '');
  const reachable = toolsForScopes(tools.data ?? [], editing.client.scopes).filter(
    (x) => x.kind === 'mutation',
  );
  const appOptions = (apps.data?.items ?? []).filter((a) => a.environment === env);
  const envLabel = t(`env.${env}` as MessageKey);
  return (
    <ActionDialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={t('p13.pol.editTitle', { client: editing.client.name, env: envLabel })}
      body={t('p13.pol.saveBody')}
      confirmLabel={t('p13.pol.save')}
      needsStepUp
      onConfirm={async (token) => {
        const p =
          editing.kind === 'edit'
            ? await mcpApi.updatePolicy(editing.policy.id, { tools: sel, mode }, token!)
            : await mcpApi.createPolicy(
                {
                  clientId: editing.client.id,
                  environment: env,
                  applicationId: appId || null,
                  tools: sel,
                  mode,
                },
                token!,
              );
        onSaved(p);
      }}
    >
      <div className="flex flex-col gap-3" data-testid="policy-editor">
        {editing.kind === 'new' ? (
          <Field label={t('p13.pol.app')}>
            {(p) => (
              <Select {...p} value={appId} onChange={(e) => setAppId(e.target.value)}>
                <option value="">{t('p13.pol.allApps')}</option>
                {appOptions.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        ) : (
          <span className="text-[13px]">
            {t('p13.pol.app')}:{' '}
            <b>
              {init?.applicationId
                ? (init.applicationName ?? init.applicationId)
                : t('p13.pol.allApps')}
            </b>
          </span>
        )}
        <div className="flex flex-col gap-1">
          <span className="text-[12.5px] text-fg-3" id="policy-mode-label">
            {t('p13.pol.mode')}
          </span>
          <Segmented
            label={t('p13.pol.mode')}
            value={mode}
            onChange={setMode}
            options={POLICY_MODES.map((m) => ({
              value: m,
              label: t(`p13.mode.${m}` as MessageKey),
            }))}
          />
          <span className="text-[12px] text-fg-muted">
            {t(`p13.mode.desc.${mode}` as MessageKey)}
          </span>
        </div>
        <fieldset className="m-0 flex flex-col gap-1.5 border-0 p-0">
          <legend className="mb-1 text-[12.5px] text-fg-3">{t('p13.pol.toolsLegend')}</legend>
          {reachable.length === 0 && (
            <span className="text-[12.5px] text-fg-muted">{t('p13.pol.noTools')}</span>
          )}
          {reachable.map((x) => (
            <label key={x.name} className="flex items-center gap-2 text-[13px]">
              <input
                type="checkbox"
                checked={sel.includes(x.name as McpToolName)}
                onChange={(e) =>
                  setSel(
                    e.target.checked
                      ? [...sel, x.name as McpToolName]
                      : sel.filter((y) => y !== x.name),
                  )
                }
              />
              <code className="font-mono text-[12px]">{x.name}</code>
              <RiskBadge risk={x.risk} size="sm" />
            </label>
          ))}
        </fieldset>
        {env === 'production' && (
          <Notice tone="warn" glyph="▲" role="note">
            {t('p13.pol.prodNote')}
          </Notice>
        )}
        {init && (
          <div className="flex items-center gap-2 text-[12px] text-fg-muted">
            <span className="flex-1">
              {t('p13.pol.updated', {
                when: relativeTime(init.updatedAt, t),
                who: init.createdByLabel ?? init.createdBy,
              })}
            </span>
            <Button size="xs" variant="link" onClick={() => onDelete(init)}>
              {t('p13.pol.delete')}
            </Button>
          </div>
        )}
      </div>
    </ActionDialog>
  );
}
