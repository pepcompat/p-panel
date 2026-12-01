'use client';

import { useId, useState } from 'react';
import type { MessageKey } from '@/i18n/en';
import { useI18n } from '@/i18n/provider';
import { useAuth } from '@/lib/auth/auth-provider';
import { mcpApi } from '@/lib/api/p13-endpoints';
import {
  AI_ENVIRONMENTS,
  MCP_CLIENT_KINDS,
  MCP_GRANT_TYPES,
  type McpClientInput,
  type McpClientView,
} from '@/lib/api/p13-types';
import {
  SCOPE_GROUPS,
  SCOPE_INFO,
  scopeLabelKey,
  validateClientInput,
  type ClientInputError,
} from '@/lib/p13-gates';
import { useGroups } from '@/lib/p9-queries';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Field, Input, Select } from '@/components/ui/form';
import { Notice } from '@/components/ui/states';
import { ActionDialog } from '@/components/p3/action-dialog';
import { Env, KV, KVList, RiskBadge, ScopeGroups } from './bits';

const STEPS = ['identity', 'scopes', 'reach', 'review'] as const;
type Step = (typeof STEPS)[number];
const STEP_ERRORS: Record<Step, ClientInputError[]> = {
  identity: ['name', 'grantTypes', 'redirectUris', 'redirectUriInvalid'],
  scopes: ['scopes'],
  reach: ['environments', 'prodScopeNeedsProd', 'uatScopeNeedsUat'],
  review: [],
};

const EMPTY: McpClientInput = {
  name: '',
  kind: 'claude_code',
  grantTypes: ['client_credentials'],
  redirectUris: [],
  scopes: ['fleet:read'],
  environments: ['uat'],
  serverGroupIds: [],
};

function toggle<T>(xs: readonly T[], x: T, on: boolean): T[] {
  return on ? [...new Set([...xs, x])] : xs.filter((y) => y !== x);
}

function Check({
  checked,
  onChange,
  children,
  testId,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  children: React.ReactNode;
  testId?: string;
}) {
  return (
    <label className="flex cursor-pointer items-start gap-2 text-[13px]" data-testid={testId}>
      <input
        type="checkbox"
        className="mt-[3px]"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span className="min-w-0 flex-1">{children}</span>
    </label>
  );
}

/** Create-client wizard: identity → scopes → environments/groups → review (+ step-up). */
export function ClientWizard({
  onCancel,
  onCreated,
}: {
  onCancel: () => void;
  onCreated: (client: McpClientView, secret: string | null) => void;
}) {
  const { t } = useI18n();
  const { me } = useAuth();
  const groups = useGroups();
  const headingId = useId();
  const [step, setStep] = useState<Step>('identity');
  const [v, setV] = useState<McpClientInput>(EMPTY);
  const [redirectText, setRedirectText] = useState('');
  const [tried, setTried] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const input: McpClientInput = {
    ...v,
    name: v.name.trim(),
    redirectUris: v.grantTypes.includes('authorization_code')
      ? redirectText
          .split('\n')
          .map((x) => x.trim())
          .filter(Boolean)
      : [],
  };
  const errors = validateClientInput(input);
  const stepErrors = errors.filter((e) => STEP_ERRORS[step].includes(e));
  const idx = STEPS.indexOf(step);
  const errText = (e: ClientInputError) => t(`p13.wiz.err.${e}` as MessageKey);
  const fieldErr = (...es: ClientInputError[]) => {
    const e = tried ? stepErrors.find((x) => es.includes(x)) : undefined;
    return e ? errText(e) : undefined;
  };

  const next = () => {
    setTried(true);
    if (stepErrors.length) return;
    setTried(false);
    setStep(STEPS[idx + 1]!);
  };

  return (
    <Card
      className="flex flex-col gap-4 p-4"
      aria-labelledby={headingId}
      data-testid="client-wizard"
    >
      <div className="flex flex-wrap items-center gap-3">
        <h2 id={headingId} className="m-0 flex-1 text-[16px] font-semibold">
          {t('p13.wiz.title')}
        </h2>
        <ol
          className="m-0 flex list-none flex-wrap gap-1 p-0 text-[12px]"
          aria-label={t('p13.wiz.steps')}
        >
          {STEPS.map((s, i) => (
            <li
              key={s}
              aria-current={s === step ? 'step' : undefined}
              className={
                s === step
                  ? 'rounded bg-info-bg px-2 py-0.5 font-medium text-info'
                  : 'rounded px-2 py-0.5 text-fg-muted'
              }
            >
              {i + 1}. {t(`p13.wiz.step.${s}` as MessageKey)}
            </li>
          ))}
        </ol>
      </div>

      {step === 'identity' && (
        <div className="grid gap-3 md:grid-cols-2">
          <Field label={t('p13.wiz.name')} error={fieldErr('name')}>
            {(p) => (
              <Input
                {...p}
                value={v.name}
                maxLength={64}
                placeholder={t('p13.wiz.namePh')}
                onChange={(e) => setV({ ...v, name: e.target.value })}
              />
            )}
          </Field>
          <Field label={t('p13.wiz.kind')}>
            {(p) => (
              <Select
                {...p}
                value={v.kind}
                onChange={(e) => setV({ ...v, kind: e.target.value as McpClientInput['kind'] })}
              >
                {MCP_CLIENT_KINDS.map((k) => (
                  <option key={k} value={k}>
                    {t(`p13.kind.${k}` as MessageKey)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <fieldset className="m-0 flex flex-col gap-2 border-0 p-0 md:col-span-2">
            <legend className="mb-1 text-[12.5px] text-fg-3">{t('p13.wiz.grants')}</legend>
            {MCP_GRANT_TYPES.map((g) => (
              <Check
                key={g}
                checked={v.grantTypes.includes(g)}
                onChange={(on) => setV({ ...v, grantTypes: toggle(v.grantTypes, g, on) })}
                testId={`grant-${g}`}
              >
                <b className="font-medium">{t(`p13.grant.${g}` as MessageKey)}</b>
                <span className="block text-[12px] text-fg-muted">
                  {t(`p13.grant.desc.${g}` as MessageKey)}
                </span>
              </Check>
            ))}
            {fieldErr('grantTypes') && (
              <span role="alert" className="text-[12px] text-crit">
                {fieldErr('grantTypes')}
              </span>
            )}
          </fieldset>
          {v.grantTypes.includes('authorization_code') && (
            <Field
              className="md:col-span-2"
              label={t('p13.wiz.redirect')}
              hint={t('p13.wiz.redirectHint')}
              error={fieldErr('redirectUris', 'redirectUriInvalid')}
            >
              {(p) => (
                <textarea
                  {...p}
                  rows={2}
                  value={redirectText}
                  placeholder="http://127.0.0.1:1455/callback"
                  onChange={(e) => setRedirectText(e.target.value)}
                  className="w-full rounded-md border border-line-strong bg-surface px-2.5 py-2 font-mono text-[13px]"
                />
              )}
            </Field>
          )}
        </div>
      )}

      {step === 'scopes' && (
        <fieldset className="m-0 flex flex-col gap-3 border-0 p-0">
          <legend className="mb-1 text-[13px] text-fg-2">{t('p13.wiz.scopesHint')}</legend>
          {SCOPE_GROUPS.map((g) => (
            <div key={g} className="flex flex-col gap-1.5">
              <span className="text-[11.5px] font-semibold tracking-wide text-fg-muted uppercase">
                {t(`p13.scopeGroup.${g}` as MessageKey)}
              </span>
              {Object.entries(SCOPE_INFO)
                .filter(([, i]) => i.group === g)
                .map(([s, i]) => (
                  <Check
                    key={s}
                    checked={v.scopes.includes(s as never)}
                    onChange={(on) => setV({ ...v, scopes: toggle(v.scopes, s as never, on) })}
                    testId={`scope-option-${s}`}
                  >
                    <span className="flex flex-wrap items-center gap-2">
                      <code className="font-mono text-[12px]">{s}</code>
                      <RiskBadge risk={i.risk} size="sm" />
                    </span>
                    <span className="block text-[12px] text-fg-muted">{t(scopeLabelKey(s))}</span>
                  </Check>
                ))}
            </div>
          ))}
          {fieldErr('scopes') && (
            <span role="alert" className="text-[12px] text-crit">
              {fieldErr('scopes')}
            </span>
          )}
          {v.scopes.includes('deploy:production:request') && (
            <Notice tone="warn" glyph="▲" role="note">
              {t('p13.wiz.prodWarning')}
            </Notice>
          )}
          <Notice tone="neutral" role="note">
            {t('p13.wiz.noScopeFor')}
          </Notice>
        </fieldset>
      )}

      {step === 'reach' && (
        <div className="grid gap-4 md:grid-cols-2">
          <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
            <legend className="mb-1 text-[12.5px] text-fg-3">{t('p13.wiz.envs')}</legend>
            {AI_ENVIRONMENTS.map((e) => (
              <Check
                key={e}
                checked={v.environments.includes(e)}
                onChange={(on) => setV({ ...v, environments: toggle(v.environments, e, on) })}
                testId={`env-option-${e}`}
              >
                {t(`env.${e}` as MessageKey)}
              </Check>
            ))}
            {fieldErr('environments', 'prodScopeNeedsProd', 'uatScopeNeedsUat') && (
              <span role="alert" className="text-[12px] text-crit">
                {fieldErr('environments', 'prodScopeNeedsProd', 'uatScopeNeedsUat')}
              </span>
            )}
          </fieldset>
          <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
            <legend className="mb-1 text-[12.5px] text-fg-3">{t('p13.wiz.groups')}</legend>
            <span className="text-[12px] text-fg-muted">{t('p13.wiz.groupsHint')}</span>
            {(groups.data ?? [])
              .filter((g) => !g.environment || v.environments.includes(g.environment))
              .map((g) => (
                <Check
                  key={g.id}
                  checked={v.serverGroupIds.includes(g.id)}
                  onChange={(on) =>
                    setV({ ...v, serverGroupIds: toggle(v.serverGroupIds, g.id, on) })
                  }
                >
                  {g.name}
                </Check>
              ))}
          </fieldset>
        </div>
      )}

      {step === 'review' && (
        <div className="flex flex-col gap-3" data-testid="wizard-review">
          <KVList>
            <KV k={t('p13.wiz.name')}>{input.name}</KV>
            <KV k={t('p13.wiz.kind')}>{t(`p13.kind.${input.kind}` as MessageKey)}</KV>
            <KV k={t('p13.agents.owner')}>
              {t('p13.wiz.ownerYou', { name: me?.user.displayName ?? '' })}
            </KV>
            <KV k={t('p13.wiz.grants')}>
              {input.grantTypes.map((g) => t(`p13.grant.${g}` as MessageKey)).join(' · ')}
            </KV>
            {input.redirectUris.length > 0 && (
              <KV k={t('p13.wiz.redirect')} mono>
                {input.redirectUris.join(', ')}
              </KV>
            )}
            <KV k={t('p13.agents.environments')}>
              <span className="flex flex-wrap gap-1">
                {input.environments.map((e) => (
                  <Env key={e} env={e} />
                ))}
              </span>
            </KV>
            <KV k={t('p13.agents.groups')}>
              {input.serverGroupIds.length
                ? (groups.data ?? [])
                    .filter((g) => input.serverGroupIds.includes(g.id))
                    .map((g) => g.name)
                    .join(', ')
                : t('p13.agents.groupsAll')}
            </KV>
          </KVList>
          <ScopeGroups scopes={input.scopes} />
          <Notice tone="neutral" role="note">
            {t('p13.agents.ownerNote')}
          </Notice>
        </div>
      )}

      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={onCancel}>{t('common.cancel')}</Button>
        {idx > 0 && <Button onClick={() => setStep(STEPS[idx - 1]!)}>{t('p13.wiz.back')}</Button>}
        {step !== 'review' ? (
          <Button variant="primary" onClick={next} data-testid="wizard-next">
            {t('p13.wiz.next')}
          </Button>
        ) : (
          <Button
            variant="primary"
            disabled={errors.length > 0}
            onClick={() => setConfirm(true)}
            data-testid="wizard-create"
          >
            {t('p13.wiz.create')}
          </Button>
        )}
      </div>

      <ActionDialog
        open={confirm}
        onOpenChange={setConfirm}
        title={t('p13.wiz.createTitle', { name: input.name })}
        body={t('p13.wiz.createBody')}
        confirmLabel={t('p13.wiz.createConfirm')}
        needsStepUp
        onConfirm={async (token) => {
          // the secret goes straight to the caller's local state; nothing is returned to the
          // mutation (so it never sits in the TanStack mutation cache)
          const r = await mcpApi.createClient(input, token!);
          onCreated(r.client, r.clientSecret ?? null);
        }}
      />
    </Card>
  );
}
