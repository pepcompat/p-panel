'use client';

import Link from 'next/link';
import { useState, type ReactNode } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import type { UpdateContainerAppInput } from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import type { Application } from '@/lib/api/p3-types';
import { containerAppsApi } from '@/lib/api/p4-endpoints';
import { toApiError, type ApiError } from '@/lib/api/errors';
import {
  buildContainerPatch,
  fieldOfPath,
  formFromApp,
  type ConfigField,
  type ContainerConfigForm,
} from '@/lib/container-config';
import { p3k } from '@/lib/p3-queries';
import { uuid } from '@/lib/utils';
import { useToast } from '@/components/providers/toast';
import { Card, DefList } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Field, Input } from '@/components/ui/form';
import { GatedButton } from '@/components/ui/gated-button';
import { ErrorState, Notice } from '@/components/ui/states';

type Rows<K extends 'domains' | 'env' | 'secretKeys' | 'volumes'> = ContainerConfigForm[K];

/**
 * Configuration of a managed container app (Settings tab): read-only summary and, when
 * `allowedActions` has `edit_container`, an edit form → PATCH /applications/:id/container
 * (If-Match). Changes apply on the next deployment and invalidate pending approvals.
 */
export function ContainerConfigCard({ app }: { app: Application }) {
  const { t } = useI18n();
  const [editing, setEditing] = useState(false);
  const c = app.container;
  if (!c) return null;
  return (
    <Card className="flex flex-col gap-3 p-4" data-testid="container-config">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="m-0 flex-1 text-[15px] font-semibold">{t('p14b.cfg.title')}</h2>
        {!editing && (
          <GatedButton
            size="sm"
            perm="apps.deploy"
            action="edit_container"
            allowedActions={app.allowedActions}
            onClick={() => setEditing(true)}
            data-testid="cfg-edit"
          >
            {t('p14b.cfg.edit')}
          </GatedButton>
        )}
      </div>
      {editing ? (
        <ConfigEditForm app={app} onDone={() => setEditing(false)} />
      ) : (
        <DefList
          keyWidth={170}
          rows={[
            [t('wiz.dom.domains'), app.domains.join(', ') || t('common.none'), { mono: true }],
            [t('wiz.cfg.port'), String(c.containerPort), { mono: true }],
            [
              t('wiz.cfg.health'),
              `GET ${c.healthcheck.path} → ${c.healthcheck.expectStatus.join('/')} · ${c.healthcheck.timeoutSec}s / ${c.healthcheck.startPeriodSec}s`,
              { mono: true },
            ],
            [
              t('wiz.cfg.resources'),
              `${c.resources.memoryMb} MiB · ${c.resources.cpus} vCPU`,
              { mono: true },
            ],
            [t('wiz.cfg.env'), Object.keys(c.env).join(', ') || t('common.none'), { mono: true }],
            [t('wiz.cfg.secrets'), c.secretKeys.join(', ') || t('common.none'), { mono: true }],
            [
              t('wiz.cfg.volumes'),
              c.volumes.map((v) => `${v.name}:${v.mountPath}`).join(', ') || t('common.none'),
              { mono: true },
            ],
            [
              t('wiz.dom.tls'),
              c.tls ? `${c.tls.certPath} · ${c.tls.keyPath}` : t('wiz.dom.tls.http'),
              { mono: !!c.tls },
            ],
          ]}
        />
      )}
    </Card>
  );
}

function Section({
  title,
  error,
  children,
}: {
  title: string;
  error?: string;
  children: ReactNode;
}) {
  return (
    <section className="flex flex-col gap-2">
      <h3 className="m-0 text-[14px] font-semibold">{title}</h3>
      {children}
      {error && (
        <span role="alert" className="text-[12px] text-crit" data-testid="cfg-error">
          {error}
        </span>
      )}
    </section>
  );
}

function ConfigEditForm({ app, onDone }: { app: Application; onDone: () => void }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const toast = useToast();
  const [f, setF] = useState<ContainerConfigForm>(() => formFromApp(app));
  const [errors, setErrors] = useState<Partial<Record<ConfigField, string>>>({});
  const [conflict, setConflict] = useState<'version' | 'executing' | null>(null);
  const [nothing, setNothing] = useState(false);
  const m = useMutation<Application, ApiError, { body: UpdateContainerAppInput; version: number }>({
    mutationFn: async ({ body, version }) => {
      try {
        return await containerAppsApi.update(app.id, body, version);
      } catch (e) {
        throw toApiError(e);
      }
    },
    onSuccess: (updated) => {
      qc.setQueryData(p3k.app(app.id), updated);
      void qc.invalidateQueries({ queryKey: p3k.app(app.id), exact: false });
      void qc.invalidateQueries({ queryKey: ['deployments'], exact: false });
      toast(t('p14b.cfg.saved'), 'ok');
      onDone();
    },
    onError: (e) => {
      if (e.status === 409 && e.code === 'VERSION_CONFLICT') {
        // reload the latest version first (the operator's edits stay in the form), then say so
        void qc
          .refetchQueries({ queryKey: p3k.app(app.id), exact: true })
          .finally(() => setConflict('version'));
      } else if (e.status === 409 && e.code === 'DEPLOYMENT_IN_PROGRESS') {
        setConflict('executing');
      }
      const fe: Partial<Record<ConfigField, string>> = {};
      for (const [path, msg] of Object.entries(e.fieldErrors)) {
        const k = fieldOfPath(path);
        if (k && !fe[k]) fe[k] = msg;
      }
      if (Object.keys(fe).length) setErrors(fe);
    },
  });
  const executingId = (m.error?.details as { deploymentId?: unknown } | null | undefined)
    ?.deploymentId;

  const submit = () => {
    setConflict(null);
    setNothing(false);
    const r = buildContainerPatch(app, f);
    if (!r.ok) {
      setErrors(
        Object.fromEntries(
          Object.entries(r.errors).map(([k, key]) => [k, t(key as MessageKey)]),
        ) as Partial<Record<ConfigField, string>>,
      );
      return;
    }
    setErrors({});
    if (!r.changed.length) {
      setNothing(true);
      return;
    }
    m.mutate({ body: r.body, version: app.version });
  };

  const rows = <K extends 'domains' | 'env' | 'secretKeys' | 'volumes'>(
    k: K,
    fn: (rows: Rows<K>) => Rows<K>,
  ) => setF((x) => ({ ...x, [k]: fn(x[k]) }));
  const num =
    (k: keyof ContainerConfigForm, re: RegExp) => (e: React.ChangeEvent<HTMLInputElement>) =>
      setF((x) => ({ ...x, [k]: e.target.value.replace(re, '') }));

  return (
    <form
      className="flex flex-col gap-5"
      data-testid="cfg-form"
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
    >
      <Notice tone="warn" glyph="▲" role="note">
        <span data-testid="cfg-notice">{t('p14b.cfg.notice')}</span>
      </Notice>

      <Section title={t('wiz.dom.domains')} error={errors.domains}>
        {f.domains.map((d, i) => (
          <div key={d.id} className="flex items-center gap-2" data-testid="cfg-domain-row">
            <Input
              aria-label={t('wiz.dom.hostname', { n: i + 1 })}
              value={d.value}
              onChange={(e) =>
                rows('domains', (r) =>
                  r.map((x) => (x.id === d.id ? { ...x, value: e.target.value } : x)),
                )
              }
              className="max-w-[420px] font-mono text-[13px]"
              data-testid="cfg-domain"
            />
            <Button
              size="sm"
              variant="ghost"
              aria-label={t('wiz.cfg.remove', { key: d.value || '…' })}
              onClick={() => rows('domains', (r) => r.filter((x) => x.id !== d.id))}
            >
              ✕
            </Button>
          </div>
        ))}
        <div>
          <Button
            size="sm"
            onClick={() => rows('domains', (r) => [...r, { id: uuid(), value: '' }])}
          >
            + {t('wiz.dom.add')}
          </Button>
        </div>
      </Section>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <Field label={t('wiz.cfg.port')} hint={t('wiz.cfg.portHint')} error={errors.containerPort}>
          {(p) => (
            <Input
              {...p}
              inputMode="numeric"
              value={f.containerPort}
              onChange={num('containerPort', /\D/g)}
              className="font-mono"
              data-testid="cfg-port"
            />
          )}
        </Field>
      </div>

      <Section title={t('wiz.cfg.health')} error={errors.healthcheck}>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Field label={t('wiz.cfg.hcPath')}>
            {(p) => (
              <Input
                {...p}
                value={f.hcPath}
                onChange={(e) => setF((x) => ({ ...x, hcPath: e.target.value.trim() }))}
                className="font-mono"
                data-testid="cfg-hc-path"
              />
            )}
          </Field>
          <Field label={t('wiz.cfg.hcStatus')}>
            {(p) => (
              <Input
                {...p}
                value={f.hcStatus}
                onChange={num('hcStatus', /[^\d,\s]/g)}
                className="font-mono"
              />
            )}
          </Field>
          <Field label={t('wiz.cfg.hcTimeout')}>
            {(p) => (
              <Input
                {...p}
                inputMode="numeric"
                value={f.hcTimeoutSec}
                onChange={num('hcTimeoutSec', /\D/g)}
                className="font-mono"
              />
            )}
          </Field>
          <Field label={t('wiz.cfg.hcStart')}>
            {(p) => (
              <Input
                {...p}
                inputMode="numeric"
                value={f.hcStartPeriodSec}
                onChange={num('hcStartPeriodSec', /\D/g)}
                className="font-mono"
              />
            )}
          </Field>
        </div>
      </Section>

      <Section title={t('wiz.cfg.resources')} error={errors.resources}>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Field label={t('wiz.cfg.memory')}>
            {(p) => (
              <Input
                {...p}
                inputMode="numeric"
                value={f.memoryMb}
                onChange={num('memoryMb', /\D/g)}
                className="font-mono"
                data-testid="cfg-memory"
              />
            )}
          </Field>
          <Field label={t('wiz.cfg.cpus')}>
            {(p) => (
              <Input
                {...p}
                inputMode="decimal"
                value={f.cpus}
                onChange={num('cpus', /[^\d.]/g)}
                className="font-mono"
              />
            )}
          </Field>
        </div>
      </Section>

      <Section title={t('wiz.cfg.env')} error={errors.env}>
        <p className="m-0 text-[12px] text-fg-muted">{t('wiz.cfg.envHint')}</p>
        {f.env.map((row) => (
          <div key={row.id} className="flex flex-wrap items-start gap-2" data-testid="cfg-env-row">
            <Input
              aria-label={t('wiz.cfg.envKey')}
              value={row.key}
              onChange={(e) =>
                rows('env', (r) =>
                  r.map((x) => (x.id === row.id ? { ...x, key: e.target.value.toUpperCase() } : x)),
                )
              }
              className="w-[220px] font-mono text-[13px]"
            />
            <Input
              aria-label={t('wiz.cfg.envValue', { key: row.key || '…' })}
              value={row.value}
              onChange={(e) =>
                rows('env', (r) =>
                  r.map((x) => (x.id === row.id ? { ...x, value: e.target.value } : x)),
                )
              }
              className="min-w-[200px] flex-1 font-mono text-[13px]"
            />
            <Button
              size="sm"
              variant="ghost"
              aria-label={t('wiz.cfg.remove', { key: row.key || '…' })}
              onClick={() => rows('env', (r) => r.filter((x) => x.id !== row.id))}
            >
              ✕
            </Button>
          </div>
        ))}
        <div>
          <Button
            size="sm"
            onClick={() => rows('env', (r) => [...r, { id: uuid(), key: '', value: '' }])}
          >
            + {t('wiz.cfg.addEnv')}
          </Button>
        </div>
      </Section>

      <Section title={t('wiz.cfg.secrets')} error={errors.secretKeys}>
        <p className="m-0 text-[12px] text-fg-muted">
          {t('p14b.cfg.secretsHint')}{' '}
          <Link href={`/applications/${app.id}/env`}>{t('wiz.cfg.toEnv')} →</Link>
        </p>
        {f.secretKeys.map((row) => (
          <div key={row.id} className="flex items-center gap-2" data-testid="cfg-secret-row">
            <Input
              aria-label={t('wiz.cfg.secretKey')}
              value={row.key}
              onChange={(e) =>
                rows('secretKeys', (r) =>
                  r.map((x) => (x.id === row.id ? { ...x, key: e.target.value.toUpperCase() } : x)),
                )
              }
              className="w-[260px] font-mono text-[13px]"
            />
            <Button
              size="sm"
              variant="ghost"
              aria-label={t('wiz.cfg.remove', { key: row.key || '…' })}
              onClick={() => rows('secretKeys', (r) => r.filter((x) => x.id !== row.id))}
            >
              ✕
            </Button>
          </div>
        ))}
        <div>
          <Button
            size="sm"
            onClick={() => rows('secretKeys', (r) => [...r, { id: uuid(), key: '' }])}
          >
            + {t('wiz.cfg.addSecret')}
          </Button>
        </div>
      </Section>

      <Section title={t('wiz.cfg.volumes')} error={errors.volumes}>
        <p className="m-0 text-[12px] text-fg-muted">{t('wiz.cfg.volHint')}</p>
        {f.volumes.map((v) => (
          <div
            key={v.id}
            className="flex flex-wrap items-center gap-2"
            data-testid="cfg-volume-row"
          >
            <Input
              aria-label={t('wiz.cfg.volName')}
              value={v.name}
              onChange={(e) =>
                rows('volumes', (r) =>
                  r.map((x) => (x.id === v.id ? { ...x, name: e.target.value } : x)),
                )
              }
              className="w-[200px] font-mono text-[13px]"
            />
            <span aria-hidden="true" className="text-fg-muted">
              →
            </span>
            <Input
              aria-label={t('wiz.cfg.volMount')}
              value={v.mountPath}
              onChange={(e) =>
                rows('volumes', (r) =>
                  r.map((x) => (x.id === v.id ? { ...x, mountPath: e.target.value } : x)),
                )
              }
              className="min-w-[200px] flex-1 font-mono text-[13px]"
            />
            <Button
              size="sm"
              variant="ghost"
              aria-label={t('wiz.cfg.remove', { key: v.name || '…' })}
              onClick={() => rows('volumes', (r) => r.filter((x) => x.id !== v.id))}
            >
              ✕
            </Button>
          </div>
        ))}
        <div>
          <Button
            size="sm"
            onClick={() => rows('volumes', (r) => [...r, { id: uuid(), name: '', mountPath: '' }])}
          >
            + {t('wiz.cfg.addVolume')}
          </Button>
        </div>
      </Section>

      <Section title={t('wiz.dom.tls')} error={errors.tls}>
        <label className="flex items-center gap-2 text-[13px]">
          <input
            type="checkbox"
            checked={f.tls.enabled}
            onChange={(e) => setF((x) => ({ ...x, tls: { ...x.tls, enabled: e.target.checked } }))}
            data-testid="cfg-tls"
          />
          {t('wiz.dom.tls.existing')}
        </label>
        {f.tls.enabled && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t('wiz.dom.tls.cert')}>
              {(p) => (
                <Input
                  {...p}
                  value={f.tls.certPath}
                  onChange={(e) =>
                    setF((x) => ({ ...x, tls: { ...x.tls, certPath: e.target.value } }))
                  }
                  className="font-mono text-[13px]"
                />
              )}
            </Field>
            <Field label={t('wiz.dom.tls.key')}>
              {(p) => (
                <Input
                  {...p}
                  value={f.tls.keyPath}
                  onChange={(e) =>
                    setF((x) => ({ ...x, tls: { ...x.tls, keyPath: e.target.value } }))
                  }
                  className="font-mono text-[13px]"
                />
              )}
            </Field>
          </div>
        )}
      </Section>

      {conflict === 'version' && (
        <Notice tone="crit" glyph="✕" role="alert">
          <span data-testid="cfg-conflict">{t('p14b.cfg.versionConflict')}</span>
        </Notice>
      )}
      {conflict === 'executing' && (
        <Notice tone="warn" glyph="◌" role="alert">
          <span data-testid="cfg-executing">{t('p14b.cfg.executing')}</span>
          {typeof executingId === 'string' && (
            <>
              {' '}
              <Link href={`/deployments/${executingId}`}>{t('life.view')} →</Link>
            </>
          )}
        </Notice>
      )}
      {nothing && (
        <Notice tone="neutral" role="status">
          <span data-testid="cfg-nothing">{t('p14b.cfg.nothing')}</span>
        </Notice>
      )}
      {m.error && !conflict && <ErrorState error={m.error} />}

      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" disabled={m.isPending} data-testid="cfg-save">
          {m.isPending ? t('common.saving') : t('p14b.cfg.save')}
        </Button>
        <Button onClick={onDone} disabled={m.isPending}>
          {t('common.cancel')}
        </Button>
      </div>
    </form>
  );
}
