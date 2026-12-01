'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import type { Environment, Server } from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import { databasesApi } from '@/lib/api/p12-endpoints';
import type {
  DatabaseOperationAccepted,
  DbInstance,
  ManagedDatabaseView,
} from '@/lib/api/p12-types';
import { ENV_KEY_RE, defaultEnvKey, validateDbName } from '@/lib/p12-gates';
import { p12k, useFleetDatabases, useServerDatabases, useServerRuntimes } from '@/lib/p12-queries';
import { useRepositories } from '@/lib/p6-queries';
import { useServers } from '@/lib/queries';
import { useAuth } from '@/lib/auth/auth-provider';
import { envBadgeKey } from '@/lib/servers';
import { formatDateTime } from '@/lib/time';
import { ActionDialog } from '@/components/p3/action-dialog';
import { EnvBadge, ToneBadge } from '@/components/ui/badge';
import { Card, DefList, Page, PageHeader } from '@/components/ui/card';
import { Field, Input, Select } from '@/components/ui/form';
import { GatedButton } from '@/components/ui/gated-button';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { Tip } from '@/components/ui/tooltip';
import { SectionTitle } from './bits';

type DbDialog =
  { kind: 'rotate' | 'drop' | 'backup' | 'approve'; db: ManagedDatabaseView } | { kind: 'create' };

const SCHEDULES = [
  { key: 'daily', cron: '0 2 * * *' },
  { key: 'sixHourly', cron: '0 */6 * * *' },
  { key: 'weekly', cron: '0 3 * * 0' },
] as const;

const DB_STATUS_TONE = {
  creating: 'info',
  ready: 'ok',
  failed: 'crit',
  dropping: 'info',
  dropped: 'off',
} as const;

type InstanceProps = { inst: DbInstance; env: Environment | null };

function CreateDbDialog({
  open,
  onOpenChange,
  inst,
  env,
  onResult,
}: InstanceProps & {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onResult: (r: DatabaseOperationAccepted) => void;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const apps = useServerRuntimes(inst.serverId).data?.hostWideImpact ?? [];
  const [name, setName] = useState('');
  const [appId, setAppId] = useState('');
  const [envKey, setEnvKey] = useState('');
  const prod = env === 'production';
  const trimmed = name.trim();
  const errKey = validateDbName(
    trimmed,
    inst.managedDatabases.map((d) => d.name),
  );
  const key = envKey || (trimmed && !errKey ? defaultEnvKey(trimmed) : '');
  const keyOk = !appId || ENV_KEY_RE.test(key);
  const reset = () => {
    setName('');
    setAppId('');
    setEnvKey('');
  };
  return (
    <ActionDialog
      open={open}
      onOpenChange={(o) => {
        if (!o) reset();
        onOpenChange(o);
      }}
      title={t('p12.db.createTitle', { server: inst.serverName ?? inst.serverId })}
      body={t('p12.db.createBody')}
      confirmLabel={t('p12.db.create')}
      needsStepUp={prod}
      confirmDisabled={!!errKey || !keyOk}
      onConfirm={async (token) => {
        const r = await databasesApi.create(
          inst.id,
          { name: trimmed, ...(appId ? { applicationId: appId, envKey: key } : {}) },
          token,
        );
        onResult(r);
        reset();
        await qc.invalidateQueries({ queryKey: p12k.databases(inst.serverId) });
      }}
    >
      <Field
        label={t('p12.db.name')}
        hint={t('p12.db.nameHint')}
        error={trimmed && errKey ? t(`p12.db.nameErr.${errKey}` as MessageKey) : undefined}
      >
        {(p) => (
          <Input
            {...p}
            className="font-mono"
            autoComplete="off"
            spellCheck={false}
            maxLength={63}
            value={name}
            onChange={(e) => setName(e.target.value)}
            data-testid="db-name"
          />
        )}
      </Field>
      <div
        className="flex flex-col gap-1 rounded-md border border-line bg-chip-2 px-3 py-2 text-[12.5px]"
        data-testid="db-credential-note"
      >
        <b>{t('p12.db.passwordTitle')}</b>
        <span className="text-fg-2">{t('p12.db.passwordBody')}</span>
      </div>
      <Field label={t('p12.db.bindApp')} hint={t('p12.db.bindAppHint')}>
        {(p) => (
          <Select {...p} value={appId} onChange={(e) => setAppId(e.target.value)}>
            <option value="">{t('p12.db.bindAppNone')}</option>
            {apps.map((a) => (
              <option key={a.applicationId} value={a.applicationId}>
                {a.name}
              </option>
            ))}
          </Select>
        )}
      </Field>
      {appId && (
        <Field
          label={t('p12.db.envKey')}
          hint={t('p12.db.envKeyHint')}
          error={keyOk ? undefined : t('p12.db.envKeyErr')}
        >
          {(p) => (
            <Input
              {...p}
              className="font-mono"
              autoComplete="off"
              spellCheck={false}
              maxLength={64}
              value={key}
              onChange={(e) => setEnvKey(e.target.value.toUpperCase())}
            />
          )}
        </Field>
      )}
      <p className="m-0 text-[12px] text-fg-muted" data-testid="db-reference-note">
        {appId
          ? t('p12.db.referenceBound', { env: key || '…' })
          : t('p12.db.referenceUnbound', { role: trimmed && !errKey ? trimmed : '<name>' })}
      </p>
      {prod && (
        <Notice tone="warn" glyph="▲" role="note">
          {t('p12.db.prodApproval')}
        </Notice>
      )}
    </ActionDialog>
  );
}

function BackupPolicyDialog({
  open,
  onOpenChange,
  db,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  db: ManagedDatabaseView;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const repos = useRepositories();
  const [repo, setRepo] = useState('');
  const [sched, setSched] = useState<(typeof SCHEDULES)[number]['key']>('daily');
  const [keep, setKeep] = useState({ keepDaily: '7', keepWeekly: '4', keepMonthly: '6' });
  const repoId = repo || repos.data?.[0]?.id || '';
  const keepOk = Object.values(keep).every((v) => /^\d{1,3}$/.test(v) && Number(v) <= 365);
  return (
    <ActionDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t('p12.db.backupTitle', { name: db.name })}
      body={t('p12.db.backupBody')}
      confirmLabel={t('p12.db.backupCreate')}
      needsStepUp={false}
      confirmDisabled={!repoId || !keepOk}
      onConfirm={async () => {
        await databasesApi.backupPolicy(db.id, {
          repositoryId: repoId,
          schedule: { cron: SCHEDULES.find((x) => x.key === sched)!.cron, timezone: 'UTC' },
          retention: {
            keepDaily: Number(keep.keepDaily),
            keepWeekly: Number(keep.keepWeekly),
            keepMonthly: Number(keep.keepMonthly),
          },
        });
        await qc.invalidateQueries({ queryKey: p12k.databases(db.serverId) });
      }}
    >
      <Field label={t('p12.db.repository')}>
        {(p) => (
          <Select {...p} value={repoId} onChange={(e) => setRepo(e.target.value)}>
            {(repos.data ?? []).map((r) => (
              <option key={r.id} value={r.id}>
                {r.name}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <Field label={t('p12.db.schedule')}>
        {(p) => (
          <Select {...p} value={sched} onChange={(e) => setSched(e.target.value as typeof sched)}>
            {SCHEDULES.map((x) => (
              <option key={x.key} value={x.key}>
                {t('p14.cronUtc', {
                  label: t(`p12.db.schedule.${x.key}` as MessageKey),
                  cron: x.cron,
                })}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <div className="grid grid-cols-3 gap-2">
        {(Object.keys(keep) as Array<keyof typeof keep>).map((k) => (
          <Field key={k} label={t(`p12.db.${k}` as MessageKey)}>
            {(p) => (
              <Input
                {...p}
                type="number"
                min={0}
                max={365}
                value={keep[k]}
                onChange={(e) => setKeep((x) => ({ ...x, [k]: e.target.value }))}
              />
            )}
          </Field>
        ))}
      </div>
      <p className="m-0 text-[12px] text-fg-muted">{t('p12.db.restoreNote')}</p>
    </ActionDialog>
  );
}

function DropDialog({
  open,
  onOpenChange,
  db,
  inst,
  env,
  onResult,
}: InstanceProps & {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  db: ManagedDatabaseView;
  onResult: (r: DatabaseOperationAccepted) => void;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [confirm, setConfirm] = useState('');
  const prod = env === 'production';
  return (
    <ActionDialog
      open={open}
      onOpenChange={(o) => {
        if (!o) setConfirm('');
        onOpenChange(o);
      }}
      danger
      title={t('p12.db.dropTitle', { name: db.name })}
      body={t('p12.db.dropBody', { server: inst.serverName ?? inst.serverId })}
      confirmLabel={t('p12.db.drop')}
      needsStepUp={prod}
      confirmDisabled={confirm !== db.name}
      onConfirm={async (token) => {
        const r = await databasesApi.drop(db.id, confirm, token);
        onResult(r);
        await qc.invalidateQueries({ queryKey: p12k.databases(inst.serverId) });
      }}
    >
      <Notice
        tone={db.backupPolicyId ? 'info' : 'crit'}
        glyph={db.backupPolicyId ? '◆' : '✕'}
        role="note"
      >
        {db.backupPolicyId ? t('p12.db.dropHasBackup') : t('p12.db.dropNoBackup')}
      </Notice>
      <Field label={t('p12.db.dropConfirm', { name: db.name })}>
        {(p) => (
          <Input
            {...p}
            className="font-mono"
            autoComplete="off"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            data-testid="drop-confirm"
          />
        )}
      </Field>
      {prod && (
        <Notice tone="warn" glyph="▲" role="note">
          {t('p12.db.prodApproval')}
        </Notice>
      )}
    </ActionDialog>
  );
}

function PendingOp({ db, onApprove }: { db: ManagedDatabaseView; onApprove: () => void }) {
  const { t } = useI18n();
  const { me } = useAuth();
  const op = db.pendingOperation;
  if (!op) return null;
  const waiting = op.status === 'awaiting_approval';
  const self = waiting && op.createdBy === me?.user.id;
  return (
    <span
      className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[12px]"
      data-testid="db-pending"
    >
      <span className={waiting ? 'text-warn' : 'text-info'}>
        {waiting ? '▲' : '◌'} {t(`p12.db.op.${op.kind}` as MessageKey)} ·{' '}
        {t(`p12.db.opStatus.${op.status}` as MessageKey)}
      </span>
      {waiting &&
        (self ? (
          <Tip content={t('p12.approve.selfNote')}>
            <span tabIndex={0} className="text-fg-muted" data-testid="db-self-approval">
              {t('p12.db.selfApproval')}
            </span>
          </Tip>
        ) : op.allowedActions.includes('approve') ? (
          <GatedButton size="xs" variant="primary" perm="approvals.decide" onClick={onApprove}>
            {t('p12.approve.approve')}
          </GatedButton>
        ) : null)}
    </span>
  );
}

export function InstanceCard({ inst, env }: InstanceProps) {
  const { t, locale } = useI18n();
  const qc = useQueryClient();
  const [dialog, setDialog] = useState<DbDialog | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const close = (o: boolean) => !o && setDialog(null);
  const onResult = (r: DatabaseOperationAccepted) =>
    setNotice(
      r.operation.status === 'awaiting_approval'
        ? t('p12.db.pendingApproval', { kind: t(`p12.db.op.${r.operation.kind}` as MessageKey) })
        : null,
    );
  const prod = env === 'production';
  const active = inst.status === 'active';
  return (
    <Card
      className="flex flex-col gap-3 p-4"
      data-testid="db-instance"
      data-server={inst.serverName ?? undefined}
      aria-labelledby={`dbi-${inst.id}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <h2 id={`dbi-${inst.id}`} className="m-0 text-[15px] font-semibold">
          PostgreSQL {inst.version}
        </h2>
        <Link href={`/servers/${inst.serverId}/databases`} className="font-mono text-[13px]">
          {inst.serverName ?? inst.serverId}
        </Link>
        {env && (
          <EnvBadge env={env} label={t(envBadgeKey(env))} className="px-1.5 py-0 text-[10.5px]" />
        )}
        <ToneBadge tone={active ? 'ok' : 'crit'} size="sm">
          {t(`p12.db.instance.${inst.status}` as MessageKey)}
        </ToneBadge>
        <span className="ml-auto">
          <GatedButton
            size="sm"
            perm="db.manage"
            variant="primary"
            disabled={!active}
            onClick={() => setDialog({ kind: 'create' })}
            data-testid="db-create"
          >
            {t('p12.db.createBtn')}
          </GatedButton>
        </span>
      </div>
      <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
        <DefList
          keyWidth={120}
          rows={[
            [t('p12.db.port'), `${inst.port}/tcp`, { mono: true }],
            [
              t('p12.db.bindLabel'),
              <ToneBadge key="b" tone="ok" size="sm" glyph="●">
                <span data-testid="db-bind" data-bind={inst.bind}>
                  {t(`p12.db.bind.${inst.bind}` as MessageKey)}
                </span>
              </ToneBadge>,
            ],
            [t('p12.db.listen'), inst.listenAddress, { mono: true }],
            [
              t('p12.db.plugin'),
              <Link key="p" href="/plugins/postgresql">
                postgresql
              </Link>,
            ],
          ]}
        />
        <Notice tone="ok" glyph="●" role="note">
          <span data-testid="db-private-note">
            {t('p12.db.privateNote', { bind: t(`p12.db.bind.${inst.bind}` as MessageKey) })}
          </span>
        </Notice>
      </div>
      {notice && (
        <Notice tone="warn" glyph="▲" role="status">
          <span data-testid="db-notice">{notice}</span>
        </Notice>
      )}
      <div className="overflow-x-auto">
        <table
          className="w-full min-w-[860px] border-collapse text-[13px]"
          aria-label={t('p12.db.databases')}
        >
          <thead>
            <tr className="text-left text-[12px] text-fg-muted">
              <th className="py-1 pr-3 font-normal">{t('p12.db.col.name')}</th>
              <th className="py-1 pr-3 font-normal">{t('p12.db.col.owner')}</th>
              <th className="py-1 pr-3 font-normal">{t('p12.db.col.credential')}</th>
              <th className="py-1 pr-3 font-normal">{t('p12.db.col.status')}</th>
              <th className="py-1 pr-3 font-normal">{t('p12.db.col.backup')}</th>
              <th className="py-1 font-normal">
                <span className="sr-only">{t('p12.rt.col.actions')}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {inst.managedDatabases.length === 0 && (
              <tr>
                <td colSpan={6} className="py-2 text-fg-muted">
                  {t('p12.db.noDatabases')}
                </td>
              </tr>
            )}
            {inst.managedDatabases.map((d) => {
              const busy = !!d.pendingOperation || d.status !== 'ready';
              return (
                <tr
                  key={d.id}
                  className="border-t border-line-subtle align-top"
                  data-testid="db-row"
                  data-db={d.name}
                >
                  <td className="py-2 pr-3 font-mono font-medium">{d.name}</td>
                  <td className="py-2 pr-3 font-mono text-[12.5px]">{d.ownerRole}</td>
                  <td className="py-2 pr-3 text-[12px]">
                    <span className="block">
                      {t('p12.db.roleLine', { role: d.credential.role })}
                    </span>
                    <span className="block text-fg-muted">
                      {t('p12.db.neverShown')} ·{' '}
                      {d.credential.rotationPending
                        ? t('p12.db.rotationPending')
                        : d.credential.rotatedAt
                          ? t('p12.db.rotatedAt', {
                              when: formatDateTime(d.credential.rotatedAt, locale),
                            })
                          : t('p12.db.notRotated')}
                    </span>
                    <span className="block text-fg-muted">
                      {d.applicationBinding ? (
                        <>
                          {t('p12.db.envRef')}{' '}
                          <span className="font-mono">{d.applicationBinding.envKey}</span>
                        </>
                      ) : (
                        t('p12.db.noAppRef')
                      )}
                    </span>
                  </td>
                  <td className="py-2 pr-3">
                    <ToneBadge
                      tone={DB_STATUS_TONE[d.status]}
                      size="sm"
                      glyph={d.status === 'creating' || d.status === 'dropping' ? '◌' : undefined}
                    >
                      <span data-testid="db-status" data-status={d.status}>
                        {t(`p12.db.status.${d.status}` as MessageKey)}
                      </span>
                    </ToneBadge>
                    <PendingOp db={d} onApprove={() => setDialog({ kind: 'approve', db: d })} />
                  </td>
                  <td className="py-2 pr-3 text-[12px]">
                    {d.backupPolicyId ? (
                      <span className="flex flex-col gap-0.5">
                        <Link href={`/backups?tab=policies&server=${inst.serverId}`}>
                          {t('p12.db.hasBackup')}
                        </Link>
                        <Link
                          href={`/backups?tab=runs&server=${inst.serverId}`}
                          data-testid="restore-test-link"
                        >
                          {t('p12.db.restoreTest')}
                        </Link>
                      </span>
                    ) : (
                      <span className="font-medium text-warn" data-testid="no-backup">
                        ▲ {t('p12.db.noBackup')}
                      </span>
                    )}
                  </td>
                  <td className="py-2">
                    <div className="flex flex-wrap justify-end gap-1">
                      {!d.backupPolicyId && (
                        <GatedButton
                          size="sm"
                          perm="db.manage"
                          disabled={busy}
                          onClick={() => setDialog({ kind: 'backup', db: d })}
                        >
                          {t('p12.db.backupBtn')}
                        </GatedButton>
                      )}
                      <GatedButton
                        size="sm"
                        perm="db.manage"
                        disabled={busy}
                        onClick={() => setDialog({ kind: 'rotate', db: d })}
                      >
                        {t('p12.db.rotate')}
                      </GatedButton>
                      <GatedButton
                        size="sm"
                        perm="db.manage"
                        variant="danger"
                        disabled={
                          !!d.pendingOperation || (d.status !== 'ready' && d.status !== 'failed')
                        }
                        onClick={() => setDialog({ kind: 'drop', db: d })}
                        data-testid="db-drop"
                      >
                        {t('p12.db.drop')}
                      </GatedButton>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="m-0 text-[12px] text-fg-muted">{t('p12.db.rolesNote')}</p>

      {dialog?.kind === 'create' && (
        <CreateDbDialog open onOpenChange={close} inst={inst} env={env} onResult={onResult} />
      )}
      {dialog?.kind === 'backup' && <BackupPolicyDialog open onOpenChange={close} db={dialog.db} />}
      {dialog?.kind === 'drop' && (
        <DropDialog
          open
          onOpenChange={close}
          db={dialog.db}
          inst={inst}
          env={env}
          onResult={onResult}
        />
      )}
      {dialog?.kind === 'rotate' && (
        <ActionDialog
          open
          onOpenChange={close}
          title={t('p12.db.rotateTitle', { name: dialog.db.name })}
          body={t('p12.db.rotateBody')}
          confirmLabel={t('p12.db.rotate')}
          needsStepUp={prod}
          onConfirm={async (token) => {
            const r = await databasesApi.rotate(dialog.db.id, token);
            onResult(r);
            await qc.invalidateQueries({ queryKey: p12k.databases(inst.serverId) });
          }}
        >
          {prod && (
            <Notice tone="warn" glyph="▲" role="note">
              {t('p12.db.prodApproval')}
            </Notice>
          )}
        </ActionDialog>
      )}
      {dialog?.kind === 'approve' && dialog.db.pendingOperation && (
        <ActionDialog
          open
          onOpenChange={close}
          title={t('p12.db.approveTitle', {
            kind: t(`p12.db.op.${dialog.db.pendingOperation.kind}` as MessageKey),
            name: dialog.db.name,
          })}
          body={t('p12.db.approveBody', {
            who: dialog.db.pendingOperation.createdByLabel ?? dialog.db.pendingOperation.createdBy,
          })}
          confirmLabel={t('p12.approve.approve')}
          danger={dialog.db.pendingOperation.kind === 'drop'}
          needsStepUp
          onConfirm={async (token) => {
            await databasesApi.approve(dialog.db.pendingOperation!, token!);
            await qc.invalidateQueries({ queryKey: p12k.databases(inst.serverId) });
          }}
        />
      )}
    </Card>
  );
}

function NoInstance({ serverId }: { serverId?: string }) {
  const { t } = useI18n();
  return (
    <EmptyState
      title={t('p12.db.emptyTitle')}
      body={t('p12.db.emptyBody')}
      action={
        <Link href={`/plugins/postgresql/install${serverId ? `?server=${serverId}` : ''}`}>
          {t('p12.db.installPg')}
        </Link>
      }
    />
  );
}

export function ServerDatabases({ server }: { server: Pick<Server, 'id' | 'environment'> }) {
  const q = useServerDatabases(server.id);
  if (q.isPending) return <Skeleton className="h-48 w-full" />;
  if (q.isError || !q.data) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  return (
    <div className="flex flex-col gap-4" data-testid="server-databases">
      {q.data.instances.length === 0 ? (
        <NoInstance serverId={server.id} />
      ) : (
        q.data.instances.map((i) => <InstanceCard key={i.id} inst={i} env={server.environment} />)
      )}
    </div>
  );
}

export function DatabasesView() {
  const { t } = useI18n();
  const servers = useServers();
  const list = (servers.data?.items ?? []).filter((x) => x.status !== 'revoked');
  const qs = useFleetDatabases(list.map((x) => x.id));
  const loading = servers.isPending || qs.some((q) => q.isPending);
  const instances = qs.flatMap((q) => q.data?.instances ?? []);
  const envOf = (id: string) => list.find((x) => x.id === id)?.environment ?? null;
  const errored = qs.find((q) => q.isError);
  return (
    <Page>
      <PageHeader title={t('nav.databases')} subtitle={t('p12.db.subtitle')} />
      <Notice tone="info" glyph="◆" role="note">
        {t('p12.db.principle')}
      </Notice>
      {servers.isError ? (
        <ErrorState error={servers.error} onRetry={() => void servers.refetch()} />
      ) : loading ? (
        <Skeleton className="h-48 w-full" />
      ) : (
        <>
          {errored && <ErrorState error={errored.error} onRetry={() => void errored.refetch()} />}
          {instances.length === 0 ? (
            <NoInstance />
          ) : (
            <section aria-labelledby="db-inst-h" className="flex flex-col gap-3">
              <SectionTitle id="db-inst-h">
                {t('p12.db.instances', { n: instances.length })}
              </SectionTitle>
              {instances.map((i) => (
                <InstanceCard key={i.id} inst={i} env={envOf(i.serverId)} />
              ))}
            </section>
          )}
        </>
      )}
    </Page>
  );
}
