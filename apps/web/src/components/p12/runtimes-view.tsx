'use client';

import Link from 'next/link';
import { useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useQueryClient } from '@tanstack/react-query';
import type { Server } from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import { runtimeApi } from '@/lib/api/p12-endpoints';
import type { RuntimeBindingView, ServerRuntimesView } from '@/lib/api/p12-types';

type AppRef = { id: string; name: string };
type NodeRuntime = ServerRuntimesView['node'][number];
import { p12k, useServerPlugins, useServerRuntimes } from '@/lib/p12-queries';
import { useServers } from '@/lib/queries';
import { relativeTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { ActionDialog } from '@/components/p3/action-dialog';
import { OutlineTag, ToneBadge } from '@/components/ui/badge';
import { Card, Page, PageHeader } from '@/components/ui/card';
import { Field, Select } from '@/components/ui/form';
import { GatedButton } from '@/components/ui/gated-button';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import { ScopeBadge, SectionTitle } from './bits';
import { RuntimeInUse, usePlanAction } from './installations';

function ManagedBy({ plugin }: { plugin: string | null }) {
  const { t } = useI18n();
  return plugin ? (
    <span className="text-[12px] text-fg-muted">
      {t('p12.rt.managedBy')} <Link href={`/plugins/${plugin}`}>{plugin}</Link>
    </span>
  ) : (
    <span className="text-[12px] text-fg-muted" data-testid="unmanaged">
      {t('p12.rt.unmanaged')}
    </span>
  );
}

function Apps({ apps }: { apps?: AppRef[] }) {
  const { t } = useI18n();
  if (!apps?.length) return <span className="text-[12px] text-fg-muted">{t('p12.rt.noApps')}</span>;
  return (
    <span className="text-[12px]">
      {t('p12.rt.apps')} <span className="font-mono">{apps.map((a) => a.name).join(', ')}</span>
    </span>
  );
}

function Item({
  title,
  children,
  testId,
}: {
  title: React.ReactNode;
  children: React.ReactNode;
  testId?: string;
}) {
  return (
    <div className="flex flex-col gap-1 rounded-md border border-line p-2.5" data-testid={testId}>
      <div className="flex flex-wrap items-center gap-2">{title}</div>
      {children}
    </div>
  );
}

function AppNode({ n, serverId }: { n: NodeRuntime; serverId: string }) {
  const { t } = useI18n();
  const remove = usePlanAction('nodejs-app');
  return (
    <Item
      testId="rt-node-app"
      title={
        <>
          <b className="font-mono text-[13px]">node {n.version}</b>
          <ScopeBadge scope="app" />
        </>
      }
    >
      <span className="font-mono text-[12px] text-fg-muted">{n.path}</span>
      <ManagedBy plugin={n.managedBy} />
      <Apps apps={n.boundApplications} />
      {n.managedBy === 'nodejs-app' && (
        <div>
          <GatedButton
            size="sm"
            perm="plugins.install"
            variant="secondary"
            disabled={remove.isPending}
            data-testid="rt-remove"
            onClick={() => remove.mutate({ action: 'uninstall', serverId, versionId: n.version })}
          >
            {t('p12.rt.remove')}
          </GatedButton>
        </div>
      )}
      {remove.error &&
        (remove.error.code === 'RUNTIME_IN_USE' ? (
          <RuntimeInUse error={remove.error} />
        ) : (
          <ErrorState error={remove.error} />
        ))}
    </Item>
  );
}

function BindingDialog({
  open,
  onOpenChange,
  app,
  rt,
  current,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  app: AppRef;
  rt: ServerRuntimesView;
  current?: RuntimeBindingView;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  // node: system or app-scoped versions; php: host-wide only (php has no app scope)
  const opts = [
    ...rt.node.map((n) => `node:${n.scope}:${n.version}`),
    ...rt.php.map((p) => `php:system:${p.version}`),
  ];
  const [val, setVal] = useState(
    current ? `${current.runtime}:${current.scope}:${current.version}` : (opts[0] ?? ''),
  );
  const [runtime, scope, version] = val.split(':') as ['node' | 'php', 'system' | 'app', string];
  return (
    <ActionDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t('p12.rt.bindTitle', { app: app.name })}
      body={t('p12.rt.bindBody')}
      confirmLabel={t('common.save')}
      needsStepUp={false}
      confirmDisabled={!val}
      onConfirm={async () => {
        await runtimeApi.bind(app.id, { runtime, version, scope });
        await qc.invalidateQueries({ queryKey: p12k.runtimes(rt.serverId) });
      }}
    >
      <Field label={t('p12.rt.bindRuntime')}>
        {(p) => (
          <Select {...p} value={val} onChange={(e) => setVal(e.target.value)}>
            {opts.map((o) => {
              const [r, sc, v] = o.split(':');
              return (
                <option key={o} value={o}>
                  {r} {v} · {sc === 'app' ? t('p12.scope.app') : t('p12.scope.host')}
                </option>
              );
            })}
          </Select>
        )}
      </Field>
    </ActionDialog>
  );
}

function Bindings({ rt }: { rt: ServerRuntimesView }) {
  const { t } = useI18n();
  const [edit, setEdit] = useState<AppRef | null>(null);
  const apps: AppRef[] = rt.hostWideImpact.length
    ? rt.hostWideImpact.map((a) => ({ id: a.applicationId, name: a.name }))
    : rt.bindings.map((b) => ({
        id: b.applicationId,
        name: b.applicationName ?? b.applicationId,
      }));
  return (
    <Card className="flex flex-col gap-2 p-4" aria-labelledby="rt-bind-h">
      <SectionTitle id="rt-bind-h">{t('p12.rt.bindings')}</SectionTitle>
      <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.rt.bindingsIntro')}</p>
      {apps.length === 0 ? (
        <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.rt.noAppsOnServer')}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[520px] border-collapse text-[13px]">
            <thead>
              <tr className="text-left text-[12px] text-fg-muted">
                <th className="py-1 pr-3 font-normal">{t('p12.rt.col.app')}</th>
                <th className="py-1 pr-3 font-normal">{t('p12.rt.col.runtime')}</th>
                <th className="py-1 pr-3 font-normal">{t('p12.rt.col.scope')}</th>
                <th className="py-1 font-normal">
                  <span className="sr-only">{t('p12.rt.col.actions')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {apps.map((a) => {
                const b = rt.bindings.find((x) => x.applicationId === a.id);
                return (
                  <tr
                    key={a.id}
                    className="border-t border-line-subtle"
                    data-testid="binding"
                    data-app={a.name}
                  >
                    <td className="py-1.5 pr-3 font-mono">{a.name}</td>
                    <td className="py-1.5 pr-3 font-mono">
                      {b ? `${b.runtime} ${b.version}` : t('p12.rt.unbound')}
                    </td>
                    <td className="py-1.5 pr-3">
                      {b ? <ScopeBadge scope={b.scope} /> : t('common.dash')}
                    </td>
                    <td className="py-1.5 text-right">
                      <GatedButton
                        size="sm"
                        perm="apps.deploy"
                        disabled={rt.node.length === 0 && rt.php.length === 0}
                        onClick={() => setEdit(a)}
                      >
                        {t('p12.rt.change')}
                      </GatedButton>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {edit && (
        <BindingDialog
          key={edit.id}
          open
          onOpenChange={(o) => !o && setEdit(null)}
          app={edit}
          rt={rt}
          current={rt.bindings.find((x) => x.applicationId === edit.id)}
        />
      )}
    </Card>
  );
}

/** Runtime inventory for one server: host-wide and app-scoped visibly separate. */
export function ServerRuntimes({ server }: { server: Pick<Server, 'id' | 'name'> }) {
  const { t } = useI18n();
  const now = useNow(10_000);
  const q = useServerRuntimes(server.id);
  const sw = useServerPlugins(server.id);
  if (q.isPending) return <Skeleton className="h-48 w-full" />;
  if (q.isError || !q.data) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  const rt = q.data;
  const dockerManagedBy = sw.data?.installations.some(
    (i) => i.pluginId === 'docker-engine' && i.state !== 'uninstalled',
  )
    ? 'docker-engine'
    : null;
  const sysNode = rt.node.filter((n) => n.scope === 'system');
  const appNode = rt.node.filter((n) => n.scope === 'app');
  const empty = !rt.php.length && !rt.node.length && !rt.python.length && !rt.docker;
  return (
    <div className="flex flex-col gap-4" data-testid="server-runtimes">
      <p className="m-0 text-[12.5px] text-fg-muted">
        {rt.factsReportedAt
          ? t('p12.rt.collected', { when: relativeTime(rt.factsReportedAt, t, now) })
          : t('p12.rt.notCollected')}
      </p>
      {empty && <EmptyState title={t('p12.rt.empty')} body={t('p12.rt.emptyBody')} />}
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <Card
          className="flex flex-col gap-2.5 p-4"
          aria-labelledby="rt-host-h"
          data-testid="rt-host"
        >
          <div className="flex flex-wrap items-center gap-2">
            <SectionTitle id="rt-host-h">{t('p12.rt.hostTitle')}</SectionTitle>
            <ScopeBadge scope="host" />
          </div>
          <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.rt.hostIntro')}</p>
          {rt.php.map((php) => (
            <Item
              key={php.version}
              testId="rt-php"
              title={
                <>
                  <b className="font-mono text-[13px]">PHP {php.version}</b>
                  {php.fpm && (
                    <ToneBadge tone={php.fpm.active ? 'ok' : 'crit'} size="sm">
                      {php.fpm.unit} ·{' '}
                      {php.fpm.active ? t('p12.inst.active') : t('p12.inst.inactive')}
                    </ToneBadge>
                  )}
                </>
              }
            >
              {php.fpm && (
                <span className="text-[12px]">
                  {t('p12.rt.pools')}{' '}
                  {php.fpm.pools.map((p) => (
                    <OutlineTag key={p} className="mr-1">
                      {p}
                    </OutlineTag>
                  ))}
                </span>
              )}
              <span className="text-[12px] text-fg-muted">
                {t('p12.rt.extensions')}{' '}
                <span className="font-mono">{php.extensions.join(', ') || '—'}</span>
              </span>
              <ManagedBy plugin={php.managedBy} />
              <Apps
                apps={rt.bindings
                  .filter((b) => b.runtime === 'php' && b.version === php.version)
                  .map((b) => ({
                    id: b.applicationId,
                    name: b.applicationName ?? b.applicationId,
                  }))}
              />
            </Item>
          ))}
          {sysNode.map((n) => (
            <Item
              key={n.path}
              testId="rt-node-system"
              title={
                <>
                  <b className="font-mono text-[13px]">node {n.version}</b>
                  <ScopeBadge scope="system" />
                </>
              }
            >
              <span className="font-mono text-[12px] text-fg-muted">{n.path}</span>
              <ManagedBy plugin={n.managedBy} />
              <Apps apps={n.boundApplications} />
            </Item>
          ))}
          {rt.python.map((py) => (
            <Item
              key={py.path}
              testId="rt-python"
              title={
                <>
                  <b className="font-mono text-[13px]">Python {py.version}</b>
                  <OutlineTag>{t('p12.rt.inventoryOnly')}</OutlineTag>
                </>
              }
            >
              <span className="font-mono text-[12px] text-fg-muted">{py.path}</span>
            </Item>
          ))}
          {rt.docker && (
            <Item
              testId="rt-docker"
              title={
                <>
                  <b className="text-[13px]">Docker</b>
                  <ToneBadge tone={rt.docker.active ? 'ok' : 'crit'} size="sm">
                    {rt.docker.active ? t('p12.inst.active') : t('p12.inst.inactive')}
                  </ToneBadge>
                </>
              }
            >
              <span className="font-mono text-[12px]">
                {t('p14.dockerVersions', {
                  engine: rt.docker.engine ?? '—',
                  compose: rt.docker.compose ?? '—',
                })}
              </span>
              <ManagedBy plugin={dockerManagedBy} />
            </Item>
          )}
          {!rt.php.length && !sysNode.length && !rt.python.length && !rt.docker && (
            <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.rt.none')}</p>
          )}
        </Card>
        <Card className="flex flex-col gap-2.5 p-4" aria-labelledby="rt-app-h" data-testid="rt-app">
          <div className="flex flex-wrap items-center gap-2">
            <SectionTitle id="rt-app-h">{t('p12.rt.appTitle')}</SectionTitle>
            <ScopeBadge scope="app" />
          </div>
          <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.rt.appIntro')}</p>
          {appNode.map((n) => (
            <AppNode key={n.path} n={n} serverId={server.id} />
          ))}
          {!appNode.length && <p className="m-0 text-[12.5px] text-fg-muted">{t('p12.rt.none')}</p>}
          <Link
            href={`/plugins/nodejs-app/install?server=${server.id}`}
            className="self-start text-[13px]"
          >
            {t('p12.rt.addApp')}
          </Link>
        </Card>
      </div>
      <Bindings rt={rt} />
    </div>
  );
}

export function RuntimesView() {
  const { t } = useI18n();
  const router = useRouter();
  const pathname = usePathname();
  const sp = useSearchParams();
  const servers = useServers();
  const list = (servers.data?.items ?? []).filter(
    (x) => x.status !== 'revoked' && x.status !== 'enrolling',
  );
  const sel = list.find((x) => x.id === sp.get('server')) ?? list[0];
  return (
    <Page>
      <PageHeader title={t('nav.runtimes')} subtitle={t('p12.rt.subtitle')} />
      {servers.isPending ? (
        <Skeleton className="h-10 w-72" />
      ) : servers.isError ? (
        <ErrorState error={servers.error} onRetry={() => void servers.refetch()} />
      ) : !sel ? (
        <EmptyState title={t('p12.rt.noServers')} />
      ) : (
        <>
          <Field label={t('p12.rt.server')} className="w-[min(100%,320px)]">
            {(p) => (
              <Select
                {...p}
                value={sel.id}
                onChange={(e) =>
                  router.replace(`${pathname}?server=${e.target.value}`, { scroll: false })
                }
              >
                {list.map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.name} · {x.environment}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Notice tone="neutral" glyph="◆" role="note">
            {t('p12.rt.principle')}
          </Notice>
          <ServerRuntimes key={sel.id} server={sel} />
        </>
      )}
    </Page>
  );
}
