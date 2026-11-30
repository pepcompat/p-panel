'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useMutation } from '@tanstack/react-query';
import type { Environment } from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import type { ApiError } from '@/lib/api/errors';
import { pluginsApi } from '@/lib/api/p12-endpoints';
import type { InstallationRow, PluginAction, PluginPlanView } from '@/lib/api/p12-types';
import { runtimeInUseApps } from '@/lib/p12-gates';
import { envBadgeKey } from '@/lib/servers';
import { formatDateTime } from '@/lib/time';
import { wrap } from '@/components/p3/action-dialog';
import { EnvBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { GatedButton } from '@/components/ui/gated-button';
import { ErrorState, Notice } from '@/components/ui/states';
import { InstallStateBadge, OperationBadge, RecoveryBlock, ScopeBadge, VerifyChecks } from './bits';

const isEnv = (e: unknown): e is Environment =>
  e === 'production' || e === 'uat' || e === 'development';

const ROW_ACTIONS: Exclude<PluginAction, 'install'>[] = [
  'verify',
  'restart',
  'update',
  'uninstall',
];

/** RUNTIME_IN_USE as a readable alert (the apps still bound to the runtime). */
export function RuntimeInUse({ error }: { error: unknown }) {
  const { t } = useI18n();
  const apps = runtimeInUseApps(error);
  if (!apps) return null;
  return (
    <Notice tone="crit" glyph="✕" role="alert" title={t('p12.runtime.inUseTitle')}>
      <span data-testid="runtime-in-use">
        {t('p12.runtime.inUseBody', { apps: apps.join(', ') || t('common.dash') })}
      </span>
    </Notice>
  );
}

/**
 * Plan an action on one installation. Every action goes through the same plan → preflight →
 * approval → execute flow as an install (contract §2), so this only creates the plan.
 */
export function usePlanAction(pluginId: string) {
  const router = useRouter();
  return useMutation<
    PluginPlanView,
    ApiError,
    { action: PluginAction; serverId: string; versionId?: string | null }
  >({
    mutationFn: ({ action, serverId, versionId }) =>
      wrap(() =>
        pluginsApi.createPlan(pluginId, {
          serverIds: [serverId],
          action,
          ...(versionId ? { versionId } : {}),
          options: {},
        }),
      )(),
    onSuccess: (p) => router.push(`/plugins/${p.pluginId}/install?plan=${p.planId}`),
  });
}

export function InstallationCard({
  inst,
  actions,
  showPlugin,
}: {
  inst: InstallationRow;
  actions: readonly PluginAction[];
  showPlugin?: boolean;
}) {
  const { t, locale } = useI18n();
  const plan = usePlanAction(inst.pluginId);
  const [confirm, setConfirm] = useState(false);
  const manual = inst.state === 'requires_manual_recovery';
  const env = isEnv(inst.environment) ? inst.environment : null;
  const recovery = inst.recovery.length
    ? inst.recovery
    : (inst.lastOperation?.result?.recovery ?? inst.lastOperation?.recovery ?? []);
  const label = showPlugin
    ? (inst.pluginName ?? inst.pluginId)
    : (inst.serverName ?? inst.serverId);
  // manual recovery: only Verify (after fixing the server); rolled back / failed: plan a new install
  const avail = ROW_ACTIONS.filter(
    (a) =>
      actions.includes(a) &&
      (manual ? a === 'verify' : inst.state === 'installed' || inst.state === 'verify_failed'),
  );
  const reinstall =
    (inst.state === 'rolled_back' || inst.state === 'failed') && actions.includes('install');
  return (
    <article
      className="flex flex-col gap-2.5 rounded-md border border-line px-3 py-2.5"
      data-testid="installation"
      data-server={inst.serverName ?? undefined}
      data-plugin={inst.pluginId}
      data-state={inst.state}
      aria-label={label}
    >
      <div className="flex flex-wrap items-center gap-2">
        {showPlugin ? (
          <Link href={`/plugins/${inst.pluginId}`} className="text-[13.5px] font-medium">
            {label}
          </Link>
        ) : (
          <Link
            href={`/servers/${inst.serverId}/software`}
            className="font-mono text-[13px] font-medium"
          >
            {label}
          </Link>
        )}
        {!showPlugin && env && (
          <EnvBadge env={env} label={t(envBadgeKey(env))} className="px-1.5 py-0 text-[10.5px]" />
        )}
        <ScopeBadge scope={inst.scope} />
        <span className="font-mono text-[12px] text-fg-muted">
          {inst.versionId ?? t('common.dash')}
        </span>
        <InstallStateBadge inst={inst} />
        <span className="ml-auto text-[11.5px] text-fg-muted">
          {t('p12.inst.updated', { when: formatDateTime(inst.updatedAt, locale) })}
        </span>
      </div>

      {recovery.length > 0 && (manual || inst.state === 'rolled_back') && (
        <RecoveryBlock steps={recovery} manual={manual} serverName={inst.serverName ?? undefined} />
      )}
      {inst.drift && (
        <Notice tone="warn" glyph="▲" role="status" title={t('p12.inst.driftTitle')}>
          {inst.driftDetail
            .map((d) => t(`p12.drift.${d.kind}` as MessageKey, { ref: d.ref }))
            .join(' · ') || t('p12.inst.driftBody')}
        </Notice>
      )}

      <div className="grid gap-3 md:grid-cols-2">
        <VerifyChecks verify={inst.verify} />
        <div className="flex flex-col gap-1 text-[12.5px]">
          <span className="font-medium">{t('p12.inst.services')}</span>
          {inst.services.length ? (
            <ul className="m-0 list-none p-0">
              {inst.services.map((s) => (
                <li key={s.unit} className="flex gap-2">
                  <span aria-hidden="true" className={s.active ? 'text-ok' : 'text-crit'}>
                    {s.active ? '●' : '✕'}
                  </span>
                  <span className="font-mono">{s.unit}</span>
                  <span className="text-fg-muted">
                    {s.active ? t('p12.inst.active') : t('p12.inst.inactive')}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <span className="text-fg-muted">{t('common.dash')}</span>
          )}
          {inst.packagesInstalled.length > 0 && (
            <span className="text-fg-muted">
              {t('p12.inst.packages')}{' '}
              <span className="font-mono text-fg-2">{inst.packagesInstalled.join(' ')}</span>
            </span>
          )}
          {inst.lastOperation && (
            <span className="flex flex-wrap items-center gap-1.5 text-fg-muted">
              {t('p12.inst.lastOp', {
                kind: t(`p12.action.${inst.lastOperation.action}` as MessageKey),
              })}
              <OperationBadge op={inst.lastOperation} />
            </span>
          )}
        </div>
      </div>

      {(avail.length > 0 || reinstall) && (
        <div className="flex flex-wrap gap-1.5 border-t border-line-subtle pt-2">
          {reinstall && (
            <Link
              href={`/plugins/${inst.pluginId}/install?server=${inst.serverId}`}
              className="self-center text-[12.5px]"
            >
              {t('p12.inst.planAgain')}
            </Link>
          )}
          {avail.map((a) => (
            <GatedButton
              key={a}
              size="sm"
              perm="plugins.install"
              variant={a === 'uninstall' ? 'danger' : 'secondary'}
              disabled={plan.isPending}
              data-testid={`inst-${a}`}
              onClick={() =>
                a === 'uninstall'
                  ? setConfirm(true)
                  : plan.mutate({ action: a, serverId: inst.serverId, versionId: inst.versionId })
              }
            >
              {t(`p12.action.${a}` as MessageKey)}
            </GatedButton>
          ))}
        </div>
      )}
      {plan.error &&
        (runtimeInUseApps(plan.error) ? (
          <RuntimeInUse error={plan.error} />
        ) : (
          <ErrorState error={plan.error} />
        ))}
      <Dialog
        open={confirm}
        onOpenChange={setConfirm}
        closeLabel={t('common.close')}
        title={t('p12.uninstall.title', {
          name: inst.pluginName ?? inst.pluginId,
          server: inst.serverName ?? '',
        })}
        description={
          inst.scope === 'host' ? t('p12.uninstall.bodyHost') : t('p12.uninstall.bodyApp')
        }
        footer={
          <>
            <Button onClick={() => setConfirm(false)}>{t('common.cancel')}</Button>
            <Button
              variant="danger"
              onClick={() => {
                setConfirm(false);
                plan.mutate({
                  action: 'uninstall',
                  serverId: inst.serverId,
                  versionId: inst.versionId,
                });
              }}
            >
              {t('p12.uninstall.plan')}
            </Button>
          </>
        }
      />
    </article>
  );
}
