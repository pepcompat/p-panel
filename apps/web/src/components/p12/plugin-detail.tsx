'use client';

import Link from 'next/link';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import { isApiError } from '@/lib/api/errors';
import type { InstallationRow, PluginManifest, PluginOption } from '@/lib/api/p12-types';
import { notInstallableReason } from '@/lib/p12-gates';
import { usePlugin } from '@/lib/p12-queries';
import { useAuth } from '@/lib/auth/auth-provider';
import { formatDateTime } from '@/lib/time';
import { OutlineTag, ToneBadge } from '@/components/ui/badge';
import { Card, DefList } from '@/components/ui/card';
import { GatedButton } from '@/components/ui/gated-button';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, Notice } from '@/components/ui/states';
import {
  PlanStatusBadge,
  RiskBadge,
  ScopeBadge,
  SectionTitle,
  SupportBadge,
  TrustBadge,
  osText,
} from './bits';
import { InstallationCard } from './installations';

function optionAllowed(
  o: PluginOption,
  t: (k: MessageKey, v?: Record<string, string | number>) => string,
) {
  if (o.type === 'enum') return o.values.join(' · ');
  if (o.type === 'boolean') return t('p12.opt.bool');
  if (o.type === 'port') return t('p12.opt.portRange', { min: o.min ?? 1, max: o.max ?? 65535 });
  return t('p12.opt.pattern', { p: o.pattern });
}

function ManifestCard({ m }: { m: PluginManifest }) {
  const { t } = useI18n();
  const dash = t('common.dash');
  return (
    <Card className="flex flex-col gap-3 p-4" aria-labelledby="pl-manifest-h">
      <SectionTitle id="pl-manifest-h">{t('p12.detail.manifest')}</SectionTitle>
      <DefList
        keyWidth={140}
        rows={[
          [t('p12.detail.publisher'), m.publisher],
          [t('p12.detail.adapter'), m.adapter ?? t('p12.detail.noAdapter'), { mono: !!m.adapter }],
          [t('p12.detail.scope'), <ScopeBadge key="s" scope={m.scope} />],
          [t('p12.detail.os'), m.os.length ? osText(m.os) : dash],
          [
            t('p12.detail.versions'),
            m.versions.length ? (
              <ul key="v" className="m-0 list-none p-0">
                {m.versions.map((v) => (
                  <li key={v.id}>
                    <span className="font-mono">{v.id}</span>
                    {v.default && (
                      <span className="text-fg-muted"> · {t('p12.detail.default')}</span>
                    )}
                    {v.artifacts &&
                      Object.entries(v.artifacts).map(([arch, a]) =>
                        a ? (
                          <span key={arch} className="block font-mono text-[11.5px] text-fg-muted">
                            {arch}: sha256 {a.sha256.slice(0, 16)}… ({new URL(a.url).host})
                          </span>
                        ) : null,
                      )}
                  </li>
                ))}
              </ul>
            ) : (
              dash
            ),
          ],
          [
            t('p12.detail.ports'),
            m.ports.length ? (
              <ul key="p" className="m-0 list-none p-0">
                {m.ports.map((p) => (
                  <li key={`${p.port}-${p.proto}`} data-testid="port">
                    <span className="font-mono">
                      {p.port}/{p.proto}
                    </span>{' '}
                    <ToneBadge tone={p.bind === 'any' ? 'crit' : 'ok'} size="sm">
                      {t(`p12.bind.${p.bind}` as MessageKey)}
                    </ToneBadge>
                    {p.optionKey && (
                      <span className="text-fg-muted">
                        {' '}
                        · {t('p12.detail.portOption', { key: p.optionKey })}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            ) : (
              dash
            ),
          ],
          [t('p12.detail.depends'), m.dependsOn.join(', ') || dash, { mono: true }],
          [
            t('p12.detail.conflicts'),
            [...m.conflicts.packages, ...m.conflicts.plugins].join(', ') || dash,
            { mono: true },
          ],
          [t('p12.detail.services'), m.services.join(', ') || dash, { mono: true }],
          [
            t('p12.detail.actions'),
            m.actions.length
              ? m.actions
                  .map((a) => t(`p12.action.${a}` as MessageKey).replace('…', ''))
                  .join(' · ')
              : dash,
          ],
        ]}
      />
      {m.options.length > 0 && (
        <div className="flex flex-col gap-1.5">
          <h3 className="m-0 text-[13.5px] font-semibold">{t('p12.detail.options')}</h3>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[480px] border-collapse text-[12.5px]">
              <thead>
                <tr className="text-left text-fg-muted">
                  <th className="py-1 pr-3 font-normal">{t('p12.opt.key')}</th>
                  <th className="py-1 pr-3 font-normal">{t('p12.opt.type')}</th>
                  <th className="py-1 pr-3 font-normal">{t('p12.opt.allowed')}</th>
                  <th className="py-1 font-normal">{t('p12.opt.default')}</th>
                </tr>
              </thead>
              <tbody>
                {m.options.map((o) => (
                  <tr key={o.key} className="border-t border-line-subtle">
                    <td className="py-1 pr-3 font-mono">{o.key}</td>
                    <td className="py-1 pr-3">{o.type}</td>
                    <td className="py-1 pr-3 font-mono text-[12px]">{optionAllowed(o, t)}</td>
                    <td className="py-1 font-mono">
                      {o.default === undefined ? dash : String(o.default)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      <div className="grid gap-3 md:grid-cols-2">
        <div className="flex flex-col gap-1">
          <h3 className="m-0 text-[13.5px] font-semibold">{t('p12.detail.verification')}</h3>
          <p className="m-0 text-[12.5px] text-fg-2" data-testid="verification-text">
            {m.verification}
          </p>
        </div>
        <div className="flex flex-col gap-1">
          <h3 className="m-0 text-[13.5px] font-semibold">{t('p12.detail.rollback')}</h3>
          <p className="m-0 text-[12.5px] text-fg-2" data-testid="rollback-text">
            {m.rollback}
          </p>
        </div>
      </div>
    </Card>
  );
}

export function PluginDetailView({ id }: { id: string }) {
  const { t, locale } = useI18n();
  const { me } = useAuth();
  const q = usePlugin(id);
  if (q.isPending)
    return (
      <div
        className="flex flex-col gap-3 p-4 sm:p-6"
        role="status"
        aria-label={t('common.loading')}
      >
        <Skeleton className="h-7 w-72" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  if (q.isError || !q.data)
    return (
      <div className="p-4 sm:p-6">
        {isApiError(q.error) && q.error.status === 404 ? (
          <EmptyState title={t('p12.detail.notFound')} />
        ) : (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        )}
      </div>
    );
  const d = q.data;
  const m = d.manifest;
  const why = notInstallableReason(d);
  const rows: InstallationRow[] = d.servers.flatMap((srv) =>
    srv.installations.map((i) => ({
      ...i,
      serverName: i.serverName ?? srv.serverName,
      environment: srv.environment,
      pluginName: d.name,
    })),
  );
  const manual = rows.filter((i) => i.state === 'requires_manual_recovery');
  const visible = rows.filter((i) => i.state !== 'uninstalled');
  const noAdapter = d.servers.filter((srv) => srv.adapterAvailable === false);
  const canInstall = (me?.permissions ?? []).includes('plugins.install');
  return (
    <div className="flex max-w-[1440px] flex-col gap-4 p-4 sm:p-6" data-testid="plugin-detail">
      <Link href="/plugins" className="self-start text-[13px]">
        {t('p12.back')}
      </Link>
      <div className="flex flex-wrap items-start gap-4">
        <div className="flex min-w-[260px] flex-1 flex-col gap-1.5">
          <div className="font-mono text-[12px] text-fg-muted">
            {d.category ? t(`p12.cat.${d.category}` as MessageKey) : t('common.dash')} · {d.id}
          </div>
          <h1 className="m-0 text-[22px] font-semibold">{d.name}</h1>
          <div className="flex flex-wrap gap-1.5">
            <SupportBadge support={d.support} />
            <TrustBadge trust={d.trust} />
            {d.risk && <RiskBadge risk={d.risk} />}
            {d.scope && <ScopeBadge scope={d.scope} />}
          </div>
          <p className="m-0 max-w-[820px] text-[13.5px] text-fg-2">{m?.description ?? d.summary}</p>
        </div>
        {!why &&
          (canInstall ? (
            <Link
              href={`/plugins/${d.id}/install`}
              className="inline-flex min-h-9 items-center rounded-md bg-accent-strong px-3.5 text-[13.5px] text-on-accent no-underline hover:text-on-accent hover:no-underline hover:brightness-110"
              data-testid="install-link"
            >
              {t('p12.install')}
            </Link>
          ) : (
            <GatedButton perm="plugins.install" variant="primary">
              {t('p12.install')}
            </GatedButton>
          ))}
      </div>

      {why && (
        <Notice
          tone={d.trust === 'untrusted' ? 'crit' : 'neutral'}
          glyph={d.trust === 'untrusted' ? '✕' : '○'}
          role="note"
        >
          <span data-testid="not-installable">{t(why)}</span>
          {d.trustError && (
            <span className="mt-1 block font-mono text-[12px]" data-testid="trust-error">
              {d.trustError}
              {d.trustDetail ? `: ${d.trustDetail}` : ''}
            </span>
          )}
        </Notice>
      )}
      {manual.length > 0 && (
        <Notice
          tone="crit"
          glyph="✕"
          role="alert"
          title={t('p12.detail.manualTitle', { n: manual.length })}
        >
          <span data-testid="manual-summary">
            {manual.map((i) => i.serverName ?? i.serverId).join(', ')} —{' '}
            {t('p12.detail.manualBody')}
          </span>
        </Notice>
      )}

      {(d.plans ?? []).length > 0 && (
        <Card className="flex flex-col gap-2 p-4" aria-labelledby="pl-plans-h">
          <SectionTitle id="pl-plans-h">{t('p12.detail.plans')}</SectionTitle>
          <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
            {d.plans!.map((p) => (
              <li
                key={p.planId}
                className="flex flex-wrap items-center gap-2 text-[13px]"
                data-testid="open-plan"
              >
                <PlanStatusBadge plan={{ status: p.status }} />
                <Link href={`/plugins/${d.id}/install?plan=${p.planId}`}>
                  {t(`p12.action.${p.action}` as MessageKey)} ·{' '}
                  {p.serverIds
                    .map((id) => d.servers.find((x) => x.serverId === id)?.serverName ?? id)
                    .join(', ')}
                </Link>
                <span className="text-[12px] text-fg-muted">
                  {t('p12.detail.planBy', {
                    who: p.createdByLabel ?? p.createdBy,
                    when: formatDateTime(p.createdAt, locale),
                  })}
                </span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      <Card className="flex flex-col gap-3 p-4" aria-labelledby="pl-inst-h">
        <div className="flex items-center gap-2">
          <SectionTitle id="pl-inst-h">{t('p12.detail.installations')}</SectionTitle>
          <OutlineTag>{visible.length}</OutlineTag>
        </div>
        {visible.length === 0 ? (
          <p className="m-0 text-[13px] text-fg-muted">{t('p12.detail.noInstallations')}</p>
        ) : (
          visible.map((i) => <InstallationCard key={i.id} inst={i} actions={d.actions} />)
        )}
        {!why && noAdapter.length > 0 && (
          <p className="m-0 text-[12px] text-fg-muted" data-testid="adapter-missing-servers">
            {t('p12.detail.adapterMissing', {
              servers: noAdapter.map((x) => x.serverName).join(', '),
            })}
          </p>
        )}
      </Card>

      {m ? (
        <ManifestCard m={m} />
      ) : (
        <Notice tone="neutral" glyph="○" role="note">
          {t('p12.detail.noManifest')}
        </Notice>
      )}
    </div>
  );
}
