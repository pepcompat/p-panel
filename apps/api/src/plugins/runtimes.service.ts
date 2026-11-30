/**
 * P12 runtimes (§3): inventory from agent facts + which plugin manages each runtime + application
 * bindings. A binding is metadata only (deploys + impact lists); it never changes the host.
 */
import { Injectable } from '@nestjs/common';
import {
  type PluginImpactItem,
  type RuntimeBindingInput,
  type RuntimeBindingView,
  type ServerRuntimesView,
} from '@ppanel/shared-contracts';
import type { PluginInstallation, RuntimeBinding } from '@prisma/client';
import { AuditService } from '../audit/audit.service';
import { AuthzService } from '../auth/authz.service';
import { AppError } from '../common/app-error';
import { uuidv7 } from '../common/ids';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { serverScope } from '../discovery/p3-common';
import { factsOf } from './plugins-common';
import { PluginsService } from './plugins.service';

const versionMatches = (fact: string, wanted: string) =>
  fact.replace(/^v/, '') === wanted || fact.replace(/^v/, '').startsWith(`${wanted}.`);

/** The installation that provides a runtime binding (null = host runtime not managed by pPanel). */
export function providerOf(
  b: Pick<RuntimeBinding, 'runtime' | 'version' | 'scope'>,
  installs: Array<Pick<PluginInstallation, 'id' | 'pluginId' | 'slot' | 'versionId' | 'state'>>,
): { installationId: string; pluginId: string } | null {
  const live = installs.filter((i) => ['installed', 'verify_failed'].includes(i.state));
  const hit =
    b.runtime === 'node' && b.scope === 'app'
      ? live.find((i) => i.pluginId === 'nodejs-app' && i.slot === b.version)
      : b.runtime === 'node'
        ? live.find((i) => i.pluginId === 'nodejs-system')
        : live.find((i) => i.pluginId === 'php-fpm');
  return hit ? { installationId: hit.id, pluginId: hit.pluginId } : null;
}

@Injectable()
export class RuntimesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly authz: AuthzService,
    private readonly audit: AuditService,
    private readonly plugins: PluginsService,
  ) {}

  private bindingView(
    b: RuntimeBinding,
    appName: string | null,
    installs: PluginInstallation[],
  ): RuntimeBindingView {
    return {
      id: b.id,
      applicationId: b.applicationId,
      applicationName: appName,
      serverId: b.serverId,
      runtime: b.runtime as RuntimeBindingView['runtime'],
      version: b.version,
      scope: b.scope as 'app' | 'system',
      providedBy: providerOf(b, installs),
      updatedAt: b.updatedAt.toISOString(),
    };
  }

  async serverRuntimes(user: AuthUser, serverId: string): Promise<ServerRuntimesView> {
    const s = await this.plugins.serverFor(user, serverId);
    const facts = factsOf(s);
    const rt = facts?.runtimes ?? null;
    const [installs, apps] = await Promise.all([
      this.prisma.pluginInstallation.findMany({
        where: { serverId, pluginId: { in: ['nodejs-app', 'nodejs-system', 'php-fpm'] } },
      }),
      this.prisma.application.findMany({
        where: { serverId },
        select: { id: true, name: true, kind: true, runtimeBinding: true },
        orderBy: { name: 'asc' },
      }),
    ]);
    const live = (pluginId: string, slot = '') =>
      installs.some(
        (i) =>
          i.pluginId === pluginId &&
          i.slot === slot &&
          ['installed', 'verify_failed'].includes(i.state),
      );
    const bindings = apps
      .filter((a) => a.runtimeBinding)
      .map((a) => this.bindingView(a.runtimeBinding!, a.name, installs));
    const impact: PluginImpactItem[] = apps.map((a) => ({
      applicationId: a.id,
      name: a.name,
      kind: a.kind,
      binding: a.runtimeBinding
        ? {
            runtime: a.runtimeBinding.runtime,
            version: a.runtimeBinding.version,
            scope: a.runtimeBinding.scope as 'app' | 'system',
          }
        : null,
    }));
    return {
      serverId,
      factsReportedAt: facts?.reportedAt ?? null,
      php: (rt?.php ?? []).map((p) => ({ ...p, managedBy: live('php-fpm') ? 'php-fpm' : null })),
      node: (rt?.node ?? []).map((n) => {
        const managedBy =
          n.scope === 'app'
            ? (installs.find(
                (i) =>
                  i.pluginId === 'nodejs-app' &&
                  versionMatches(n.version, i.slot) &&
                  ['installed', 'verify_failed'].includes(i.state),
              )?.pluginId ?? null)
            : live('nodejs-system')
              ? 'nodejs-system'
              : null;
        return {
          ...n,
          managedBy,
          boundApplications: bindings
            .filter(
              (b) =>
                b.runtime === 'node' &&
                b.scope === n.scope &&
                (n.scope === 'system' || versionMatches(n.version, b.version)),
            )
            .map((b) => ({ id: b.applicationId, name: b.applicationName ?? '' })),
        };
      }),
      python: rt?.python ?? [],
      docker: rt?.docker ?? null,
      bindings,
      hostWideImpact: impact,
    };
  }

  /** POST /applications/:id/runtime-binding (apps.deploy). Never changes the host. */
  async setBinding(
    user: AuthUser,
    applicationId: string,
    input: RuntimeBindingInput,
  ): Promise<RuntimeBindingView> {
    const app = await this.prisma.application.findUnique({
      where: { id: applicationId },
      include: { server: true },
    });
    if (!app || !this.authz.can(user, 'fleet.read', serverScope(app.server)))
      throw AppError.notFound('Application');
    await this.authz.enforce(user, 'apps.deploy', serverScope(app.server), {
      action: 'runtime.binding.set',
      targetType: 'application',
      targetId: applicationId,
    });
    const installs = await this.prisma.pluginInstallation.findMany({
      where: { serverId: app.serverId },
    });
    const facts = factsOf(app.server)?.runtimes ?? null;
    const live = (i: PluginInstallation) => ['installed', 'verify_failed'].includes(i.state);
    let present = false;
    if (input.runtime === 'node' && input.scope === 'app')
      present = installs.some(
        (i) => i.pluginId === 'nodejs-app' && i.slot === input.version && live(i),
      );
    else if (input.runtime === 'node')
      present =
        (facts?.node ?? []).some(
          (n) => n.scope === 'system' && versionMatches(n.version, input.version),
        ) ||
        installs.some(
          (i) => i.pluginId === 'nodejs-system' && i.versionId === input.version && live(i),
        );
    else if (input.scope === 'app')
      throw AppError.validation([{ path: 'scope', message: 'php has no app-scoped runtime' }]);
    else
      present =
        (facts?.php ?? []).some((p) => versionMatches(p.version, input.version)) ||
        installs.some((i) => i.pluginId === 'php-fpm' && i.versionId === input.version && live(i));
    if (!present)
      throw AppError.validation(
        [
          {
            path: 'version',
            message: `${input.runtime} ${input.version} (${input.scope}) is not present on the application's server`,
          },
        ],
        'Runtime not present',
      );
    const prev = await this.prisma.runtimeBinding.findUnique({ where: { applicationId } });
    const row = await this.prisma.$transaction(async (tx) => {
      const r = await tx.runtimeBinding.upsert({
        where: { applicationId },
        create: {
          id: uuidv7(),
          applicationId,
          serverId: app.serverId,
          runtime: input.runtime,
          version: input.version,
          scope: input.scope,
          createdBy: user.id,
        },
        update: { runtime: input.runtime, version: input.version, scope: input.scope },
      });
      await this.audit.record(
        {
          actorId: user.id,
          action: 'runtime.binding.set',
          targetType: 'application',
          targetId: applicationId,
          result: 'success',
          metadata: {
            serverId: app.serverId,
            runtime: input.runtime,
            version: input.version,
            scope: input.scope,
            previous: prev
              ? { runtime: prev.runtime, version: prev.version, scope: prev.scope }
              : null,
          },
        },
        tx,
      );
      return r;
    });
    return this.bindingView(row, app.name, installs);
  }
}
