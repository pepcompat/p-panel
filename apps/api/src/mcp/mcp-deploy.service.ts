import { Injectable } from '@nestjs/common';
import {
  DEPLOYMENT_ACTIVE_STATUSES,
  ERROR_CODES,
  isDigestPinned,
  type CreateDeploymentInput,
  type Deployment,
  type McpDeployResult,
} from '@ppanel/shared-contracts';
import { AuditService } from '../audit/audit.service';
import { AuthzService } from '../auth/authz.service';
import { AppError } from '../common/app-error';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { ApplicationsService } from '../discovery/applications.service';
import { serverScope } from '../discovery/p3-common';
import { ComposeAppsService } from '../deploy/compose-apps.service';
import { DeploymentsService } from '../deploy/deployments.service';
import {
  McpIdempotencyService,
  deploymentIdemKey,
  requireIdemKey,
} from './mcp-idempotency.service';
import { McpInvocationsService } from './mcp-invocations.service';
import { McpPoliciesService } from './mcp-policies.service';

const ACTIVE = [...DEPLOYMENT_ACTIVE_STATUSES] as string[];

/** Required scope for a deploy/rollback in `environment` (§5). */
export function deployScopeFor(environment: string): 'deploy:uat' | 'deploy:production:request' {
  return environment === 'production' ? 'deploy:production:request' : 'deploy:uat';
}

type Out = { status: number; body: McpDeployResult };

/**
 * §5 AI deploy flow for MCP principals on POST /applications/:id/deployments and /rollback:
 * scope per environment, AI automation policy (active / dry_run / disabled → POLICY_DENIED),
 * idempotency (client, tool, key), ALREADY_DEPLOYED, superseding its own pending request, then the
 * SAME DeploymentsService path as humans (preflight, locks, production → awaiting_approval + request).
 */
@Injectable()
export class McpDeployService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly apps: ApplicationsService,
    private readonly composeApps: ComposeAppsService,
    private readonly deployments: DeploymentsService,
    private readonly policies: McpPoliciesService,
    private readonly idem: McpIdempotencyService,
    private readonly invocations: McpInvocationsService,
    private readonly audit: AuditService,
    private readonly authz: AuthzService,
  ) {}

  private async gate(user: AuthUser, appId: string, tool: string) {
    const app = await this.apps.load(user, appId);
    const env = app.server.environment;
    const need = deployScopeFor(env);
    if (!user.mcp!.scopes.includes(need) || !user.mcp!.environments.includes(env)) {
      await this.audit.record({
        actorId: user.id,
        action: 'mcp.tool.denied',
        targetType: 'application',
        targetId: appId,
        result: 'denied',
        metadata: { tool, environment: env, requiredScope: need },
      });
      throw AppError.forbidden(`${tool} in ${env} requires the ${need} scope`);
    }
    if (!this.authz.can(user, 'apps.deploy', serverScope(app.server))) throw AppError.forbidden();
    const mode = await this.policies.enforce(user, env, appId, tool);
    return { app, env, mode };
  }

  private async approvalOf(d: { id: string; status: string }) {
    if (d.status !== 'awaiting_approval') return null;
    const r = await this.prisma.approvalRequest.findFirst({
      where: { subjectType: 'deployment', subjectId: d.id, status: 'pending' },
      orderBy: { createdAt: 'desc' },
    });
    return r ? { approvalId: r.id, expiresAt: r.expiresAt.toISOString() } : null;
  }

  private async finish(user: AuthUser, d: Deployment): Promise<McpDeployResult> {
    const jobId = d.steps.find((s) => s.jobId)?.jobId ?? null;
    await this.invocations.attach(user.mcp!.invocationId, {
      resourceType: 'deployment',
      resourceId: d.id,
      jobId,
    });
    return { dryRun: false, deployment: d, requiredApproval: await this.approvalOf(d) };
  }

  async create(
    user: AuthUser,
    appId: string,
    body: CreateDeploymentInput,
    rawKey: string | undefined,
  ): Promise<Out> {
    const tool = 'w3_deployment_create';
    const key = requireIdemKey(rawKey);
    const clientId = user.mcp!.clientId;
    const hash = McpIdempotencyService.hash({ appId, body });
    const hit = await this.idem.lookup(clientId, tool, key, hash);
    if (hit)
      return { status: hit.status, body: { ...(hit.result as McpDeployResult), replayed: true } };

    const { app, env, mode } = await this.gate(user, appId, tool);
    let input = body;
    if (body.buildId && app.kind !== 'compose') {
      if (body.image) throw AppError.badRequest('Give either image or buildId, not both');
      const b = await this.deployments.imageOfBuild(appId, body.buildId);
      input = {
        ...body,
        buildId: undefined,
        image: b.image,
        sourceRef: body.sourceRef ?? b.sourceRef,
      };
    }
    const commitSha = input.sourceRef?.commitSha ?? null;

    // §5 T4: a commit / digest already deploying or deployed → the existing deployment, no duplicate
    const container = await this.prisma.containerApp.findUnique({
      where: { applicationId: appId },
    });
    const or = [
      ...(commitSha ? [{ commitSha }] : []),
      ...(input.image ? [{ image: input.image }] : []),
    ];
    if (or.length) {
      const existing = await this.prisma.deployment.findFirst({
        where: {
          applicationId: appId,
          OR: or,
          AND: [
            {
              OR: [
                { status: { in: ACTIVE } },
                ...(container?.currentDeploymentId ? [{ id: container.currentDeploymentId }] : []),
              ],
            },
          ],
        },
        orderBy: { createdAt: 'desc' },
      });
      if (existing)
        throw AppError.conflict(
          'This commit / image is already deploying or deployed',
          ERROR_CODES.ALREADY_DEPLOYED,
          { deploymentId: existing.id, status: existing.status },
        );
    }

    if (mode === 'dry_run') {
      const pre = await this.deployments.runPreflight(user, appId, input.image);
      const out: McpDeployResult = {
        dryRun: true,
        plan: {
          applicationId: appId,
          environment: env,
          image: input.image ?? '',
          planHash: pre.planHash ?? '',
          approvalRequired: pre.approvalRequired,
          preflightOk: pre.ok,
          checks: pre.checks,
        },
      };
      return this.idem.store(clientId, tool, key, hash, { status: 200, result: out }).then((r) => ({
        status: r.status,
        body: r.result as McpDeployResult,
      }));
    }
    if (input.image !== undefined && app.kind !== 'compose' && !isDigestPinned(input.image))
      throw new AppError(422, ERROR_CODES.IMAGE_NOT_PINNED, 'image must be pinned by digest');

    // a newer request from the same client supersedes its own pending (awaiting approval) one
    const pending = await this.prisma.deployment.findFirst({
      where: { applicationId: appId, status: 'awaiting_approval', createdBy: clientId },
    });
    if (pending)
      await this.deployments.cancelForEngine(
        pending.id,
        { id: null, label: 'a superseding AI request', code: 'SUPERSEDED' },
        'superseded',
      );

    const r = await this.composeApps.deploy(
      user,
      appId,
      input,
      deploymentIdemKey(clientId, tool, key),
    );
    const out = await this.finish(user, r.deployment);
    const stored = await this.idem.store(clientId, tool, key, hash, {
      status: r.created ? 202 : 200,
      result: out,
    });
    return { status: stored.status, body: stored.result as McpDeployResult };
  }

  async rollback(
    user: AuthUser,
    appId: string,
    reason: string | undefined,
    rawKey: string | undefined,
  ): Promise<Out> {
    const tool = 'w3_deployment_rollback';
    const key = requireIdemKey(rawKey);
    const clientId = user.mcp!.clientId;
    const hash = McpIdempotencyService.hash({ appId, reason: reason ?? null });
    const hit = await this.idem.lookup(clientId, tool, key, hash);
    if (hit)
      return { status: hit.status, body: { ...(hit.result as McpDeployResult), replayed: true } };
    const { env, mode } = await this.gate(user, appId, tool);
    if (mode === 'dry_run') {
      const c = await this.prisma.containerApp.findUnique({ where: { applicationId: appId } });
      const prev = c?.previousDeploymentId
        ? await this.prisma.deployment.findUnique({ where: { id: c.previousDeploymentId } })
        : null;
      const out: McpDeployResult = {
        dryRun: true,
        plan: {
          applicationId: appId,
          environment: env,
          image: prev?.image ?? '',
          planHash: '',
          approvalRequired: env === 'production',
          preflightOk: !!prev,
          checks: [],
        },
      };
      const s = await this.idem.store(clientId, tool, key, hash, { status: 200, result: out });
      return { status: s.status, body: s.result as McpDeployResult };
    }
    const r = await this.composeApps.rollback(user, appId, reason);
    const out = await this.finish(user, r.deployment);
    const s = await this.idem.store(clientId, tool, key, hash, { status: 202, result: out });
    return { status: s.status, body: s.result as McpDeployResult };
  }
}
