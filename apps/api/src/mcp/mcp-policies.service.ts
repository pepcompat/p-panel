import { Injectable } from '@nestjs/common';
import {
  ERROR_CODES,
  type AiAutomationPolicyView,
  type AiPolicyMode,
  type CreateAiPolicyInput,
  type McpEnvironment,
  type McpToolName,
  type UpdateAiPolicyInput,
} from '@ppanel/shared-contracts';
import type { AiAutomationPolicy } from '@prisma/client';
import { AuditService } from '../audit/audit.service';
import { AppError } from '../common/app-error';
import { uuidv7 } from '../common/ids';
import { isUniqueViolation, PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';

export type PolicyDecision =
  | { allowed: true; mode: 'active' | 'dry_run'; policyId: string }
  | { allowed: false; reason: string; policyId: string | null };

/**
 * Pure policy decision (unit-tested): the application-specific policy wins over the environment-wide
 * one; none → denied; `disabled` → denied; a non-empty `tools` list must contain the tool.
 */
export function decidePolicy(
  policies: Array<
    Pick<AiAutomationPolicy, 'id' | 'environment' | 'applicationId' | 'mode' | 'tools'>
  >,
  environment: string,
  applicationId: string,
  tool: string,
): PolicyDecision {
  const inEnv = policies.filter((p) => p.environment === environment);
  const p =
    inEnv.find((x) => x.applicationId === applicationId) ??
    inEnv.find((x) => x.applicationId === null);
  if (!p) return { allowed: false, reason: 'no_policy', policyId: null };
  if (p.mode === 'disabled') return { allowed: false, reason: 'policy_disabled', policyId: p.id };
  if (p.tools.length > 0 && !p.tools.includes(tool))
    return { allowed: false, reason: 'tool_not_in_policy', policyId: p.id };
  return { allowed: true, mode: p.mode as 'active' | 'dry_run', policyId: p.id };
}

export function policyView(p: AiAutomationPolicy): AiAutomationPolicyView {
  return {
    id: p.id,
    clientId: p.clientId,
    environment: p.environment as McpEnvironment,
    applicationId: p.applicationId,
    tools: p.tools as McpToolName[],
    mode: p.mode as AiPolicyMode,
    createdBy: p.createdBy,
    updatedAt: p.updatedAt.toISOString(),
  };
}

/** AI automation policies: managed only by humans (ai.admin + step-up); read-only to MCP via /mcp/self. */
@Injectable()
export class McpPoliciesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  async list(clientId?: string): Promise<AiAutomationPolicyView[]> {
    const rows = await this.prisma.aiAutomationPolicy.findMany({
      where: clientId ? { clientId } : {},
      orderBy: [{ clientId: 'asc' }, { environment: 'asc' }, { createdAt: 'asc' }],
    });
    return rows.map(policyView);
  }

  async forClient(clientId: string) {
    return this.prisma.aiAutomationPolicy.findMany({ where: { clientId } });
  }

  /** Throws 403 POLICY_DENIED unless a policy allows `tool` for (client, environment, app). */
  async enforce(
    user: AuthUser,
    environment: string,
    applicationId: string,
    tool: string,
  ): Promise<'active' | 'dry_run'> {
    const m = user.mcp!;
    const d = decidePolicy(await this.forClient(m.clientId), environment, applicationId, tool);
    if (d.allowed) return d.mode;
    await this.audit.record({
      actorId: m.clientId,
      action: 'mcp.tool.denied',
      targetType: 'application',
      targetId: applicationId,
      result: 'denied',
      metadata: { reason: d.reason, code: ERROR_CODES.POLICY_DENIED, environment, tool },
    });
    throw AppError.forbidden(
      `No active AI automation policy allows ${tool} in ${environment}`,
      ERROR_CODES.POLICY_DENIED,
    );
  }

  async create(user: AuthUser, input: CreateAiPolicyInput): Promise<AiAutomationPolicyView> {
    const client = await this.prisma.mcpClient.findUnique({ where: { id: input.clientId } });
    if (!client) throw AppError.notFound('MCP client');
    if (!client.environments.includes(input.environment))
      throw AppError.validation({ environment: ['not an environment of the client'] });
    if (input.applicationId) {
      const app = await this.prisma.application.findUnique({
        where: { id: input.applicationId },
        include: { server: { select: { environment: true } } },
      });
      if (!app) throw AppError.notFound('Application');
      if (app.server.environment !== input.environment)
        throw AppError.validation({ applicationId: ['application is in another environment'] });
    }
    try {
      const row = await this.prisma.aiAutomationPolicy.create({
        data: {
          id: uuidv7(),
          clientId: input.clientId,
          environment: input.environment,
          applicationId: input.applicationId ?? null,
          tools: input.tools,
          mode: input.mode,
          createdBy: user.id,
        },
      });
      await this.audit.record({
        actorId: user.id,
        action: 'mcp.policy.create',
        targetType: 'ai_automation_policy',
        targetId: row.id,
        result: 'success',
        metadata: { clientId: row.clientId, environment: row.environment, mode: row.mode },
      });
      return policyView(row);
    } catch (e) {
      if (isUniqueViolation(e))
        throw AppError.conflict('A policy for this client/environment/application exists');
      throw e;
    }
  }

  async update(user: AuthUser, id: string, input: UpdateAiPolicyInput) {
    const p = await this.prisma.aiAutomationPolicy.findUnique({ where: { id } });
    if (!p) throw AppError.notFound('Policy');
    const row = await this.prisma.aiAutomationPolicy.update({
      where: { id },
      data: {
        ...(input.tools ? { tools: input.tools } : {}),
        ...(input.mode ? { mode: input.mode } : {}),
      },
    });
    await this.audit.record({
      actorId: user.id,
      action: 'mcp.policy.update',
      targetType: 'ai_automation_policy',
      targetId: id,
      result: 'success',
      metadata: {
        from: { mode: p.mode, tools: p.tools },
        to: { mode: row.mode, tools: row.tools },
      },
    });
    return policyView(row);
  }

  async remove(user: AuthUser, id: string): Promise<void> {
    const p = await this.prisma.aiAutomationPolicy.findUnique({ where: { id } });
    if (!p) throw AppError.notFound('Policy');
    await this.prisma.aiAutomationPolicy.delete({ where: { id } });
    await this.audit.record({
      actorId: user.id,
      action: 'mcp.policy.delete',
      targetType: 'ai_automation_policy',
      targetId: id,
      result: 'success',
      metadata: { clientId: p.clientId, environment: p.environment, mode: p.mode },
    });
  }
}
