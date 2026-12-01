import {
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpCode,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  Query,
  Req,
} from '@nestjs/common';
import {
  ERROR_CODES,
  MCP_LIMITS,
  MCP_PROTOCOL_VERSIONS,
  MCP_SECRET_PREFIXES,
  MCP_SERVICE_CLIENT_ID,
  MCP_TOOLS,
  STEP_UP_HEADER,
  createAiPolicySchema,
  createMcpClientSchema,
  mcpInvocationResultSchema,
  updateAiPolicySchema,
  updateMcpClientSchema,
  type AiPolicyMode,
  type CreateAiPolicyInput,
  type CreateMcpClientInput,
  type McpClientKind,
  type McpClientStatus,
  type McpEnvironment,
  type McpInvocationResultInput,
  type McpScope,
  type McpSelfResponse,
  type McpServerInfo,
  type McpToolCatalogEntry,
  type McpToolName,
  type UpdateAiPolicyInput,
  type UpdateMcpClientInput,
} from '@ppanel/shared-contracts';
import type { Request } from 'express';
import { AuditService } from '../audit/audit.service';
import { AuthService } from '../auth/auth.service';
import { AuthzService } from '../auth/authz.service';
import { hashPassword } from '../auth/password';
import { AppError } from '../common/app-error';
import { randomToken } from '../common/crypto';
import { CurrentUser, RequirePermission } from '../common/decorators';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { parseQuery } from '../common/query-builder';
import { ZodPipe } from '../common/zod.pipe';
import { McpClientsService } from './mcp-clients.service';
import { McpInvocationsService } from './mcp-invocations.service';
import { McpKeysService } from './mcp-keys.service';
import { McpPoliciesService } from './mcp-policies.service';
import { McpRightsService } from './mcp-rights.service';
import { McpTimelineService } from './mcp-timeline.service';
import { OAuthService } from './oauth.service';

const uuid = new ParseUUIDPipe();
const STEP_UP = STEP_UP_HEADER.toLowerCase();

/** P13 MCP admin API (ai.admin; step-up for every change), effective rights and invocations. */
@Controller()
export class McpController {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clients: McpClientsService,
    private readonly policies: McpPoliciesService,
    private readonly invocations: McpInvocationsService,
    private readonly rights: McpRightsService,
    private readonly keys: McpKeysService,
    private readonly timeline: McpTimelineService,
    private readonly auth: AuthService,
    private readonly audit: AuditService,
    private readonly oauth: OAuthService,
    private readonly authz: AuthzService,
  ) {}

  /** Human principal holding a GLOBAL binding with `perm` (AI administration is never scoped). */
  private human(
    user: AuthUser,
    stepUp?: string | null,
    perm: 'ai.admin' | 'audit.read' = 'ai.admin',
  ): void {
    if (user.mcp) throw AppError.forbidden('Not available to AI clients', ERROR_CODES.SCOPE_DENIED);
    if (!this.authz.can(user, perm)) throw AppError.forbidden();
    if (stepUp !== null) this.auth.assertStepUp(user, stepUp);
  }

  // ---------------------------------------------------------------- MCP principal (exchanged token)

  /** Effective rights of the calling exchanged token (MCP server: tools/list, policy modes). */
  @Get('mcp/self')
  async self(@CurrentUser() user: AuthUser): Promise<McpSelfResponse> {
    const m = user.mcp;
    if (!m) throw AppError.forbidden('Only MCP tokens have effective MCP rights');
    const client = await this.prisma.mcpClient.findUniqueOrThrow({ where: { id: m.clientId } });
    const owner = await this.rights.loadOwner(m.ownerId);
    return {
      client: {
        id: client.id,
        name: client.name,
        kind: client.kind as McpClientKind,
        status: client.status as McpClientStatus,
      },
      owner: { id: m.ownerId, label: owner?.displayName ?? null },
      scopes: m.scopes as McpScope[],
      environments: m.environments as McpEnvironment[],
      serverGroupIds: m.serverGroupIds,
      allowedTools: this.rights.allowedToolsFor(m.scopes, user.bindings, m.environments),
      policies: (await this.policies.forClient(m.clientId)).map((p) => ({
        environment: p.environment as McpEnvironment,
        applicationId: p.applicationId,
        mode: p.mode as AiPolicyMode,
        tools: p.tools as McpToolName[],
      })),
      token: { tool: m.tool, invocationId: m.invocationId, expiresAt: m.expiresAt.toISOString() },
    };
  }

  /** The MCP server reports the tool-level outcome of the current invocation (can only worsen it). */
  @Post('mcp/invocations/current/result')
  @HttpCode(200)
  async reportResult(
    @CurrentUser() user: AuthUser,
    @Body(new ZodPipe(mcpInvocationResultSchema)) body: McpInvocationResultInput,
  ) {
    if (!user.mcp) throw AppError.forbidden('Only MCP tokens report invocation results');
    await this.invocations.report(user.mcp.invocationId, body.outcome, body.errorCode);
    return this.invocations.get(user.mcp.invocationId);
  }

  // ---------------------------------------------------------------- clients

  @Get('mcp/clients')
  @RequirePermission('ai.admin')
  listClients(@CurrentUser() user: AuthUser) {
    this.human(user, null);
    return this.clients.list();
  }

  @Post('mcp/clients')
  @RequirePermission('ai.admin')
  createClient(
    @CurrentUser() user: AuthUser,
    @Body(new ZodPipe(createMcpClientSchema)) body: CreateMcpClientInput,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    this.human(user, stepUp);
    return this.clients.create(user, body);
  }

  @Get('mcp/clients/:id')
  @RequirePermission('ai.admin')
  getClient(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    this.human(user, null);
    return this.clients.get(id);
  }

  @Patch('mcp/clients/:id')
  @RequirePermission('ai.admin')
  updateClient(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(updateMcpClientSchema)) body: UpdateMcpClientInput,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    this.human(user, stepUp);
    return this.clients.update(user, id, body);
  }

  @Post('mcp/clients/:id/rotate-secret')
  @HttpCode(200)
  @RequirePermission('ai.admin')
  rotateSecret(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    this.human(user, stepUp);
    return this.clients.rotateSecret(user, id);
  }

  @Post('mcp/clients/:id/disable')
  @HttpCode(200)
  @RequirePermission('ai.admin')
  disable(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    this.human(user, stepUp);
    return this.clients.setStatus(user, id, 'disabled');
  }

  @Post('mcp/clients/:id/enable')
  @HttpCode(200)
  @RequirePermission('ai.admin')
  enable(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    this.human(user, stepUp);
    return this.clients.setStatus(user, id, 'active');
  }

  @Post('mcp/clients/:id/revoke')
  @HttpCode(200)
  @RequirePermission('ai.admin')
  revoke(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    this.human(user, stepUp);
    return this.clients.setStatus(user, id, 'revoked');
  }

  // ---------------------------------------------------------------- policies

  @Get('mcp/policies')
  @RequirePermission('ai.admin')
  listPolicies(@CurrentUser() user: AuthUser, @Query('clientId') clientId?: string) {
    this.human(user, null);
    if (clientId !== undefined && !/^[0-9a-f-]{36}$/i.test(clientId))
      throw AppError.badRequest('clientId must be a UUID');
    return this.policies.list(clientId);
  }

  @Post('mcp/policies')
  @RequirePermission('ai.admin')
  createPolicy(
    @CurrentUser() user: AuthUser,
    @Body(new ZodPipe(createAiPolicySchema)) body: CreateAiPolicyInput,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    this.human(user, stepUp);
    return this.policies.create(user, body);
  }

  @Patch('mcp/policies/:id')
  @RequirePermission('ai.admin')
  updatePolicy(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(updateAiPolicySchema)) body: UpdateAiPolicyInput,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    this.human(user, stepUp);
    return this.policies.update(user, id, body);
  }

  @Delete('mcp/policies/:id')
  @HttpCode(204)
  @RequirePermission('ai.admin')
  async deletePolicy(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    this.human(user, stepUp);
    await this.policies.remove(user, id);
  }

  // ---------------------------------------------------------------- server info, catalog, invocations, keys

  /** Connection facts for the AI & MCP → Connections tab (no credentials). */
  @Get('mcp/server-info')
  @RequirePermission('fleet.read')
  async serverInfo(@CurrentUser() user: AuthUser): Promise<McpServerInfo> {
    if (user.mcp) throw AppError.forbidden('Not available to AI clients', ERROR_CODES.SCOPE_DENIED);
    const last = await this.prisma.mcpToolInvocation.findFirst({
      where: { outcome: 'ok' },
      orderBy: { createdAt: 'desc' },
      select: { createdAt: true },
    });
    const recent = !!last && Date.now() - last.createdAt.getTime() < 15 * 60_000;
    return {
      endpointUrl: this.oauth.resource,
      resource: this.oauth.resource,
      issuer: this.keys.issuer,
      protocolVersions: [...MCP_PROTOCOL_VERSIONS],
      transport: 'streamable-http',
      authMethods: ['oauth_client_credentials', 'oauth_authorization_code_pkce'],
      status: recent ? 'reachable' : 'unknown',
      lastVerifiedAt: last?.createdAt.toISOString() ?? null,
      limits: { ...MCP_LIMITS },
    };
  }

  @Get('mcp/tools')
  @RequirePermission('ai.admin')
  async tools(
    @CurrentUser() user: AuthUser,
    @Query('clientId') clientId?: string,
  ): Promise<McpToolCatalogEntry[]> {
    this.human(user, null);
    if (!clientId) return MCP_TOOLS.map((t) => ({ ...t }));
    if (!/^[0-9a-f-]{36}$/i.test(clientId)) throw AppError.badRequest('clientId must be a UUID');
    const c = await this.prisma.mcpClient.findUnique({ where: { id: clientId } });
    if (!c) throw AppError.notFound('MCP client');
    const owner = await this.rights.loadOwner(c.ownerUserId);
    const allowed =
      owner && c.status === 'active'
        ? this.rights.allowedToolsFor(c.scopes, owner.bindings, c.environments)
        : [];
    return MCP_TOOLS.map((t) => ({ ...t, allowed: allowed.includes(t.name) }));
  }

  @Get('mcp/invocations')
  @RequirePermission('audit.read')
  listInvocations(@CurrentUser() user: AuthUser, @Req() req: Request) {
    this.human(user, null, 'audit.read');
    return this.invocations.list(
      parseQuery(req.originalUrl, { sortable: ['createdAt'], defaultSort: 'createdAt' }),
    );
  }

  @Get('mcp/invocations/:id')
  @RequirePermission('audit.read')
  getInvocation(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    this.human(user, null, 'audit.read');
    return this.invocations.get(id);
  }

  @Get('deployments/:id/ai-timeline')
  @RequirePermission('apps.read')
  aiTimeline(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.timeline.forDeployment(user, id);
  }

  @Get('mcp/signing-keys')
  @RequirePermission('ai.admin')
  signingKeys(@CurrentUser() user: AuthUser) {
    this.human(user, null);
    return this.keys.list();
  }

  @Post('mcp/signing-keys/rotate')
  @HttpCode(200)
  @RequirePermission('ai.admin')
  async rotateKeys(@CurrentUser() user: AuthUser, @Headers(STEP_UP) stepUp: string | undefined) {
    this.human(user, stepUp);
    const r = await this.keys.rotate();
    await this.audit.record({
      actorId: user.id,
      action: 'mcp.signing_key.rotate',
      targetType: 'mcp_signing_key',
      targetId: r.kid,
      result: 'success',
    });
    return r;
  }

  /** Admin-set MCP service credential (shown once). PPANEL_MCP_SERVICE_SECRET, when set, wins at boot. */
  @Post('mcp/service/rotate-secret')
  @HttpCode(200)
  @RequirePermission('ai.admin')
  async rotateServiceSecret(
    @CurrentUser() user: AuthUser,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    this.human(user, stepUp);
    const secret = `${MCP_SECRET_PREFIXES.serviceSecret}${randomToken(32)}`;
    const secretHash = await hashPassword(secret);
    await this.prisma.mcpService.upsert({
      where: { id: MCP_SERVICE_CLIENT_ID },
      create: { id: MCP_SERVICE_CLIENT_ID, secretHash, source: 'admin' },
      update: { secretHash, source: 'admin' },
    });
    this.oauth.resetServiceCache();
    await this.audit.record({
      actorId: user.id,
      action: 'mcp.service.rotate_secret',
      targetType: 'mcp_service',
      targetId: MCP_SERVICE_CLIENT_ID,
      result: 'success',
    });
    return { clientId: MCP_SERVICE_CLIENT_ID, clientSecret: secret };
  }
}
