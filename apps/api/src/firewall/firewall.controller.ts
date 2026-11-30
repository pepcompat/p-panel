import {
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpCode,
  Param,
  ParseIntPipe,
  ParseUUIDPipe,
  Post,
  Query,
  Req,
} from '@nestjs/common';
import {
  approveFirewallRolloutSchema,
  type CreateFirewallAssignmentInput,
  createFirewallAssignmentSchema,
  type CreateFirewallPolicyInput,
  createFirewallPolicySchema,
  type CreateFirewallRolloutInput,
  createFirewallRolloutSchema,
  type CreateFirewallVersionInput,
  createFirewallVersionSchema,
  firewallDiffQuerySchema,
  firewallWriteToggleSchema,
  type ReviewFirewallDriftInput,
  reviewFirewallDriftSchema,
  startFirewallRolloutSchema,
  type StartFirewallRolloutInput,
  STEP_UP_HEADER,
  type ValidateFirewallInput,
  validateFirewallSchema,
} from '@ppanel/shared-contracts';
import type { Request } from 'express';
import { CurrentUser, RequirePermission } from '../common/decorators';
import type { AuthUser } from '../common/principal';
import { parseQuery } from '../common/query-builder';
import { ZodPipe } from '../common/zod.pipe';
import { FirewallService } from './firewall.service';
import { FirewallRolloutsService } from './rollouts.service';

const uuid = new ParseUUIDPipe();
const STEP_UP = STEP_UP_HEADER.toLowerCase();

/**
 * P11 firewall API (docs/P11_FIREWALL_CONTRACT.md §4–§7). Coarse permissions here; server scope
 * (404 out of scope), global-object writes, step-up and approver ≠ creator in the services.
 */
@Controller()
export class FirewallController {
  constructor(
    private readonly firewall: FirewallService,
    private readonly rollouts: FirewallRolloutsService,
  ) {}

  // ---------------------------------------------------------------- servers (§4)

  @Get('firewall/servers')
  @RequirePermission('fleet.read')
  servers(@CurrentUser() user: AuthUser, @Req() req: Request) {
    return this.firewall.listServers(
      user,
      parseQuery(req.originalUrl, { sortable: ['name', 'createdAt'], defaultSort: 'name' }),
    );
  }

  @Get('firewall/servers/:id')
  @RequirePermission('fleet.read')
  server(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.firewall.serverView(user, id);
  }

  @Post('firewall/servers/:id/inspect')
  @HttpCode(202)
  @RequirePermission('policies.manage')
  inspect(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.firewall.inspect(user, id);
  }

  @Post('firewall/servers/:id/drift/review')
  @HttpCode(200)
  @RequirePermission('policies.manage')
  reviewDrift(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(reviewFirewallDriftSchema)) body: ReviewFirewallDriftInput,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.firewall.reviewDrift(user, id, body.note, stepUp);
  }

  // ---------------------------------------------------------------- policies + versions

  @Get('firewall/policies')
  @RequirePermission('fleet.read')
  policies(@Req() req: Request) {
    return this.firewall.listPolicies(
      parseQuery(req.originalUrl, { sortable: ['name', 'createdAt'], defaultSort: 'createdAt' }),
    );
  }

  @Post('firewall/policies')
  @HttpCode(201)
  @RequirePermission('policies.manage')
  createPolicy(
    @CurrentUser() user: AuthUser,
    @Body(new ZodPipe(createFirewallPolicySchema)) body: CreateFirewallPolicyInput,
  ) {
    return this.firewall.createPolicy(user, body);
  }

  @Get('firewall/policies/:id')
  @RequirePermission('fleet.read')
  policy(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.firewall.getPolicy(user, id);
  }

  @Post('firewall/policies/:id/versions')
  @HttpCode(201)
  @RequirePermission('policies.manage')
  createVersion(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(createFirewallVersionSchema)) body: CreateFirewallVersionInput,
  ) {
    return this.firewall.createVersion(user, id, body);
  }

  @Get('firewall/policies/:id/versions/:version')
  @RequirePermission('fleet.read')
  version(@Param('id', uuid) id: string, @Param('version', ParseIntPipe) version: number) {
    return this.firewall.getVersion(id, version);
  }

  @Get('firewall/policies/:id/diff')
  @RequirePermission('fleet.read')
  diff(
    @Param('id', uuid) id: string,
    @Query(new ZodPipe(firewallDiffQuerySchema)) q: { from: number; to: number },
  ) {
    return this.firewall.diff(id, q.from, q.to);
  }

  @Post('firewall/policies/:id/archive')
  @HttpCode(200)
  @RequirePermission('policies.manage')
  archive(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.firewall.archive(user, id);
  }

  @Post('firewall/policies/:id/assignments')
  @HttpCode(201)
  @RequirePermission('policies.manage')
  assign(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(createFirewallAssignmentSchema)) body: CreateFirewallAssignmentInput,
  ) {
    return this.firewall.addAssignment(user, id, body);
  }

  @Delete('firewall/assignments/:id')
  @HttpCode(204)
  @RequirePermission('policies.manage')
  async unassign(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string): Promise<void> {
    await this.firewall.removeAssignment(user, id);
  }

  // ---------------------------------------------------------------- validate (§5)

  @Post('firewall/validate')
  @HttpCode(200)
  @RequirePermission('fleet.read')
  validate(
    @CurrentUser() user: AuthUser,
    @Body(new ZodPipe(validateFirewallSchema)) body: ValidateFirewallInput,
  ) {
    return this.firewall.validate(user, body);
  }

  // ---------------------------------------------------------------- rollouts (§6)

  @Get('firewall/rollouts')
  @RequirePermission('fleet.read')
  listRollouts(@CurrentUser() user: AuthUser, @Req() req: Request) {
    return this.rollouts.list(
      user,
      parseQuery(req.originalUrl, { sortable: ['createdAt', 'status'], defaultSort: 'createdAt' }),
    );
  }

  @Post('firewall/rollouts')
  @HttpCode(201)
  @RequirePermission('policies.manage')
  createRollout(
    @CurrentUser() user: AuthUser,
    @Body(new ZodPipe(createFirewallRolloutSchema)) body: CreateFirewallRolloutInput,
  ) {
    return this.rollouts.create(user, body);
  }

  @Get('firewall/rollouts/:id')
  @RequirePermission('fleet.read')
  rollout(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.rollouts.get(user, id);
  }

  @Post('firewall/rollouts/:id/approve')
  @HttpCode(200)
  @RequirePermission('approvals.decide')
  approve(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(approveFirewallRolloutSchema)) body: { planHash?: string },
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.rollouts.approve(user, id, body.planHash, stepUp);
  }

  @Post('firewall/rollouts/:id/start')
  @HttpCode(200)
  @RequirePermission('policies.manage')
  start(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(startFirewallRolloutSchema)) body: StartFirewallRolloutInput,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.rollouts.start(user, id, body.acknowledgedRisks, stepUp);
  }

  @Post('firewall/rollouts/:id/resume')
  @HttpCode(200)
  @RequirePermission('policies.manage')
  resume(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.rollouts.resume(user, id, stepUp);
  }

  @Post('firewall/rollouts/:id/retry')
  @HttpCode(200)
  @RequirePermission('policies.manage')
  retry(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.rollouts.retry(user, id, stepUp);
  }

  @Post('firewall/rollouts/:id/restore')
  @HttpCode(200)
  @RequirePermission('policies.manage')
  restore(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.rollouts.restore(user, id, stepUp);
  }

  @Post('firewall/rollouts/:id/cancel')
  @HttpCode(200)
  @RequirePermission('policies.manage')
  cancel(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.rollouts.cancel(user, id, stepUp);
  }

  // ---------------------------------------------------------------- DigitalOcean (§2, §6)

  @Get('firewall/cloud')
  @RequirePermission('fleet.read')
  cloud(@CurrentUser() user: AuthUser) {
    return this.firewall.listCloud(user);
  }

  @Post('provider-integrations/:id/firewall-write')
  @HttpCode(200)
  @RequirePermission('policies.manage')
  firewallWrite(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(firewallWriteToggleSchema)) body: { enabled: boolean },
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.firewall.setFirewallWrite(user, id, body.enabled, stepUp);
  }
}
