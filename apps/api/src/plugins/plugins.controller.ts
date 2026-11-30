import {
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  Param,
  ParseUUIDPipe,
  Post,
  Req,
} from '@nestjs/common';
import {
  approveDatabaseOperationSchema,
  approvePluginPlanSchema,
  type CreateManagedDatabaseBackupPolicyInput,
  createManagedDatabaseBackupPolicySchema,
  type CreateManagedDatabaseInput,
  createManagedDatabaseSchema,
  type CreatePluginPlanInput,
  createPluginPlanSchema,
  type DropManagedDatabaseInput,
  dropManagedDatabaseSchema,
  type ExecutePluginPlanInput,
  executePluginPlanSchema,
  PLUGIN_ID_RE,
  rotateManagedDatabaseSchema,
  type RuntimeBindingInput,
  runtimeBindingSchema,
  STEP_UP_HEADER,
} from '@ppanel/shared-contracts';
import type { Request } from 'express';
import { AppError } from '../common/app-error';
import { CurrentUser, RequirePermission } from '../common/decorators';
import type { AuthUser } from '../common/principal';
import { parseQuery } from '../common/query-builder';
import { ZodPipe } from '../common/zod.pipe';
import { DatabasesService } from './databases.service';
import { PluginPlansService } from './plans.service';
import { PluginsService } from './plugins.service';
import { RuntimesService } from './runtimes.service';

const uuid = new ParseUUIDPipe();
const STEP_UP = STEP_UP_HEADER.toLowerCase();

const pluginId = (id: string): string => {
  if (!PLUGIN_ID_RE.test(id)) throw AppError.notFound('Plugin');
  return id;
};

/**
 * P12 plugins, runtimes and databases (docs/P12_PLUGINS_CONTRACT.md §1–§4). Coarse permissions
 * here; server scope (404 out of scope), step-up, approvals and approver ≠ creator in the services.
 */
@Controller()
export class PluginsController {
  constructor(
    private readonly plugins: PluginsService,
    private readonly plans: PluginPlansService,
    private readonly runtimes: RuntimesService,
    private readonly databases: DatabasesService,
  ) {}

  // ---------------------------------------------------------------- catalog (§1)

  @Get('plugins')
  @RequirePermission('fleet.read')
  list(@CurrentUser() user: AuthUser, @Req() req: Request) {
    return this.plugins.list(
      user,
      parseQuery(req.originalUrl, { sortable: ['id'], defaultSort: 'id' }),
    );
  }

  @Post('plugins/reload')
  @HttpCode(200)
  @RequirePermission('plugins.install')
  reload(@CurrentUser() user: AuthUser, @Headers(STEP_UP) stepUp: string | undefined) {
    return this.plugins.reload(user, stepUp);
  }

  @Get('plugins/:id')
  @RequirePermission('fleet.read')
  get(@CurrentUser() user: AuthUser, @Param('id') id: string) {
    return this.plugins.get(user, pluginId(id));
  }

  // ---------------------------------------------------------------- plans (§2)

  @Post('plugins/:id/plans')
  @HttpCode(201)
  @RequirePermission('plugins.install')
  createPlan(
    @CurrentUser() user: AuthUser,
    @Param('id') id: string,
    @Body(new ZodPipe(createPluginPlanSchema)) body: CreatePluginPlanInput,
  ) {
    return this.plans.create(user, pluginId(id), body);
  }

  @Get('plugin-plans/:id')
  @RequirePermission('fleet.read')
  plan(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.plans.get(user, id);
  }

  @Post('plugin-plans/:id/approve')
  @HttpCode(200)
  @RequirePermission('approvals.decide')
  approvePlan(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(approvePluginPlanSchema)) body: { planHash?: string },
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.plans.approve(user, id, body.planHash, stepUp);
  }

  @Post('plugin-plans/:id/execute')
  @HttpCode(202)
  @RequirePermission('plugins.install')
  executePlan(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(executePluginPlanSchema)) body: ExecutePluginPlanInput,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.plans.execute(user, id, body.planHash, stepUp, body.acknowledgedWarnings);
  }

  @Get('plugin-operations/:id')
  @RequirePermission('fleet.read')
  operation(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.plugins.getOperation(user, id);
  }

  @Get('servers/:id/plugins')
  @RequirePermission('fleet.read')
  serverPlugins(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.plugins.serverPlugins(user, id);
  }

  // ---------------------------------------------------------------- runtimes (§3)

  @Get('servers/:id/runtimes')
  @RequirePermission('fleet.read')
  serverRuntimes(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.runtimes.serverRuntimes(user, id);
  }

  @Post('applications/:id/runtime-binding')
  @HttpCode(200)
  @RequirePermission('apps.deploy')
  bindRuntime(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(runtimeBindingSchema)) body: RuntimeBindingInput,
  ) {
    return this.runtimes.setBinding(user, id, body);
  }

  // ---------------------------------------------------------------- databases (§4)

  @Get('servers/:id/databases')
  @RequirePermission('fleet.read')
  serverDatabases(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.databases.serverDatabases(user, id);
  }

  @Get('database-instances/:id/databases')
  @RequirePermission('fleet.read')
  instanceDatabases(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.databases.listDatabases(user, id);
  }

  @Post('database-instances/:id/databases')
  @HttpCode(202)
  @RequirePermission('db.manage')
  createDatabase(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(createManagedDatabaseSchema)) body: CreateManagedDatabaseInput,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.databases.create(user, id, body, stepUp);
  }

  @Post('managed-databases/:id/rotate')
  @HttpCode(202)
  @RequirePermission('db.manage')
  rotate(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(rotateManagedDatabaseSchema)) _body: Record<string, never>,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.databases.rotate(user, id, stepUp);
  }

  @Post('managed-databases/:id/drop')
  @HttpCode(202)
  @RequirePermission('db.manage')
  drop(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(dropManagedDatabaseSchema)) body: DropManagedDatabaseInput,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.databases.drop(user, id, body, stepUp);
  }

  @Post('managed-databases/:id/backup-policy')
  @HttpCode(201)
  @RequirePermission('db.manage')
  backupPolicy(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(createManagedDatabaseBackupPolicySchema))
    body: CreateManagedDatabaseBackupPolicyInput,
  ) {
    return this.databases.createBackupPolicy(user, id, body);
  }

  @Get('database-operations/:id')
  @RequirePermission('fleet.read')
  dbOperation(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.databases.getOperation(user, id);
  }

  @Post('database-operations/:id/approve')
  @HttpCode(200)
  @RequirePermission('approvals.decide')
  approveDbOperation(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(approveDatabaseOperationSchema)) body: { planHash?: string },
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.databases.approveOperation(user, id, body.planHash, stepUp);
  }
}
