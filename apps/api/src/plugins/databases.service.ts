/**
 * P12 databases (§4): PostgreSQL instances (created from the postgresql adapter's install result),
 * managed databases + roles via db.postgres.* jobs, generated passwords (AES-256-GCM at rest; sent
 * to the agent only inside redacted job params; never in a response, audit row or log), production
 * approval + step-up, and P6 backup policies with a managed `postgres` target.
 */
import { Inject, Injectable, type OnModuleInit } from '@nestjs/common';
import {
  type BackupPolicy,
  type CreateManagedDatabaseBackupPolicyInput,
  type CreateManagedDatabaseInput,
  type DatabaseInstanceView,
  type DatabaseOperationAccepted,
  type DatabaseOperationKind,
  type DatabaseOperationStatus,
  type DatabaseOperationView,
  dbPostgresResultSchema,
  type DropManagedDatabaseInput,
  ERROR_CODES,
  type JobType,
  type ManagedDatabaseStatus,
  type ManagedDatabaseView,
  type ManagedPostgresBackupTarget,
  type ServerDatabasesView,
} from '@ppanel/shared-contracts';
import type {
  DatabaseCredentialRef,
  DatabaseInstance,
  DatabaseOperation,
  ManagedDatabase,
  Prisma,
  Server,
} from '@prisma/client';
import { AuditService } from '../audit/audit.service';
import { AuthService } from '../auth/auth.service';
import { AuthzService } from '../auth/authz.service';
import { BackupPoliciesService } from '../backup/backup-policies.service';
import { AppError } from '../common/app-error';
import { encryptSecret, sha256Hex, stableStringify } from '../common/crypto';
import { uuidv7 } from '../common/ids';
import { logger } from '../common/logger';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { APP_CONFIG, type AppConfig } from '../config/config';
import { serverScope } from '../discovery/p3-common';
import type { FinishedJob } from '../jobs/job-hooks';
import { JobHooks } from '../jobs/job-hooks';
import { JobsService } from '../jobs/jobs.service';
import { userLabels } from '../ssh/ssh-common';
import { generateDbPassword, openDbPassword, sealDbPassword } from './db-credentials';
import { json } from './plugins-common';

/** env key the agent reads the managed DB password from (P6 secrets call `env`). */
export const MANAGED_DB_PASSWORD_ENV = 'PPANEL_DB_PASSWORD';
const DB_JOB_TTL_SEC = 900;
const DB_JOB_TYPES = ['db.postgres.create', 'db.postgres.rotate', 'db.postgres.drop'] as const;

type DbWithRefs = ManagedDatabase & {
  credential: DatabaseCredentialRef;
  instance: DatabaseInstance;
};

export function dbOperationHash(input: {
  kind: DatabaseOperationKind;
  instanceId: string;
  managedDatabaseId: string;
  params: Record<string, unknown>;
}): string {
  return sha256Hex(stableStringify(input));
}

@Injectable()
export class DatabasesService implements OnModuleInit {
  constructor(
    private readonly prisma: PrismaService,
    private readonly authz: AuthzService,
    private readonly auth: AuthService,
    private readonly audit: AuditService,
    private readonly jobs: JobsService,
    private readonly hooks: JobHooks,
    private readonly policies: BackupPoliciesService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  onModuleInit(): void {
    for (const t of DB_JOB_TYPES) this.hooks.register(t, (j) => this.onJob(j));
    this.hooks.registerReconciler(() => this.reconcile());
  }

  // ---------------------------------------------------------------- access

  private async visibleServer(user: AuthUser, serverId: string, what: string): Promise<Server> {
    const s = await this.prisma.server.findUnique({ where: { id: serverId } });
    if (!s || !this.authz.can(user, 'fleet.read', serverScope(s))) throw AppError.notFound(what);
    return s;
  }

  private async loadInstance(user: AuthUser, id: string) {
    const inst = await this.prisma.databaseInstance.findUnique({ where: { id } });
    if (!inst) throw AppError.notFound('Database instance');
    const server = await this.visibleServer(user, inst.serverId, 'Database instance');
    return { inst, server };
  }

  private async loadDb(user: AuthUser, id: string) {
    const db = await this.prisma.managedDatabase.findUnique({
      where: { id },
      include: { credential: true, instance: true },
    });
    if (!db) throw AppError.notFound('Managed database');
    const server = await this.visibleServer(user, db.instance.serverId, 'Managed database');
    return { db, server };
  }

  private async enforceManage(user: AuthUser, server: Server, action: string, targetId: string) {
    await this.authz.enforce(user, 'db.manage', serverScope(server), {
      action,
      targetType: 'managed_database',
      targetId,
    });
    if (server.status === 'revoked')
      throw AppError.conflict('Server is revoked', ERROR_CODES.SERVER_REVOKED);
  }

  // ---------------------------------------------------------------- views

  private instanceView(
    i: DatabaseInstance,
    serverName: string | null,
    databases: number,
  ): DatabaseInstanceView {
    return {
      id: i.id,
      serverId: i.serverId,
      serverName,
      engine: 'postgresql',
      version: i.version,
      port: i.port,
      bind: i.bind as 'localhost' | 'private',
      listenAddress: i.listenAddress,
      status: i.status as DatabaseInstanceView['status'],
      pluginInstallationId: i.pluginInstallationId,
      databases,
      createdAt: i.createdAt.toISOString(),
    };
  }

  private opView(
    user: AuthUser | null,
    o: DatabaseOperation,
    labels: Map<string, string>,
    canApprove: boolean,
  ): DatabaseOperationView {
    return {
      id: o.id,
      kind: o.kind as DatabaseOperationKind,
      instanceId: o.instanceId,
      managedDatabaseId: o.managedDatabaseId,
      status: o.status as DatabaseOperationStatus,
      planHash: o.planHash,
      approvalRequired: o.approvalRequired,
      approvedBy: o.approvedBy,
      approvedByLabel: o.approvedBy ? (labels.get(o.approvedBy) ?? null) : null,
      createdBy: o.createdBy,
      createdByLabel: labels.get(o.createdBy) ?? null,
      jobId: o.jobId,
      error: (o.error as DatabaseOperationView['error']) ?? null,
      createdAt: o.createdAt.toISOString(),
      finishedAt: o.finishedAt?.toISOString() ?? null,
      allowedActions:
        o.status === 'awaiting_approval' && canApprove && user && o.createdBy !== user.id
          ? ['approve']
          : [],
    };
  }

  private async dbViews(
    user: AuthUser,
    rows: Array<ManagedDatabase & { credential: DatabaseCredentialRef }>,
    server: Server,
  ): Promise<ManagedDatabaseView[]> {
    const pending = rows.length
      ? await this.prisma.databaseOperation.findMany({
          where: {
            managedDatabaseId: { in: rows.map((r) => r.id) },
            status: { in: ['awaiting_approval', 'queued', 'running'] },
          },
          orderBy: { createdAt: 'desc' },
        })
      : [];
    const labels = await userLabels(this.prisma, [
      ...rows.map((r) => r.createdBy),
      ...pending.flatMap((p) => [p.createdBy, p.approvedBy]),
    ]);
    const canApprove = this.authz.can(user, 'approvals.decide', serverScope(server));
    const policyIds = rows.map((r) => r.backupPolicyId).filter((x): x is string => !!x);
    const runs = policyIds.length
      ? await this.prisma.backupRun.findMany({
          where: { policyId: { in: policyIds }, trigger: { not: 'safety' } },
          orderBy: { createdAt: 'desc' },
          distinct: ['policyId'],
          select: { id: true, policyId: true, status: true, createdAt: true, finishedAt: true },
        })
      : [];
    return rows.map((r) => {
      const op = pending.find((p) => p.managedDatabaseId === r.id);
      return {
        id: r.id,
        instanceId: r.instanceId,
        serverId: server.id,
        name: r.name,
        ownerRole: r.ownerRole,
        status: r.status as ManagedDatabaseStatus,
        credential: {
          id: r.credential.id,
          role: r.credential.role,
          rotatedAt: r.credential.rotatedAt?.toISOString() ?? null,
          rotationPending: !!r.credential.pendingSecretEnc,
        },
        applicationBinding:
          r.applicationId && r.envKey ? { applicationId: r.applicationId, envKey: r.envKey } : null,
        backupPolicyId: r.backupPolicyId,
        createdBy: r.createdBy,
        createdByLabel: labels.get(r.createdBy) ?? null,
        createdAt: r.createdAt.toISOString(),
        pendingOperation: op ? this.opView(user, op, labels, canApprove) : null,
        lastBackup: (() => {
          const run = r.backupPolicyId ? runs.find((x) => x.policyId === r.backupPolicyId) : null;
          return run
            ? {
                runId: run.id,
                status: run.status,
                at: (run.finishedAt ?? run.createdAt).toISOString(),
              }
            : null;
        })(),
      };
    });
  }

  async serverDatabases(user: AuthUser, serverId: string): Promise<ServerDatabasesView> {
    const server = await this.visibleServer(user, serverId, 'Server');
    const instances = await this.prisma.databaseInstance.findMany({
      where: { serverId, status: { not: 'removed' } },
      include: {
        databases: {
          where: { status: { not: 'dropped' } },
          include: { credential: true },
          orderBy: { name: 'asc' },
        },
      },
      orderBy: { port: 'asc' },
    });
    const out: ServerDatabasesView['instances'] = [];
    for (const i of instances)
      out.push({
        ...this.instanceView(i, server.name, i.databases.length),
        managedDatabases: await this.dbViews(user, i.databases, server),
      });
    return { serverId, instances: out };
  }

  async listDatabases(user: AuthUser, instanceId: string): Promise<ManagedDatabaseView[]> {
    const { inst, server } = await this.loadInstance(user, instanceId);
    const rows = await this.prisma.managedDatabase.findMany({
      where: { instanceId: inst.id },
      include: { credential: true },
      orderBy: [{ name: 'asc' }, { createdAt: 'desc' }],
    });
    return this.dbViews(user, rows, server);
  }

  private async dbView(user: AuthUser, id: string): Promise<ManagedDatabaseView> {
    const { db, server } = await this.loadDb(user, id);
    return (await this.dbViews(user, [db], server))[0]!;
  }

  async getOperation(user: AuthUser, id: string): Promise<DatabaseOperationView> {
    const o = await this.prisma.databaseOperation.findUnique({ where: { id } });
    if (!o) throw AppError.notFound('Database operation');
    const inst = await this.prisma.databaseInstance.findUnique({ where: { id: o.instanceId } });
    const server = await this.visibleServer(
      user,
      inst?.serverId ?? o.instanceId,
      'Database operation',
    );
    const labels = await userLabels(this.prisma, [o.createdBy, o.approvedBy]);
    return this.opView(
      user,
      o,
      labels,
      this.authz.can(user, 'approvals.decide', serverScope(server)),
    );
  }

  private async accepted(
    user: AuthUser,
    opId: string,
    dbId: string,
  ): Promise<DatabaseOperationAccepted> {
    return {
      operation: await this.getOperation(user, opId),
      database: await this.dbView(user, dbId),
    };
  }

  // ---------------------------------------------------------------- create / rotate / drop

  /** Production: step-up now + approval by someone else; elsewhere the job is queued at once. */
  private gate(user: AuthUser, server: Server, stepUp: string | undefined): boolean {
    const prod = server.environment === 'production';
    if (prod) this.auth.assertStepUp(user, stepUp);
    return prod;
  }

  async create(
    user: AuthUser,
    instanceId: string,
    input: CreateManagedDatabaseInput,
    stepUp: string | undefined,
  ): Promise<DatabaseOperationAccepted> {
    const { inst, server } = await this.loadInstance(user, instanceId);
    await this.enforceManage(user, server, 'database.create', instanceId);
    const approval = this.gate(user, server, stepUp);
    if (inst.status !== 'active')
      throw AppError.conflict(`Instance is ${inst.status}`, ERROR_CODES.PLUGIN_STATE_INVALID, {
        status: inst.status,
      });
    const role = input.ownerRole ?? input.name;
    const clash = await this.prisma.managedDatabase.findFirst({
      where: {
        instanceId,
        status: { not: 'dropped' },
        OR: [{ name: input.name }, { ownerRole: role }],
      },
      select: { id: true },
    });
    if (clash)
      throw AppError.conflict(
        'A managed database or role with this name exists',
        ERROR_CODES.CONFLICT,
      );
    if (input.applicationId) {
      const app = await this.prisma.application.findUnique({ where: { id: input.applicationId } });
      if (!app || app.serverId !== server.id)
        throw AppError.validation([
          { path: 'applicationId', message: 'application not found on this server' },
        ]);
      if (app.kind !== 'container' && app.kind !== 'compose')
        throw AppError.validation([
          {
            path: 'applicationId',
            message: 'only managed (container / compose) applications have secrets',
          },
        ]);
      await this.authz.enforce(user, 'apps.deploy', serverScope(server), {
        action: 'database.create',
        targetType: 'application',
        targetId: app.id,
      });
      const exists = await this.prisma.secret.findUnique({
        where: { applicationId_key: { applicationId: app.id, key: input.envKey! } },
        select: { id: true },
      });
      if (exists)
        throw AppError.conflict(
          `application secret ${input.envKey} already exists (never overwritten)`,
          ERROR_CODES.CONFLICT,
        );
    }
    const dbId = uuidv7();
    const credId = uuidv7();
    const opId = uuidv7();
    const params = { database: input.name, role };
    const planHash = dbOperationHash({
      kind: 'create',
      instanceId,
      managedDatabaseId: dbId,
      params,
    });
    await this.prisma.$transaction(async (tx) => {
      await tx.databaseCredentialRef.create({
        data: {
          id: credId,
          role,
          secretEnc: sealDbPassword(this.config.masterKey, credId, generateDbPassword()),
        },
      });
      await tx.managedDatabase.create({
        data: {
          id: dbId,
          instanceId,
          name: input.name,
          ownerRole: role,
          credentialRefId: credId,
          status: 'creating',
          applicationId: input.applicationId ?? null,
          envKey: input.envKey ?? null,
          createdBy: user.id,
        },
      });
      const op = await tx.databaseOperation.create({
        data: {
          id: opId,
          kind: 'create',
          instanceId,
          managedDatabaseId: dbId,
          status: approval ? 'awaiting_approval' : 'queued',
          params: json(params),
          planHash,
          approvalRequired: approval,
          createdBy: user.id,
        },
      });
      if (!approval) await this.dispatch(tx, op, user.id);
      await this.audit.record(
        {
          actorId: user.id,
          action: 'database.create',
          targetType: 'managed_database',
          targetId: dbId,
          result: 'success',
          metadata: {
            phase: approval ? 'awaiting_approval' : 'queued',
            serverId: server.id,
            instanceId,
            database: input.name,
            role,
            operationId: opId,
            applicationId: input.applicationId ?? null,
            envKey: input.envKey ?? null,
          },
        },
        tx,
      );
    });
    if (!approval) this.jobs.notify(server.id);
    return this.accepted(user, opId, dbId);
  }

  private async assertNoPending(dbId: string) {
    const pending = await this.prisma.databaseOperation.findFirst({
      where: {
        managedDatabaseId: dbId,
        status: { in: ['awaiting_approval', 'queued', 'running'] },
      },
      select: { id: true },
    });
    if (pending)
      throw AppError.conflict(
        'Another operation of this database is pending',
        ERROR_CODES.PLUGIN_STATE_INVALID,
        {
          operationId: pending.id,
        },
      );
  }

  async rotate(
    user: AuthUser,
    id: string,
    stepUp: string | undefined,
  ): Promise<DatabaseOperationAccepted> {
    const { db, server } = await this.loadDb(user, id);
    await this.enforceManage(user, server, 'database.rotate', id);
    const approval = this.gate(user, server, stepUp);
    if (db.status !== 'ready')
      throw AppError.conflict(`Database is ${db.status}`, ERROR_CODES.PLUGIN_STATE_INVALID);
    await this.assertNoPending(id);
    const opId = uuidv7();
    const params = { role: db.ownerRole };
    await this.prisma.$transaction(async (tx) => {
      await tx.databaseCredentialRef.update({
        where: { id: db.credentialRefId },
        data: {
          pendingSecretEnc: sealDbPassword(
            this.config.masterKey,
            db.credentialRefId,
            generateDbPassword(),
          ),
        },
      });
      const op = await tx.databaseOperation.create({
        data: {
          id: opId,
          kind: 'rotate',
          instanceId: db.instanceId,
          managedDatabaseId: id,
          status: approval ? 'awaiting_approval' : 'queued',
          params: json(params),
          planHash: dbOperationHash({
            kind: 'rotate',
            instanceId: db.instanceId,
            managedDatabaseId: id,
            params: { ...params, nonce: opId },
          }),
          approvalRequired: approval,
          createdBy: user.id,
        },
      });
      if (!approval) await this.dispatch(tx, op, user.id);
      await this.audit.record(
        {
          actorId: user.id,
          action: 'database.rotate',
          targetType: 'managed_database',
          targetId: id,
          result: 'success',
          metadata: {
            phase: approval ? 'awaiting_approval' : 'queued',
            serverId: server.id,
            role: db.ownerRole,
            operationId: opId,
          },
        },
        tx,
      );
    });
    if (!approval) this.jobs.notify(server.id);
    return this.accepted(user, opId, id);
  }

  async drop(
    user: AuthUser,
    id: string,
    input: DropManagedDatabaseInput,
    stepUp: string | undefined,
  ): Promise<DatabaseOperationAccepted> {
    const { db, server } = await this.loadDb(user, id);
    await this.enforceManage(user, server, 'database.drop', id);
    const approval = this.gate(user, server, stepUp);
    if (input.confirm !== db.name)
      throw AppError.validation([{ path: 'confirm', message: 'must equal the database name' }]);
    if (!['ready', 'failed'].includes(db.status))
      throw AppError.conflict(`Database is ${db.status}`, ERROR_CODES.PLUGIN_STATE_INVALID);
    await this.assertNoPending(id);
    const opId = uuidv7();
    const params = { database: db.name, role: db.ownerRole, dropRole: input.dropRole };
    await this.prisma.$transaction(async (tx) => {
      const op = await tx.databaseOperation.create({
        data: {
          id: opId,
          kind: 'drop',
          instanceId: db.instanceId,
          managedDatabaseId: id,
          status: approval ? 'awaiting_approval' : 'queued',
          params: json(params),
          planHash: dbOperationHash({
            kind: 'drop',
            instanceId: db.instanceId,
            managedDatabaseId: id,
            params,
          }),
          approvalRequired: approval,
          createdBy: user.id,
        },
      });
      if (!approval) await this.dispatch(tx, op, user.id);
      await this.audit.record(
        {
          actorId: user.id,
          action: 'database.drop',
          targetType: 'managed_database',
          targetId: id,
          result: 'success',
          metadata: {
            phase: approval ? 'awaiting_approval' : 'queued',
            serverId: server.id,
            ...params,
            operationId: opId,
          },
        },
        tx,
      );
    });
    if (!approval) this.jobs.notify(server.id);
    return this.accepted(user, opId, id);
  }

  async approveOperation(
    user: AuthUser,
    id: string,
    pinned: string | undefined,
    stepUp: string | undefined,
  ): Promise<DatabaseOperationView> {
    const o = await this.prisma.databaseOperation.findUnique({ where: { id } });
    if (!o) throw AppError.notFound('Database operation');
    const inst = await this.prisma.databaseInstance.findUnique({ where: { id: o.instanceId } });
    const server = await this.visibleServer(
      user,
      inst?.serverId ?? o.instanceId,
      'Database operation',
    );
    await this.authz.enforce(user, 'approvals.decide', serverScope(server), {
      action: `database.${o.kind}.approve`,
      targetType: 'database_operation',
      targetId: id,
    });
    if (o.createdBy === user.id) {
      await this.audit.record({
        actorId: user.id,
        action: `database.${o.kind}.approve`,
        targetType: 'database_operation',
        targetId: id,
        result: 'denied',
        metadata: { reason: 'self_approval' },
      });
      throw AppError.forbidden(
        'The requester of a database operation cannot approve it',
        ERROR_CODES.SELF_APPROVAL_FORBIDDEN,
      );
    }
    this.auth.assertStepUp(user, stepUp);
    if (o.status !== 'awaiting_approval')
      throw AppError.conflict(`Operation is ${o.status}`, ERROR_CODES.PLUGIN_STATE_INVALID);
    if (pinned !== undefined && pinned !== o.planHash)
      throw AppError.conflict('planHash does not match', ERROR_CODES.PLAN_HASH_MISMATCH, {
        planHash: o.planHash,
      });
    if (server.status === 'revoked')
      throw AppError.conflict('Server is revoked', ERROR_CODES.SERVER_REVOKED);
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.databaseOperation.updateMany({
        where: { id, status: 'awaiting_approval', approvedBy: null },
        data: { status: 'queued', approvedBy: user.id, approvedAt: new Date() },
      });
      if (u.count !== 1)
        throw AppError.conflict(
          'Operation changed concurrently',
          ERROR_CODES.APPROVAL_ALREADY_EXISTS,
        );
      await this.dispatch(tx, o, o.createdBy);
      await this.audit.record(
        {
          actorId: user.id,
          action: `database.${o.kind}.approve`,
          targetType: 'database_operation',
          targetId: id,
          result: 'success',
          metadata: {
            creatorId: o.createdBy,
            planHash: o.planHash,
            managedDatabaseId: o.managedDatabaseId,
          },
        },
        tx,
      );
    });
    this.jobs.notify(server.id);
    return this.getOperation(user, id);
  }

  /** Queues the agent job; the password exists in clear only in the sealed job params. */
  private async dispatch(tx: Prisma.TransactionClient, op: DatabaseOperation, actorId: string) {
    const db = await tx.managedDatabase.findUniqueOrThrow({
      where: { id: op.managedDatabaseId! },
      include: { credential: true, instance: true },
    });
    let type: JobType;
    let params: Record<string, unknown>;
    if (op.kind === 'create') {
      type = 'db.postgres.create';
      params = {
        operationId: op.id,
        instanceId: op.instanceId,
        database: db.name,
        role: db.ownerRole,
        password: openDbPassword(
          this.config.masterKey,
          db.credentialRefId,
          db.credential.secretEnc,
        ),
      };
    } else if (op.kind === 'rotate') {
      if (!db.credential.pendingSecretEnc)
        throw AppError.conflict('No pending rotation', ERROR_CODES.PLUGIN_STATE_INVALID);
      type = 'db.postgres.rotate';
      params = {
        operationId: op.id,
        instanceId: op.instanceId,
        role: db.ownerRole,
        password: openDbPassword(
          this.config.masterKey,
          db.credentialRefId,
          db.credential.pendingSecretEnc,
        ),
      };
    } else {
      type = 'db.postgres.drop';
      const p = op.params as { dropRole?: boolean };
      params = {
        operationId: op.id,
        instanceId: op.instanceId,
        database: db.name,
        role: db.ownerRole,
        dropRole: p.dropRole !== false,
      };
      await tx.managedDatabase.update({ where: { id: db.id }, data: { status: 'dropping' } });
    }
    const job = await this.jobs.createInternal(tx, {
      serverId: db.instance.serverId,
      type,
      params,
      actorId,
      ttlSec: DB_JOB_TTL_SEC,
      metadata: { operationId: op.id, managedDatabaseId: db.id },
    });
    await tx.databaseOperation.update({ where: { id: op.id }, data: { jobId: job.id } });
  }

  // ---------------------------------------------------------------- job results

  async onJob(job: FinishedJob): Promise<void> {
    const op = await this.prisma.databaseOperation.findFirst({ where: { jobId: job.id } });
    if (!op || !['queued', 'running'].includes(op.status) || !op.managedDatabaseId) return;
    const parsed = dbPostgresResultSchema.safeParse(job.result);
    const expected = { create: 'created', rotate: 'rotated', drop: 'dropped' }[
      op.kind as DatabaseOperationKind
    ];
    const ok = job.status === 'succeeded' && parsed.success && parsed.data.status === expected;
    const err = (job.error ?? null) as { code?: string; message?: string } | null;
    const db = await this.prisma.managedDatabase.findUniqueOrThrow({
      where: { id: op.managedDatabaseId },
      include: { credential: true, instance: true },
    });
    const now = new Date();
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.databaseOperation.updateMany({
        where: { id: op.id, status: { in: ['queued', 'running'] } },
        data: {
          status: ok ? 'succeeded' : 'failed',
          finishedAt: now,
          ...(ok
            ? {}
            : {
                error: json({
                  code:
                    err?.code ??
                    (job.status === 'succeeded' ? 'RESULT_INVALID' : job.status.toUpperCase()),
                  ...(err?.message ? { message: String(err.message).slice(0, 500) } : {}),
                }),
              }),
        },
      });
      if (u.count !== 1) return;
      if (op.kind === 'create') {
        await tx.managedDatabase.update({
          where: { id: db.id },
          data: { status: ok ? 'ready' : 'failed' },
        });
        if (ok) await this.writeAppSecret(tx, db, db.credential.secretEnc);
      } else if (op.kind === 'rotate') {
        await tx.databaseCredentialRef.update({
          where: { id: db.credentialRefId },
          data:
            ok && db.credential.pendingSecretEnc
              ? {
                  secretEnc: db.credential.pendingSecretEnc,
                  pendingSecretEnc: null,
                  rotatedAt: now,
                }
              : { pendingSecretEnc: null },
        });
        if (ok && db.credential.pendingSecretEnc)
          await this.writeAppSecret(tx, db, db.credential.pendingSecretEnc);
      } else {
        await tx.managedDatabase.update({
          where: { id: db.id },
          data: ok ? { status: 'dropped', droppedAt: now } : { status: 'ready' },
        });
        if (ok && db.backupPolicyId)
          await tx.backupPolicy.updateMany({
            where: { id: db.backupPolicyId },
            data: { enabled: false, nextRunAt: null, version: { increment: 1 } },
          });
      }
      await this.audit.record(
        {
          actorId: op.createdBy,
          action: `database.${op.kind}`,
          targetType: 'managed_database',
          targetId: db.id,
          result: ok ? 'success' : 'failure',
          metadata: {
            phase: ok ? 'completed' : 'failed',
            serverId: db.instance.serverId,
            database: db.name,
            role: db.ownerRole,
            operationId: op.id,
            jobId: job.id,
            ...(err?.code ? { errorCode: err.code } : {}),
          },
        },
        tx,
      );
    });
  }

  /** P4 secret reference: the bound application's secret `envKey` gets the (new) password. */
  private async writeAppSecret(tx: Prisma.TransactionClient, db: DbWithRefs, secretEnc: string) {
    if (!db.applicationId || !db.envKey) return;
    const app = await tx.application.findUnique({
      where: { id: db.applicationId },
      select: { id: true },
    });
    if (!app) return;
    const value = encryptSecret(
      this.config.masterKey,
      openDbPassword(this.config.masterKey, db.credentialRefId, secretEnc),
      `secret:${app.id}:${db.envKey}`,
    );
    await tx.secret.upsert({
      where: { applicationId_key: { applicationId: app.id, key: db.envKey } },
      create: {
        id: uuidv7(),
        applicationId: app.id,
        key: db.envKey,
        valueEncrypted: value,
        createdBy: db.createdBy,
        updatedBy: db.createdBy,
      },
      update: { valueEncrypted: value, version: { increment: 1 }, updatedBy: db.createdBy },
    });
  }

  async reconcile(): Promise<number> {
    const stuck = await this.prisma.databaseOperation.findMany({
      where: { status: { in: ['queued', 'running'] }, jobId: { not: null } },
      take: 100,
    });
    let n = 0;
    for (const o of stuck) {
      const job = await this.prisma.job.findUnique({ where: { id: o.jobId! } });
      if (job && ['succeeded', 'failed', 'expired', 'cancelled'].includes(job.status)) {
        await this.onJob(job).catch((err: unknown) =>
          logger.emit('warn', 'database operation reconcile failed', { operationId: o.id, err }),
        );
        n++;
      }
    }
    return n;
  }

  // ---------------------------------------------------------------- backups

  async createBackupPolicy(
    user: AuthUser,
    id: string,
    input: CreateManagedDatabaseBackupPolicyInput,
  ): Promise<{ database: ManagedDatabaseView; policy: BackupPolicy }> {
    const { db, server } = await this.loadDb(user, id);
    await this.enforceManage(user, server, 'database.backup_policy.create', id);
    if (db.status !== 'ready')
      throw AppError.conflict(`Database is ${db.status}`, ERROR_CODES.PLUGIN_STATE_INVALID);
    if (db.backupPolicyId) {
      const existing = await this.prisma.backupPolicy.findUnique({
        where: { id: db.backupPolicyId },
      });
      if (existing && !existing.deletedAt)
        throw AppError.conflict('The database already has a backup policy', ERROR_CODES.CONFLICT, {
          backupPolicyId: db.backupPolicyId,
        });
    }
    const target: ManagedPostgresBackupTarget = {
      type: 'postgres',
      source: 'managed_database',
      managedDatabaseId: db.id,
      credentialRefId: db.credentialRefId,
      host: db.instance.listenAddress,
      port: db.instance.port,
      database: db.name,
      user: db.ownerRole,
      passwordSecretKey: MANAGED_DB_PASSWORD_ENV,
    };
    // backups.create in scope is enforced by the P6 service (policy write)
    const policy = await this.policies.createManaged(
      user,
      {
        name: input.name ?? `db-${db.name}`,
        serverId: server.id,
        repositoryId: input.repositoryId,
        schedule: input.schedule,
        retention: input.retention,
        verify: input.verify,
        enabled: input.enabled,
        ...(input.helperImage ? { helperImage: input.helperImage } : {}),
      },
      target,
    );
    await this.prisma.$transaction(async (tx) => {
      await tx.managedDatabase.update({
        where: { id: db.id },
        data: { backupPolicyId: policy.id },
      });
      await this.audit.record(
        {
          actorId: user.id,
          action: 'database.backup_policy.create',
          targetType: 'managed_database',
          targetId: db.id,
          result: 'success',
          metadata: {
            serverId: server.id,
            backupPolicyId: policy.id,
            repositoryId: input.repositoryId,
            database: db.name,
          },
        },
        tx,
      );
    });
    return { database: await this.dbView(user, id), policy };
  }
}
