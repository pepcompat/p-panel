-- P12 trusted plugin catalog, runtimes and database operations: plugin installations / plans /
-- plan targets / operations, runtime bindings, database instances, managed databases, credential
-- refs and database operations; servers.plugin_facts and jobs.secret_params_enc.
-- Expand-only (new tables, two nullable columns). Generated part: `prisma migrate diff`;
-- hand-written CHECK constraints + one partial unique index at the end.
-- Rollback: DROP the nine new tables, servers.plugin_facts and jobs.secret_params_enc (no existing
-- data is modified; jobs.secret_params_enc only ever holds encrypted in-flight DB passwords).

-- AlterTable
ALTER TABLE "jobs" ADD COLUMN     "secret_params_enc" TEXT;

-- AlterTable
ALTER TABLE "servers" ADD COLUMN     "plugin_facts" JSONB;

-- CreateTable
CREATE TABLE "plugin_installations" (
    "id" UUID NOT NULL,
    "server_id" UUID NOT NULL,
    "plugin_id" TEXT NOT NULL,
    "slot" TEXT NOT NULL DEFAULT '',
    "version_id" TEXT NOT NULL,
    "adapter" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "options" JSONB NOT NULL DEFAULT '{}',
    "state" TEXT NOT NULL,
    "manifest_sha256" TEXT NOT NULL,
    "last_operation_id" UUID,
    "packages_installed" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "services" JSONB NOT NULL DEFAULT '[]',
    "verify" JSONB,
    "recovery" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "drift" BOOLEAN NOT NULL DEFAULT false,
    "drift_detail" JSONB NOT NULL DEFAULT '[]',
    "drift_checked_at" TIMESTAMPTZ(3),
    "installed_at" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "plugin_installations_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "plugin_plans" (
    "id" UUID NOT NULL,
    "plugin_id" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "version_id" TEXT NOT NULL,
    "options" JSONB NOT NULL DEFAULT '{}',
    "manifest" JSONB NOT NULL,
    "manifest_sha256" TEXT NOT NULL,
    "risk" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "plan_hash" TEXT,
    "approval_required" BOOLEAN NOT NULL DEFAULT false,
    "approval_reasons" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "approved_by" UUID,
    "approved_at" TIMESTAMPTZ(3),
    "created_by" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "executed_at" TIMESTAMPTZ(3),
    "finished_at" TIMESTAMPTZ(3),
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "plugin_plans_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "plugin_plan_targets" (
    "id" UUID NOT NULL,
    "plan_id" UUID NOT NULL,
    "server_id" UUID NOT NULL,
    "position" INTEGER NOT NULL,
    "status" TEXT NOT NULL,
    "center_findings" JSONB NOT NULL DEFAULT '[]',
    "agent_findings" JSONB NOT NULL DEFAULT '[]',
    "preflight_done" BOOLEAN NOT NULL DEFAULT false,
    "preflight_job_id" UUID,
    "actions" JSONB NOT NULL DEFAULT '[]',
    "impact" JSONB NOT NULL DEFAULT '[]',
    "installation_state" TEXT,
    "operation_id" UUID,

    CONSTRAINT "plugin_plan_targets_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "plugin_operations" (
    "id" UUID NOT NULL,
    "plan_id" UUID,
    "server_id" UUID NOT NULL,
    "plugin_id" TEXT NOT NULL,
    "installation_id" UUID,
    "action" TEXT NOT NULL,
    "version_id" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "job_id" UUID,
    "result" JSONB,
    "error" JSONB,
    "recovery" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "created_by" UUID,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finished_at" TIMESTAMPTZ(3),

    CONSTRAINT "plugin_operations_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "runtime_bindings" (
    "id" UUID NOT NULL,
    "application_id" UUID NOT NULL,
    "server_id" UUID NOT NULL,
    "runtime" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "created_by" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "runtime_bindings_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "database_instances" (
    "id" UUID NOT NULL,
    "server_id" UUID NOT NULL,
    "engine" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "plugin_installation_id" UUID,
    "port" INTEGER NOT NULL,
    "bind" TEXT NOT NULL,
    "listen_address" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "database_instances_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "managed_databases" (
    "id" UUID NOT NULL,
    "instance_id" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "owner_role" TEXT NOT NULL,
    "credential_ref_id" UUID NOT NULL,
    "status" TEXT NOT NULL,
    "backup_policy_id" UUID,
    "application_id" UUID,
    "env_key" TEXT,
    "created_by" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,
    "dropped_at" TIMESTAMPTZ(3),

    CONSTRAINT "managed_databases_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "database_credential_refs" (
    "id" UUID NOT NULL,
    "role" TEXT NOT NULL,
    "secret_enc" TEXT NOT NULL,
    "pending_secret_enc" TEXT,
    "rotated_at" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "database_credential_refs_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "database_operations" (
    "id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "instance_id" UUID NOT NULL,
    "managed_database_id" UUID,
    "status" TEXT NOT NULL,
    "params" JSONB NOT NULL DEFAULT '{}',
    "plan_hash" TEXT NOT NULL,
    "approval_required" BOOLEAN NOT NULL DEFAULT false,
    "approved_by" UUID,
    "approved_at" TIMESTAMPTZ(3),
    "job_id" UUID,
    "error" JSONB,
    "created_by" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finished_at" TIMESTAMPTZ(3),

    CONSTRAINT "database_operations_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "plugin_installations_plugin_id_state_idx" ON "plugin_installations"("plugin_id", "state");

-- CreateIndex
CREATE UNIQUE INDEX "plugin_installations_server_id_plugin_id_slot_key" ON "plugin_installations"("server_id", "plugin_id", "slot");

-- CreateIndex
CREATE INDEX "plugin_plans_plugin_id_created_at_idx" ON "plugin_plans"("plugin_id", "created_at");

-- CreateIndex
CREATE INDEX "plugin_plans_status_idx" ON "plugin_plans"("status");

-- CreateIndex
CREATE INDEX "plugin_plan_targets_preflight_job_id_idx" ON "plugin_plan_targets"("preflight_job_id");

-- CreateIndex
CREATE UNIQUE INDEX "plugin_plan_targets_plan_id_server_id_key" ON "plugin_plan_targets"("plan_id", "server_id");

-- CreateIndex
CREATE INDEX "plugin_operations_server_id_created_at_idx" ON "plugin_operations"("server_id", "created_at");

-- CreateIndex
CREATE INDEX "plugin_operations_job_id_idx" ON "plugin_operations"("job_id");

-- CreateIndex
CREATE UNIQUE INDEX "runtime_bindings_application_id_key" ON "runtime_bindings"("application_id");

-- CreateIndex
CREATE INDEX "runtime_bindings_server_id_runtime_version_idx" ON "runtime_bindings"("server_id", "runtime", "version");

-- CreateIndex
CREATE UNIQUE INDEX "database_instances_server_id_engine_port_key" ON "database_instances"("server_id", "engine", "port");

-- CreateIndex
CREATE INDEX "managed_databases_instance_id_status_idx" ON "managed_databases"("instance_id", "status");

-- CreateIndex
CREATE INDEX "database_operations_managed_database_id_created_at_idx" ON "database_operations"("managed_database_id", "created_at");

-- CreateIndex
CREATE INDEX "database_operations_job_id_idx" ON "database_operations"("job_id");

-- AddForeignKey
ALTER TABLE "plugin_installations" ADD CONSTRAINT "plugin_installations_server_id_fkey" FOREIGN KEY ("server_id") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "plugin_plan_targets" ADD CONSTRAINT "plugin_plan_targets_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "plugin_plans"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "plugin_plan_targets" ADD CONSTRAINT "plugin_plan_targets_server_id_fkey" FOREIGN KEY ("server_id") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "plugin_operations" ADD CONSTRAINT "plugin_operations_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "plugin_plans"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "plugin_operations" ADD CONSTRAINT "plugin_operations_server_id_fkey" FOREIGN KEY ("server_id") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "runtime_bindings" ADD CONSTRAINT "runtime_bindings_application_id_fkey" FOREIGN KEY ("application_id") REFERENCES "applications"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "runtime_bindings" ADD CONSTRAINT "runtime_bindings_server_id_fkey" FOREIGN KEY ("server_id") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "database_instances" ADD CONSTRAINT "database_instances_server_id_fkey" FOREIGN KEY ("server_id") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "managed_databases" ADD CONSTRAINT "managed_databases_instance_id_fkey" FOREIGN KEY ("instance_id") REFERENCES "database_instances"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "managed_databases" ADD CONSTRAINT "managed_databases_credential_ref_id_fkey" FOREIGN KEY ("credential_ref_id") REFERENCES "database_credential_refs"("id") ON DELETE RESTRICT ON UPDATE CASCADE;


-- Hand-written CHECK constraints (Prisma cannot express them; ignored by the drift check)
ALTER TABLE "plugin_installations" ADD CONSTRAINT "plugin_installations_state_check"
    CHECK ("state" IN ('installing', 'installed', 'verify_failed', 'rolled_back',
      'requires_manual_recovery', 'uninstalling', 'uninstalled', 'failed'));
ALTER TABLE "plugin_installations" ADD CONSTRAINT "plugin_installations_scope_check"
    CHECK ("scope" IN ('host', 'app'));
ALTER TABLE "plugin_plans" ADD CONSTRAINT "plugin_plans_status_check"
    CHECK ("status" IN ('preflighting', 'blocked', 'awaiting_approval', 'ready', 'executing',
      'completed', 'partially_failed', 'failed', 'stale'));
ALTER TABLE "plugin_plans" ADD CONSTRAINT "plugin_plans_action_check"
    CHECK ("action" IN ('install', 'verify', 'restart', 'uninstall', 'update'));
ALTER TABLE "plugin_plan_targets" ADD CONSTRAINT "plugin_plan_targets_status_check"
    CHECK ("status" IN ('preflighting', 'ok', 'blocked'));
ALTER TABLE "plugin_operations" ADD CONSTRAINT "plugin_operations_status_check"
    CHECK ("status" IN ('queued', 'running', 'succeeded', 'failed', 'rolled_back',
      'requires_manual_recovery'));
ALTER TABLE "runtime_bindings" ADD CONSTRAINT "runtime_bindings_scope_check"
    CHECK ("scope" IN ('app', 'system'));
ALTER TABLE "database_instances" ADD CONSTRAINT "database_instances_bind_check"
    CHECK ("bind" IN ('localhost', 'private'));
ALTER TABLE "database_instances" ADD CONSTRAINT "database_instances_status_check"
    CHECK ("status" IN ('active', 'inactive', 'removed'));
ALTER TABLE "managed_databases" ADD CONSTRAINT "managed_databases_status_check"
    CHECK ("status" IN ('creating', 'ready', 'failed', 'dropping', 'dropped'));
ALTER TABLE "database_operations" ADD CONSTRAINT "database_operations_kind_check"
    CHECK ("kind" IN ('create', 'rotate', 'drop'));
ALTER TABLE "database_operations" ADD CONSTRAINT "database_operations_status_check"
    CHECK ("status" IN ('awaiting_approval', 'queued', 'running', 'succeeded', 'failed'));

-- One live (not dropped) database per name per instance (partial index: drift-allowlisted)
CREATE UNIQUE INDEX "managed_databases_instance_live_name_key"
    ON "managed_databases" ("instance_id", "name") WHERE "status" <> 'dropped';
