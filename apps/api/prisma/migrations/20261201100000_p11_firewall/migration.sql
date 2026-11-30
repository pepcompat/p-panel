-- P11 federated firewall policies: backends, immutable policy versions, assignments, observations,
-- rollouts + targets; servers.firewall_facts and provider_integrations.firewall_write.
-- Expand-only (new tables, one nullable column, one column with a default). Generated part:
-- `prisma migrate diff`; hand-written CHECK constraints at the end.
-- Rollback: DROP the seven firewall_* tables, servers.firewall_facts and
-- provider_integrations.firewall_write (no existing data is modified).

-- AlterTable
ALTER TABLE "provider_integrations" ADD COLUMN     "firewall_write" BOOLEAN NOT NULL DEFAULT false;

-- AlterTable
ALTER TABLE "servers" ADD COLUMN     "firewall_facts" JSONB;

-- CreateTable
CREATE TABLE "firewall_backends" (
    "id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "server_id" UUID,
    "provider_integration_id" UUID,
    "external_id" TEXT,
    "name" TEXT NOT NULL,
    "capabilities" JSONB NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'ok',
    "detected_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_applied_sha256" TEXT,
    "last_applied_at" TIMESTAMPTZ(3),
    "cloud_state" JSONB,

    CONSTRAINT "firewall_backends_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "firewall_policies" (
    "id" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "target_kind" TEXT NOT NULL DEFAULT 'host',
    "created_by" UUID,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "archived_at" TIMESTAMPTZ(3),

    CONSTRAINT "firewall_policies_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "firewall_policy_versions" (
    "id" UUID NOT NULL,
    "policy_id" UUID NOT NULL,
    "version" INTEGER NOT NULL,
    "rules" JSONB NOT NULL,
    "defaults" JSONB NOT NULL,
    "sha256" TEXT NOT NULL,
    "note" TEXT,
    "created_by" UUID,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "firewall_policy_versions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "firewall_assignments" (
    "id" UUID NOT NULL,
    "policy_id" UUID NOT NULL,
    "scope_type" TEXT NOT NULL,
    "scope_id" TEXT NOT NULL,
    "priority" INTEGER NOT NULL DEFAULT 100,
    "created_by" UUID,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "firewall_assignments_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "firewall_observations" (
    "id" UUID NOT NULL,
    "server_id" UUID,
    "backend_id" UUID NOT NULL,
    "job_id" UUID,
    "inspected_at" TIMESTAMPTZ(3) NOT NULL,
    "ppanel_present" BOOLEAN NOT NULL DEFAULT false,
    "ppanel_sha256" TEXT NOT NULL,
    "ppanel_rules" JSONB NOT NULL,
    "ppanel_defaults" JSONB,
    "external" JSONB NOT NULL,
    "raw_sha256" TEXT NOT NULL,
    "drift" BOOLEAN NOT NULL DEFAULT false,
    "drift_reviewed_at" TIMESTAMPTZ(3),
    "drift_reviewed_by" UUID,
    "drift_review_note" TEXT,

    CONSTRAINT "firewall_observations_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "firewall_rollouts" (
    "id" UUID NOT NULL,
    "policy_id" UUID NOT NULL,
    "version_id" UUID NOT NULL,
    "status" TEXT NOT NULL,
    "plan" JSONB NOT NULL,
    "plan_hash" TEXT NOT NULL,
    "approval_required" BOOLEAN NOT NULL DEFAULT false,
    "approved_by" UUID,
    "approved_at" TIMESTAMPTZ(3),
    "canary_target_ids" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "batch_size" INTEGER NOT NULL DEFAULT 5,
    "rollback_after_sec" INTEGER NOT NULL DEFAULT 120,
    "acknowledged_risks" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "created_by" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "started_at" TIMESTAMPTZ(3),
    "finished_at" TIMESTAMPTZ(3),
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "firewall_rollouts_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "firewall_rollout_targets" (
    "id" UUID NOT NULL,
    "rollout_id" UUID NOT NULL,
    "backend_id" UUID NOT NULL,
    "server_id" UUID,
    "stage" TEXT NOT NULL,
    "position" INTEGER NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'pending',
    "phase" TEXT,
    "job_id" UUID,
    "apply_id" UUID,
    "desired" JSONB NOT NULL,
    "previous_sha256" TEXT,
    "applied_sha256" TEXT,
    "previous_rules" JSONB,
    "verification" JSONB,
    "applied_at" TIMESTAMPTZ(3),
    "deadline" TIMESTAMPTZ(3),
    "attempt" INTEGER NOT NULL DEFAULT 0,
    "error_code" TEXT,
    "error" TEXT,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "firewall_rollout_targets_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "firewall_backends_server_id_key" ON "firewall_backends"("server_id");

-- CreateIndex
CREATE INDEX "firewall_backends_kind_idx" ON "firewall_backends"("kind");

-- CreateIndex
CREATE UNIQUE INDEX "firewall_backends_provider_integration_id_external_id_key" ON "firewall_backends"("provider_integration_id", "external_id");

-- CreateIndex
CREATE UNIQUE INDEX "firewall_policies_name_key" ON "firewall_policies"("name");

-- CreateIndex
CREATE UNIQUE INDEX "firewall_policy_versions_policy_id_version_key" ON "firewall_policy_versions"("policy_id", "version");

-- CreateIndex
CREATE INDEX "firewall_assignments_scope_type_scope_id_idx" ON "firewall_assignments"("scope_type", "scope_id");

-- CreateIndex
CREATE UNIQUE INDEX "firewall_assignments_policy_id_scope_type_scope_id_key" ON "firewall_assignments"("policy_id", "scope_type", "scope_id");

-- CreateIndex
CREATE INDEX "firewall_observations_backend_id_inspected_at_idx" ON "firewall_observations"("backend_id", "inspected_at");

-- CreateIndex
CREATE INDEX "firewall_observations_server_id_idx" ON "firewall_observations"("server_id");

-- CreateIndex
CREATE INDEX "firewall_rollouts_status_idx" ON "firewall_rollouts"("status");

-- CreateIndex
CREATE INDEX "firewall_rollouts_policy_id_created_at_idx" ON "firewall_rollouts"("policy_id", "created_at");

-- CreateIndex
CREATE UNIQUE INDEX "firewall_rollout_targets_apply_id_key" ON "firewall_rollout_targets"("apply_id");

-- CreateIndex
CREATE INDEX "firewall_rollout_targets_backend_id_status_idx" ON "firewall_rollout_targets"("backend_id", "status");

-- CreateIndex
CREATE INDEX "firewall_rollout_targets_status_idx" ON "firewall_rollout_targets"("status");

-- CreateIndex
CREATE UNIQUE INDEX "firewall_rollout_targets_rollout_id_position_key" ON "firewall_rollout_targets"("rollout_id", "position");

-- AddForeignKey
ALTER TABLE "firewall_backends" ADD CONSTRAINT "firewall_backends_server_id_fkey" FOREIGN KEY ("server_id") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "firewall_backends" ADD CONSTRAINT "firewall_backends_provider_integration_id_fkey" FOREIGN KEY ("provider_integration_id") REFERENCES "provider_integrations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "firewall_policy_versions" ADD CONSTRAINT "firewall_policy_versions_policy_id_fkey" FOREIGN KEY ("policy_id") REFERENCES "firewall_policies"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "firewall_assignments" ADD CONSTRAINT "firewall_assignments_policy_id_fkey" FOREIGN KEY ("policy_id") REFERENCES "firewall_policies"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "firewall_observations" ADD CONSTRAINT "firewall_observations_backend_id_fkey" FOREIGN KEY ("backend_id") REFERENCES "firewall_backends"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "firewall_rollouts" ADD CONSTRAINT "firewall_rollouts_policy_id_fkey" FOREIGN KEY ("policy_id") REFERENCES "firewall_policies"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "firewall_rollouts" ADD CONSTRAINT "firewall_rollouts_version_id_fkey" FOREIGN KEY ("version_id") REFERENCES "firewall_policy_versions"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "firewall_rollout_targets" ADD CONSTRAINT "firewall_rollout_targets_rollout_id_fkey" FOREIGN KEY ("rollout_id") REFERENCES "firewall_rollouts"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "firewall_rollout_targets" ADD CONSTRAINT "firewall_rollout_targets_backend_id_fkey" FOREIGN KEY ("backend_id") REFERENCES "firewall_backends"("id") ON DELETE RESTRICT ON UPDATE CASCADE;


-- Hand-written CHECK constraints (Prisma cannot express them; ignored by the drift check)
ALTER TABLE "firewall_backends" ADD CONSTRAINT "firewall_backends_kind_check"
    CHECK ("kind" IN ('nftables', 'ufw', 'do_cloud'));
ALTER TABLE "firewall_backends" ADD CONSTRAINT "firewall_backends_status_check"
    CHECK ("status" IN ('ok', 'unavailable', 'error'));
ALTER TABLE "firewall_policies" ADD CONSTRAINT "firewall_policies_target_kind_check"
    CHECK ("target_kind" IN ('host', 'cloud'));
ALTER TABLE "firewall_assignments" ADD CONSTRAINT "firewall_assignments_scope_type_check"
    CHECK ("scope_type" IN ('environment', 'group', 'server', 'cloud_firewall'));
ALTER TABLE "firewall_rollouts" ADD CONSTRAINT "firewall_rollouts_status_check"
    CHECK ("status" IN ('blocked', 'awaiting_approval', 'ready', 'running', 'paused',
      'partially_applied', 'completed', 'failed', 'cancelled', 'restoring', 'restored'));
ALTER TABLE "firewall_rollout_targets" ADD CONSTRAINT "firewall_rollout_targets_status_check"
    CHECK ("status" IN ('pending', 'applying', 'verifying', 'committed', 'rolled_back', 'failed',
      'skipped', 'restoring', 'restored'));
ALTER TABLE "firewall_rollout_targets" ADD CONSTRAINT "firewall_rollout_targets_stage_check"
    CHECK ("stage" IN ('canary', 'batch'));
