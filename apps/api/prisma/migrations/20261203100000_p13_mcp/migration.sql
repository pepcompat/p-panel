-- P13 MCP server, OAuth 2.1 authorization server, AI automation policies and the approval engine:
-- mcp_clients, mcp_oauth_codes, mcp_refresh_tokens, mcp_token_denylist, mcp_signing_keys,
-- mcp_services, ai_automation_policies, approval_requests, mcp_idempotency, mcp_tool_invocations.
-- Expand-only (new tables only; no existing data is modified). Generated part: `prisma migrate diff`;
-- hand-written CHECK constraints + two unique indexes at the end.
-- Rollback: DROP the ten new tables (deployments keep working: approval_requests only wraps
-- operation_approvals; a deployment awaiting approval without a request is approved the P4 way).


-- CreateTable
CREATE TABLE "mcp_clients" (
    "id" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "owner_user_id" UUID NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'active',
    "grant_types" TEXT[],
    "secret_hash" TEXT,
    "redirect_uris" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "scopes" TEXT[],
    "environments" TEXT[],
    "server_group_ids" UUID[] DEFAULT ARRAY[]::UUID[],
    "created_by" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,
    "disabled_at" TIMESTAMPTZ(3),
    "revoked_at" TIMESTAMPTZ(3),
    "last_used_at" TIMESTAMPTZ(3),
    "tokens_not_before" TIMESTAMPTZ(3),

    CONSTRAINT "mcp_clients_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "mcp_oauth_codes" (
    "id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "user_id" UUID,
    "status" TEXT NOT NULL DEFAULT 'pending',
    "code_hash" TEXT,
    "redirect_uri" TEXT NOT NULL,
    "scopes" TEXT[],
    "state" TEXT NOT NULL,
    "code_challenge" TEXT NOT NULL,
    "resource" TEXT NOT NULL,
    "family_id" UUID,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "used_at" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "mcp_oauth_codes_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "mcp_refresh_tokens" (
    "id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "family_id" UUID NOT NULL,
    "token_hash" TEXT NOT NULL,
    "scopes" TEXT[],
    "resource" TEXT NOT NULL,
    "access_jti" TEXT,
    "access_exp_at" TIMESTAMPTZ(3),
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "rotated_at" TIMESTAMPTZ(3),
    "replaced_by_id" UUID,
    "revoked_at" TIMESTAMPTZ(3),
    "revoked_reason" TEXT,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "mcp_refresh_tokens_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "mcp_token_denylist" (
    "jti" TEXT NOT NULL,
    "client_id" UUID,
    "reason" TEXT NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "mcp_token_denylist_pkey" PRIMARY KEY ("jti")
);

-- CreateTable
CREATE TABLE "mcp_signing_keys" (
    "kid" TEXT NOT NULL,
    "alg" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "public_jwk" JSONB NOT NULL,
    "private_jwk_enc" TEXT NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "rotated_at" TIMESTAMPTZ(3),

    CONSTRAINT "mcp_signing_keys_pkey" PRIMARY KEY ("kid")
);

-- CreateTable
CREATE TABLE "mcp_services" (
    "id" TEXT NOT NULL,
    "secret_hash" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "mcp_services_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ai_automation_policies" (
    "id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "environment" TEXT NOT NULL,
    "application_id" UUID,
    "tools" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "mode" TEXT NOT NULL,
    "created_by" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "ai_automation_policies_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "approval_requests" (
    "id" UUID NOT NULL,
    "subject_type" TEXT NOT NULL,
    "subject_id" UUID NOT NULL,
    "requested_by_kind" TEXT NOT NULL,
    "requested_by_id" UUID,
    "environment" TEXT NOT NULL,
    "server_id" UUID NOT NULL,
    "application_id" UUID NOT NULL,
    "action" TEXT NOT NULL,
    "artifact" JSONB NOT NULL,
    "expected_version" TEXT,
    "plan_hash" TEXT NOT NULL,
    "risk" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'pending',
    "reason" TEXT,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "decided_by" UUID,
    "decided_at" TIMESTAMPTZ(3),
    "invalidated_reason" TEXT,
    "consumed_by_job_id" UUID,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "approval_requests_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "mcp_idempotency" (
    "id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "tool" TEXT NOT NULL,
    "key" TEXT NOT NULL,
    "input_hash" TEXT NOT NULL,
    "http_status" INTEGER NOT NULL,
    "result" JSONB NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "mcp_idempotency_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "mcp_tool_invocations" (
    "id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "session_id" TEXT,
    "tool" TEXT NOT NULL,
    "input_redacted" JSONB,
    "outcome" TEXT NOT NULL,
    "error_code" TEXT,
    "correlation_id" TEXT NOT NULL,
    "idempotency_key" TEXT,
    "resource_type" TEXT,
    "resource_id" TEXT,
    "job_id" UUID,
    "center_calls" INTEGER NOT NULL DEFAULT 0,
    "duration_ms" INTEGER,
    "token_jti" TEXT,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "mcp_tool_invocations_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "mcp_clients_owner_user_id_idx" ON "mcp_clients"("owner_user_id");

-- CreateIndex
CREATE UNIQUE INDEX "mcp_oauth_codes_code_hash_key" ON "mcp_oauth_codes"("code_hash");

-- CreateIndex
CREATE INDEX "mcp_oauth_codes_client_id_idx" ON "mcp_oauth_codes"("client_id");

-- CreateIndex
CREATE UNIQUE INDEX "mcp_refresh_tokens_token_hash_key" ON "mcp_refresh_tokens"("token_hash");

-- CreateIndex
CREATE INDEX "mcp_refresh_tokens_family_id_idx" ON "mcp_refresh_tokens"("family_id");

-- CreateIndex
CREATE INDEX "mcp_refresh_tokens_client_id_idx" ON "mcp_refresh_tokens"("client_id");

-- CreateIndex
CREATE INDEX "mcp_token_denylist_expires_at_idx" ON "mcp_token_denylist"("expires_at");

-- CreateIndex
CREATE INDEX "mcp_signing_keys_status_idx" ON "mcp_signing_keys"("status");

-- CreateIndex
CREATE INDEX "ai_automation_policies_client_id_environment_idx" ON "ai_automation_policies"("client_id", "environment");

-- CreateIndex
CREATE INDEX "approval_requests_subject_type_subject_id_idx" ON "approval_requests"("subject_type", "subject_id");

-- CreateIndex
CREATE INDEX "approval_requests_status_created_at_idx" ON "approval_requests"("status", "created_at");

-- CreateIndex
CREATE INDEX "approval_requests_requested_by_id_idx" ON "approval_requests"("requested_by_id");

-- CreateIndex
CREATE INDEX "mcp_idempotency_expires_at_idx" ON "mcp_idempotency"("expires_at");

-- CreateIndex
CREATE UNIQUE INDEX "mcp_idempotency_client_id_tool_key_key" ON "mcp_idempotency"("client_id", "tool", "key");

-- CreateIndex
CREATE INDEX "mcp_tool_invocations_client_id_created_at_idx" ON "mcp_tool_invocations"("client_id", "created_at");

-- CreateIndex
CREATE INDEX "mcp_tool_invocations_resource_id_idx" ON "mcp_tool_invocations"("resource_id");

-- CreateIndex
CREATE INDEX "mcp_tool_invocations_created_at_idx" ON "mcp_tool_invocations"("created_at");

-- AddForeignKey
ALTER TABLE "mcp_clients" ADD CONSTRAINT "mcp_clients_owner_user_id_fkey" FOREIGN KEY ("owner_user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "mcp_oauth_codes" ADD CONSTRAINT "mcp_oauth_codes_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "mcp_clients"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "mcp_refresh_tokens" ADD CONSTRAINT "mcp_refresh_tokens_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "mcp_clients"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ai_automation_policies" ADD CONSTRAINT "ai_automation_policies_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "mcp_clients"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- Hand-written (Prisma cannot express these; listed in prisma/drift-allowlist.txt)
-- One policy per (client, environment, application|all).
CREATE UNIQUE INDEX "ai_automation_policies_scope_key" ON "ai_automation_policies"
  ("client_id", "environment", COALESCE("application_id", '00000000-0000-0000-0000-000000000000'::uuid));
-- At most one pending approval request per subject.
CREATE UNIQUE INDEX "approval_requests_pending_subject_key" ON "approval_requests" ("subject_type", "subject_id")
  WHERE "status" = 'pending';
ALTER TABLE "mcp_clients" ADD CONSTRAINT "mcp_clients_status_check" CHECK ("status" IN ('active', 'disabled', 'revoked'));
ALTER TABLE "mcp_oauth_codes" ADD CONSTRAINT "mcp_oauth_codes_status_check" CHECK ("status" IN ('pending', 'approved', 'denied', 'used'));
ALTER TABLE "ai_automation_policies" ADD CONSTRAINT "ai_automation_policies_mode_check" CHECK ("mode" IN ('active', 'dry_run', 'disabled'));
ALTER TABLE "approval_requests" ADD CONSTRAINT "approval_requests_status_check" CHECK ("status" IN ('pending', 'approved', 'rejected', 'expired', 'invalidated', 'consumed'));
ALTER TABLE "mcp_tool_invocations" ADD CONSTRAINT "mcp_tool_invocations_outcome_check" CHECK ("outcome" IN ('pending', 'ok', 'denied', 'error'));
