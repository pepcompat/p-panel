import { mcpIdempotencyKeySchema } from '@ppanel/shared-contracts';
import { z } from 'zod';
import { cursor, id, limit, listOf, obj, pagedList, record } from './common';
import { redactDeep, untrusted } from './sanitize';
import { defineTool, UNTRUSTED_NOTE, type ToolOutcome } from './types';

const DIGEST_REF = /^[a-z0-9][a-z0-9._:/-]{0,255}@sha256:[a-f0-9]{64}$/;
const image = z
  .string()
  .max(512)
  .regex(DIGEST_REF, 'image must be pinned by digest: <registry>/<repo>@sha256:<64 hex>')
  .describe('image reference pinned by digest (registry/repo@sha256:…)');
const sourceRef = z
  .object({
    repo: z.string().max(200).optional(),
    commitSha: z
      .string()
      .regex(/^[a-f0-9]{7,40}$/)
      .optional(),
    branch: z.string().max(200).optional(),
    tag: z.string().max(200).optional(),
  })
  .strict();
const reason = z.string().trim().min(1).max(500).describe('why (recorded in the audit trail)');
export const idempotencyKey = mcpIdempotencyKeySchema.describe(
  'required for mutations: 8–128 chars [A-Za-z0-9_.:-]; a repeat with the same key returns the first result',
);

/** Text inside deployments that came from repos/agents/containers is returned as untrusted data. */
export function sanitizeDeployment(d: unknown): Record<string, unknown> {
  const dep = obj(redactDeep(d));
  const out: Record<string, unknown> = { ...dep };
  if (dep.sourceRef) out.sourceRef = untrusted('deployment.sourceRef', dep.sourceRef);
  if (Array.isArray(dep.steps)) {
    out.steps = dep.steps.map((s) => {
      const step = obj(s);
      const { logTail, message, ...rest } = step;
      return {
        ...rest,
        ...(message !== undefined
          ? { message: untrusted('deployment.step.message', message) }
          : {}),
        ...(Array.isArray(logTail) && logTail.length > 0
          ? { logTail: untrusted('deployment.step.log', logTail) }
          : {}),
      };
    });
  }
  if (dep.error && typeof dep.error === 'object') {
    const e = obj(dep.error);
    out.error = { code: e.code ?? null, message: untrusted('deployment.error', e.message ?? '') };
  }
  return out;
}

const DEPLOY_DONE = new Set([
  'succeeded',
  'failed',
  'rolled_back',
  'requires_manual_recovery',
  'cancelled',
  'expired',
]);

export const deploymentPlan = defineTool({
  name: 'w3_deployment_plan',
  title: 'Plan a deployment',
  description:
    'Preview what deploying an image to an application would do: target server and environment, current vs new image, the Center preflight checks and whether a human approval will be required (production). Creates nothing.',
  input: z.object({ applicationId: id('application'), image }).strict(),
  output: z
    .object({
      application: record,
      currentDeploymentId: z.string().nullable(),
      image: z.string(),
      approvalRequired: z.boolean(),
      preflight: z.object({ ok: z.boolean(), checks: z.array(record) }).passthrough(),
    })
    .passthrough(),
  async handler(input, ctx) {
    const app = obj((await ctx.get(`/applications/${input.applicationId}`)).data);
    const pf = obj(
      (
        await ctx.post(`/applications/${input.applicationId}/deployments/preflight`, {
          image: input.image,
        })
      ).data,
    );
    const container = obj(app.container);
    return {
      data: redactDeep({
        application: {
          id: app.id,
          name: app.name,
          environment: app.environment,
          serverId: app.serverId,
          kind: app.kind,
          domains: app.domains,
        },
        currentDeploymentId: (container.currentDeploymentId as string | undefined) ?? null,
        image: input.image,
        approvalRequired:
          typeof pf.approvalRequired === 'boolean'
            ? pf.approvalRequired
            : app.environment === 'production',
        planHash: pf.planHash ?? null,
        preflight: { ok: Boolean(pf.ok), checks: Array.isArray(pf.checks) ? pf.checks : [] },
        note:
          app.environment === 'production'
            ? 'Production: a deployment created by an AI client waits for a human approval (step-up). AI clients cannot approve.'
            : undefined,
      }),
      resourceId: input.applicationId,
      status: pf.ok ? 'ready' : 'blocked',
    };
  },
});

export const deploymentValidate = defineTool({
  name: 'w3_deployment_validate',
  title: 'Validate a deployment',
  description:
    'Run the Center preflight checks (agent online, managed routing, image pinned, secrets present, domain conflicts, ports, disk, lock) for an image without creating a deployment.',
  input: z.object({ applicationId: id('application'), image }).strict(),
  output: z.object({ ok: z.boolean(), checks: z.array(record) }).passthrough(),
  async handler(input, ctx) {
    const pf = obj(
      (
        await ctx.post(`/applications/${input.applicationId}/deployments/preflight`, {
          image: input.image,
        })
      ).data,
    );
    return {
      data: redactDeep({ ok: Boolean(pf.ok), checks: Array.isArray(pf.checks) ? pf.checks : [] }),
      status: pf.ok ? 'valid' : 'invalid',
      resourceId: input.applicationId,
    };
  },
});

export const deploymentStatus = defineTool({
  name: 'w3_deployment_status',
  title: 'Deployment status',
  description: `Status of one deployment: status, steps, preflight, image, approval. ${UNTRUSTED_NOTE}`,
  input: z.object({ deploymentId: id('deployment') }).strict(),
  output: record,
  async handler(input, ctx) {
    const d = obj((await ctx.get(`/deployments/${input.deploymentId}`)).data);
    const steps = Array.isArray(d.steps) ? d.steps.map(obj) : [];
    const lastJob = [...steps].reverse().find((s) => typeof s.jobId === 'string')?.jobId as
      string | undefined;
    return {
      data: { ...sanitizeDeployment(d), done: DEPLOY_DONE.has(String(d.status)) },
      status: String(d.status ?? ''),
      resourceId: input.deploymentId,
      ...(lastJob ? { jobId: lastJob } : {}),
    };
  },
});

export const deploymentLogs = defineTool({
  name: 'w3_deployment_logs',
  title: 'Deployment logs',
  description: `Step logs (log tails) of one deployment, redacted. ${UNTRUSTED_NOTE}`,
  input: z.object({ deploymentId: id('deployment') }).strict(),
  output: z
    .object({ deploymentId: z.string(), status: z.string(), steps: z.array(record) })
    .passthrough(),
  async handler(input, ctx) {
    const d = obj((await ctx.get(`/deployments/${input.deploymentId}`)).data);
    const steps = (Array.isArray(d.steps) ? d.steps : []).map((s) => {
      const st = obj(redactDeep(s));
      return {
        name: st.name,
        status: st.status,
        jobId: st.jobId ?? null,
        log: untrusted('deployment.step.log', [
          ...(typeof st.message === 'string' && st.message ? [st.message] : []),
          ...(Array.isArray(st.logTail) ? st.logTail : []),
        ]),
      };
    });
    return {
      data: { deploymentId: input.deploymentId, status: String(d.status ?? ''), steps },
      status: String(d.status ?? ''),
      resourceId: input.deploymentId,
    };
  },
});

export const deploymentHistory = defineTool({
  name: 'w3_deployment_history',
  title: 'Deployment history',
  description: `Deployments of one application, newest first. Paginated. ${UNTRUSTED_NOTE}`,
  input: z.object({ applicationId: id('application'), limit, cursor }).strict(),
  output: listOf(record),
  handler: (input, ctx) =>
    pagedList(
      ctx,
      'w3_deployment_history',
      `/applications/${input.applicationId}/deployments`,
      input,
      {},
      (d) => {
        const s = sanitizeDeployment(d);
        delete s.steps;
        return s;
      },
    ),
});

/** Shared result mapping for deploy/rollback (McpDeployResult or a plain `{ deployment }`). */
function deployOutcome(data: unknown): ToolOutcome {
  const r = obj(data);
  const dep = r.deployment ? obj(r.deployment) : undefined;
  const approval = r.requiredApproval ? obj(r.requiredApproval) : undefined;
  if (r.dryRun === true) {
    return {
      data: { dryRun: true, plan: redactDeep(r.plan ?? null) },
      status: 'dry_run',
      resourceId:
        typeof obj(r.plan).applicationId === 'string'
          ? (obj(r.plan).applicationId as string)
          : undefined,
    };
  }
  const steps = dep && Array.isArray(dep.steps) ? dep.steps.map(obj) : [];
  const jobId = steps.find((s) => typeof s.jobId === 'string')?.jobId as string | undefined;
  return {
    data: {
      dryRun: false,
      replayed: r.replayed === true,
      deployment: dep ? sanitizeDeployment(dep) : null,
      ...(r.rollback ? { rollback: redactDeep(r.rollback) } : {}),
    },
    status: dep ? String(dep.status ?? '') : undefined,
    resourceId: dep && typeof dep.id === 'string' ? dep.id : undefined,
    ...(jobId ? { jobId } : {}),
    ...(approval && typeof approval.approvalId === 'string'
      ? {
          requiredApproval: {
            approvalId: approval.approvalId,
            expiresAt: typeof approval.expiresAt === 'string' ? approval.expiresAt : null,
          },
        }
      : {}),
  };
}

export const deploymentCreate = defineTool({
  name: 'w3_deployment_create',
  title: 'Create a deployment',
  description:
    'Deploy an image (pinned by digest, or the image of a finished build) to an application. Development/UAT with `deploy:uat` and an active automation policy: runs the normal deployment (preflight, health checks, auto-rollback). Production with `deploy:production:request`: creates a deployment awaiting human approval and returns requiredApproval — it never runs without a person approving. Requires idempotencyKey.',
  input: z
    .object({
      applicationId: id('application'),
      image: image.optional(),
      buildId: z.string().uuid().optional().describe('use the image produced by this build'),
      sourceRef: sourceRef.optional(),
      reason,
      idempotencyKey,
    })
    .strict()
    .refine((v) => Boolean(v.image) !== Boolean(v.buildId), {
      message: 'exactly one of image or buildId is required',
      path: ['image'],
    }),
  output: record,
  async handler(input, ctx) {
    const res = await ctx.post(
      `/applications/${input.applicationId}/deployments`,
      {
        ...(input.image ? { image: input.image } : { buildId: input.buildId }),
        ...(input.sourceRef ? { sourceRef: input.sourceRef } : {}),
        reason: input.reason,
      },
      { 'Idempotency-Key': input.idempotencyKey },
    );
    return deployOutcome(res.data);
  },
});

export const deploymentRollback = defineTool({
  name: 'w3_deployment_rollback',
  title: 'Roll back an application',
  description:
    'Roll an application back to its previous deployment (never touches volumes or databases). Same rules as w3_deployment_create: production only creates a request awaiting human approval. Requires idempotencyKey.',
  input: z.object({ applicationId: id('application'), reason, idempotencyKey }).strict(),
  output: record,
  async handler(input, ctx) {
    const res = await ctx.post(
      `/applications/${input.applicationId}/rollback`,
      { reason: input.reason },
      { 'Idempotency-Key': input.idempotencyKey },
    );
    return deployOutcome(res.data);
  },
});

export const deployTools = [
  deploymentPlan,
  deploymentValidate,
  deploymentStatus,
  deploymentLogs,
  deploymentHistory,
  deploymentCreate,
  deploymentRollback,
];
