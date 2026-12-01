import { pluginIdSchema } from '@ppanel/shared-contracts';
import { z } from 'zod';
import { CenterError } from '../center/client';
import { cursor, id, limit, listOf, obj, pagedList, pick, record } from './common';
import { idempotencyKey } from './deploy';
import { redactDeep, untrusted } from './sanitize';
import { defineTool, ToolError, UNTRUSTED_NOTE } from './types';

// ---------------------------------------------------------------- firewall

export const firewallRulesList = defineTool({
  name: 'w3_firewall_rules_list',
  title: 'Firewall rules of a server',
  description:
    'Observed firewall state of one server (backend, effective rules, managed vs foreign, drift, last inspection). Read only.',
  input: z.object({ serverId: id('server') }).strict(),
  output: record,
  async handler(input, ctx) {
    const res = await ctx.get(`/firewall/servers/${input.serverId}`);
    return { data: redactDeep(res.data), resourceId: input.serverId };
  },
});

export const firewallPolicyList = defineTool({
  name: 'w3_firewall_policy_list',
  title: 'Firewall policies',
  description:
    'Federated firewall policies (name, scope, current version, assignments). Paginated.',
  input: z.object({ limit, cursor }).strict(),
  output: listOf(record),
  handler: (input, ctx) => pagedList(ctx, 'w3_firewall_policy_list', '/firewall/policies', input),
});

const firewallValidateInput = z
  .object({
    policyId: id('firewall policy'),
    versionId: id('policy version'),
    serverIds: z
      .array(z.string().uuid())
      .min(1)
      .max(50)
      .optional()
      .describe('evaluate as if assigned to these'),
  })
  .strict();

export const firewallPlan = defineTool({
  name: 'w3_firewall_plan',
  title: 'Firewall plan',
  description:
    'Compute the plan of a firewall policy version for its targets: resolved rules, diff against the observed state, protected flows (lockout prevention), risk and plan hash. Nothing is applied; applying is a human action.',
  input: firewallValidateInput,
  output: record,
  async handler(input, ctx) {
    const res = await ctx.post('/firewall/validate', input);
    const plan = obj(redactDeep(res.data));
    return { data: plan, status: plan.blocking ? 'blocked' : 'ready', resourceId: input.versionId };
  },
});

export const firewallValidate = defineTool({
  name: 'w3_firewall_validate',
  title: 'Validate a firewall policy',
  description:
    'Validate a firewall policy version: blocking problems, required acknowledgements, risk and per-target preflight (summary of the plan). Nothing is applied.',
  input: firewallValidateInput,
  output: z
    .object({
      valid: z.boolean(),
      risk: z.unknown(),
      blocking: z.unknown(),
      targets: z.array(record),
    })
    .passthrough(),
  async handler(input, ctx) {
    const plan = obj(redactDeep((await ctx.post('/firewall/validate', input)).data));
    const blocking = plan.blocking;
    const valid = !blocking || (Array.isArray(blocking) && blocking.length === 0);
    const targets = (Array.isArray(plan.targets) ? plan.targets : []).map((t) =>
      pick(t, [
        'serverId',
        'serverName',
        'environment',
        'backendKind',
        'preflight',
        'protectedFlows',
      ]),
    );
    return {
      data: {
        valid,
        risk: plan.risk ?? null,
        blocking: blocking ?? null,
        requiredAcknowledgements: plan.requiredAcknowledgements ?? [],
        planHash: plan.planHash ?? null,
        targets,
      },
      status: valid ? 'valid' : 'invalid',
      resourceId: input.versionId,
    };
  },
});

// ---------------------------------------------------------------- backups

export const backupList = defineTool({
  name: 'w3_backup_list',
  title: 'Backup runs',
  description:
    'Backup runs (status, verification, snapshots summary). Filters: policyId, status. Paginated.',
  input: z
    .object({
      policyId: z.string().uuid().optional(),
      status: z
        .enum(['queued', 'running', 'uploaded', 'failed', 'expired', 'cancelled'])
        .optional(),
      limit,
      cursor,
    })
    .strict(),
  output: listOf(record),
  handler: (input, ctx) =>
    pagedList(ctx, 'w3_backup_list', '/backup-runs', input, {
      policy_id: input.policyId,
      status: input.status,
    }),
});

export const backupStatus = defineTool({
  name: 'w3_backup_status',
  title: 'Backup run status',
  description:
    'One backup run: status, verification level (restore_verified only after a real restore test), snapshots.',
  input: z.object({ runId: id('backup run') }).strict(),
  output: record,
  async handler(input, ctx) {
    const r = obj(
      redactDeep((await ctx.get(`/backup-runs/${input.runId}`, { manifestLimit: 20 })).data),
    );
    return { data: r, status: String(r.status ?? ''), resourceId: input.runId };
  },
});

export const restorePlan = defineTool({
  name: 'w3_restore_plan',
  title: 'Restore plan',
  description:
    'Read-only restore preview for a backup run: what it contains, its verification level, the restores already planned from it and the approval rules that would apply. Creates nothing; restores are executed only by people.',
  input: z.object({ runId: id('backup run') }).strict(),
  output: record,
  async handler(input, ctx) {
    const run = obj(
      redactDeep((await ctx.get(`/backup-runs/${input.runId}`, { manifestLimit: 50 })).data),
    );
    let existing: unknown[] = [];
    try {
      const r = await ctx.get<unknown[]>('/restores', { run_id: input.runId, limit: 20 });
      existing = (Array.isArray(r.data) ? r.data : [])
        .map(obj)
        .filter((x) => x.runId === undefined || x.runId === input.runId)
        .map((x) => pick(x, ['id', 'status', 'target', 'createdAt']));
    } catch {
      existing = [];
    }
    const restorable = run.status === 'uploaded';
    return {
      data: {
        run: pick(run, [
          'id',
          'policyId',
          'serverId',
          'status',
          'verification',
          'snapshots',
          'manifest',
          'finishedAt',
        ]),
        restorable,
        existingRestores: redactDeep(existing),
        rules: [
          'Restores start with a dry run (impact listing).',
          'in_place targets anywhere, and any production target, need a human approval (approver ≠ requester, step-up).',
          'A safety snapshot is taken before an in-place restore.',
          'AI clients cannot create or execute restores in this release (w3_restore_execute is not exposed).',
        ],
      },
      status: restorable ? 'restorable' : 'not_restorable',
      resourceId: input.runId,
    };
  },
});

// ---------------------------------------------------------------- plugins / runtimes

function sanitizePlugin(p: unknown): Record<string, unknown> {
  const o = obj(redactDeep(p));
  const out: Record<string, unknown> = { ...o };
  for (const k of ['description', 'readme', 'notes', 'changelog']) {
    if (typeof o[k] === 'string') out[k] = untrusted(`plugin.manifest.${k}`, o[k]);
  }
  if (o.manifest) out.manifest = untrusted('plugin.manifest', o.manifest);
  return out;
}

export const pluginsList = defineTool({
  name: 'w3_plugins_list',
  title: 'Plugin catalog',
  description: `Signed plugin catalog entries (id, versions, kind, risk). ${UNTRUSTED_NOTE}`,
  input: z.object({ limit, cursor }).strict(),
  output: listOf(record),
  handler: (input, ctx) => pagedList(ctx, 'w3_plugins_list', '/plugins', input, {}, sanitizePlugin),
});

export const pluginDetails = defineTool({
  name: 'w3_plugin_details',
  title: 'Plugin details',
  description: `One catalog plugin: versions, supported OS, options, ports, permissions it needs. ${UNTRUSTED_NOTE}`,
  input: z.object({ pluginId: pluginIdSchema.describe('catalog plugin id') }).strict(),
  output: record,
  async handler(input, ctx) {
    const res = await ctx.get(`/plugins/${encodeURIComponent(input.pluginId)}`);
    return { data: sanitizePlugin(res.data), resourceId: input.pluginId };
  },
});

export const pluginInstallPlan = defineTool({
  name: 'w3_plugin_install_plan',
  title: 'Plugin install plan (dry)',
  description:
    'Dry install plan: compares a catalog plugin with what is installed on a server and the server OS, and lists what an install would need (approval, ports, conflicts). Creates no plan rows and runs nothing; installs are performed by people.',
  input: z
    .object({
      pluginId: pluginIdSchema,
      serverId: id('server'),
      version: z.string().max(64).optional(),
    })
    .strict(),
  output: record,
  async handler(input, ctx) {
    const plugin = obj(
      redactDeep((await ctx.get(`/plugins/${encodeURIComponent(input.pluginId)}`)).data),
    );
    const installedRes = await ctx.get<unknown[]>(`/servers/${input.serverId}/plugins`);
    const installed = (Array.isArray(installedRes.data) ? installedRes.data : []).map(obj);
    const current = installed.find((p) => p.pluginId === input.pluginId || p.id === input.pluginId);
    const versions = Array.isArray(plugin.versions) ? plugin.versions.map(obj) : [];
    const target =
      (input.version ? versions.find((v) => v.version === input.version) : versions[0]) ?? null;
    const notes: string[] = [];
    if (input.version && !target) notes.push(`version ${input.version} is not in the catalog`);
    if (current)
      notes.push(`already installed (${String(current.version ?? current.status ?? 'unknown')})`);
    return {
      data: {
        dryRun: true,
        plugin: { id: input.pluginId, name: plugin.name ?? null, kind: plugin.kind ?? null },
        serverId: input.serverId,
        targetVersion: target ? redactDeep(target) : null,
        installed: current ? redactDeep(current) : null,
        action: current
          ? target && current.version === target.version
            ? 'none'
            : 'update'
          : 'install',
        requiresHuman: true,
        notes,
      },
      status: 'dry_run',
      resourceId: input.pluginId,
    };
  },
});

export const pluginStatus = defineTool({
  name: 'w3_plugin_status',
  title: 'Plugin status',
  description:
    'Plugins installed on a server (version, health, findings), or one plugin operation by operationId.',
  input: z
    .object({
      serverId: z.string().uuid().optional(),
      operationId: z.string().uuid().optional(),
    })
    .strict()
    .refine((v) => Boolean(v.serverId) !== Boolean(v.operationId), {
      message: 'exactly one of serverId or operationId',
      path: ['serverId'],
    }),
  output: z.union([listOf(record), record]),
  async handler(input, ctx) {
    if (input.operationId) {
      const op = obj(redactDeep((await ctx.get(`/plugin-operations/${input.operationId}`)).data));
      return {
        data: op,
        status: String(op.status ?? ''),
        resourceId: input.operationId,
        ...(typeof op.jobId === 'string' ? { jobId: op.jobId } : {}),
      };
    }
    const res = await ctx.get<unknown[]>(`/servers/${input.serverId}/plugins`);
    return {
      data: { items: (Array.isArray(res.data) ? res.data : []).map((p) => redactDeep(p)) },
      resourceId: input.serverId,
    };
  },
});

export const runtimeList = defineTool({
  name: 'w3_runtime_list',
  title: 'Runtimes on a server',
  description:
    'Language runtimes and their versions detected/managed on a server (PHP, Node.js, …).',
  input: z.object({ serverId: id('server') }).strict(),
  output: record,
  async handler(input, ctx) {
    const res = await ctx.get(`/servers/${input.serverId}/runtimes`);
    const data = redactDeep(res.data);
    return { data: Array.isArray(data) ? { items: data } : obj(data), resourceId: input.serverId };
  },
});

export const databaseStatus = defineTool({
  name: 'w3_database_status',
  title: 'Database status',
  description:
    'Managed database instances and databases on a server (engine, version, health, backup policy). Never returns credentials.',
  input: z.object({ serverId: id('server') }).strict(),
  output: record,
  async handler(input, ctx) {
    const res = await ctx.get(`/servers/${input.serverId}/databases`);
    const data = redactDeep(res.data);
    return { data: Array.isArray(data) ? { items: data } : obj(data), resourceId: input.serverId };
  },
});

// ---------------------------------------------------------------- ssh (metadata only)

export const sshConnectionStatus = defineTool({
  name: 'w3_ssh_connection_status',
  title: 'SSH connection status',
  description:
    'SSH endpoints of a server (path, host, port, allowed users) and their host keys (trusted/pending, fingerprint, last scan). No sessions, no keys.',
  input: z.object({ serverId: id('server') }).strict(),
  output: z.object({ endpoints: z.array(record), hostKeys: z.array(record) }).passthrough(),
  async handler(input, ctx) {
    const [ep, hk] = await Promise.all([
      ctx.get<unknown[]>(`/servers/${input.serverId}/ssh/endpoints`),
      ctx.get<unknown[]>(`/servers/${input.serverId}/ssh/host-keys`),
    ]);
    return {
      data: redactDeep({
        endpoints: Array.isArray(ep.data) ? ep.data : [],
        hostKeys: Array.isArray(hk.data) ? hk.data : [],
      }),
      resourceId: input.serverId,
    };
  },
});

export const sshTestConnection = defineTool({
  name: 'w3_ssh_test_connection',
  title: 'Test SSH reachability',
  description:
    'Ask the Center to test an SSH endpoint of a server: TCP connect + SSH banner + host key fingerprint only (no authentication is attempted, no session). If the Center cannot run the test, the last recorded host-key scan is returned and labelled as such.',
  input: z
    .object({ serverId: id('server'), path: z.enum(['private', 'public']).default('public') })
    .strict(),
  output: record,
  async handler(input, ctx) {
    try {
      const res = await ctx.post(`/servers/${input.serverId}/ssh/endpoints/test`, {
        path: input.path,
      });
      const r = obj(redactDeep(res.data));
      return {
        data: {
          source: 'live_test',
          ...r,
          ...(r.banner !== undefined ? { banner: untrusted('ssh.banner', r.banner) } : {}),
        },
        status: r.reachable === true ? 'reachable' : 'unreachable',
        resourceId: input.serverId,
      };
    } catch (err) {
      // Fallback only when the route does not exist on this Center (404); refusals are passed through.
      if (!(err instanceof CenterError && err.status === 404 && err.code !== 'SERVER_NOT_FOUND'))
        throw err;
      const ep = await ctx.get<unknown[]>(`/servers/${input.serverId}/ssh/endpoints`);
      const endpoint =
        (Array.isArray(ep.data) ? ep.data : []).map(obj).find((e) => e.path === input.path) ?? null;
      return {
        data: redactDeep({
          source: 'endpoint_record',
          note: 'live test unavailable on this Center: showing the recorded endpoint only (no connection was made)',
          path: input.path,
          endpoint,
        }),
        status: 'unknown',
        resourceId: input.serverId,
      };
    }
  },
});

export const sshCredentialsMetadata = defineTool({
  name: 'w3_ssh_credentials_list_metadata',
  title: 'SSH credential metadata',
  description:
    'SSH credentials known to the Center: name, type, public key fingerprint, deployments, rotation/revocation state. Never private keys.',
  input: z.object({ limit, cursor }).strict(),
  output: listOf(record),
  handler: (input, ctx) =>
    pagedList(ctx, 'w3_ssh_credentials_list_metadata', '/ssh/credentials', input, {}, (c) => {
      const { privateKey: _p, encryptedPrivateKey: _e, ...rest } = c;
      return rest;
    }),
});

// ---------------------------------------------------------------- approvals / jobs

export const approvalStatus = defineTool({
  name: 'w3_approval_status',
  title: 'Approval status',
  description:
    'Status of an approval request (pending / approved / rejected / expired / invalidated with reason / consumed), its exact target, artifact digest and plan hash. AI clients can read it, never decide it.',
  input: z.object({ approvalId: id('approval request') }).strict(),
  output: record,
  async handler(input, ctx) {
    const a = obj(redactDeep((await ctx.get(`/approvals/${input.approvalId}`)).data));
    delete a.allowedActions;
    return {
      data: a,
      status: String(a.status ?? ''),
      resourceId: input.approvalId,
      ...(a.status === 'pending' && typeof a.expiresAt === 'string'
        ? { requiredApproval: { approvalId: input.approvalId, expiresAt: a.expiresAt } }
        : {}),
    };
  },
});

export const operationsJobStatus = defineTool({
  name: 'w3_operations_job_status',
  title: 'Job status',
  description: `Status of a typed agent job (queued/leased/running/succeeded/failed/expired/cancelled) and its redacted result. ${UNTRUSTED_NOTE}`,
  input: z.object({ serverId: id('server'), jobId: id('job') }).strict(),
  output: record,
  async handler(input, ctx) {
    const j = obj(
      redactDeep((await ctx.get(`/servers/${input.serverId}/jobs/${input.jobId}`)).data),
    );
    const out: Record<string, unknown> = pick(j, [
      'id',
      'serverId',
      'type',
      'status',
      'attempt',
      'expiresAt',
      'correlationId',
      'createdAt',
      'updatedAt',
    ]);
    if (j.result !== undefined && j.result !== null) out.result = untrusted('job.result', j.result);
    return {
      data: out,
      status: String(j.status ?? ''),
      jobId: input.jobId,
      resourceId: input.jobId,
    };
  },
});

export const approvalRequest = defineTool({
  name: 'w3_approval_request',
  title: 'Request an approval',
  description:
    'Request (or re-request after invalidation/expiry) a human approval for a subject awaiting approval, e.g. a production deployment. Only requests: AI clients can never approve, and the client owner cannot approve its own client’s request. Requires idempotencyKey.',
  input: z
    .object({
      subjectType: z.enum(['deployment']),
      subjectId: id('subject'),
      reason: z.string().trim().min(1).max(500).optional(),
      idempotencyKey,
    })
    .strict(),
  output: record,
  async handler(input, ctx) {
    const res = await ctx.post(
      '/approvals',
      {
        subjectType: input.subjectType,
        subjectId: input.subjectId,
        ...(input.reason ? { reason: input.reason } : {}),
      },
      { 'Idempotency-Key': input.idempotencyKey },
    );
    const a = obj(redactDeep(res.data));
    const approval = a.approval ? obj(a.approval) : a;
    delete approval.allowedActions;
    if (typeof approval.id !== 'string') {
      throw new ToolError(
        'INVALID_CENTER_RESPONSE',
        'internal',
        'the Center returned no approval request',
      );
    }
    return {
      data: approval,
      status: String(approval.status ?? ''),
      resourceId: approval.id,
      ...(approval.status === 'pending'
        ? {
            requiredApproval: {
              approvalId: approval.id,
              expiresAt: typeof approval.expiresAt === 'string' ? approval.expiresAt : null,
            },
          }
        : {}),
    };
  },
});

export const opsTools = [
  firewallRulesList,
  firewallPolicyList,
  firewallPlan,
  firewallValidate,
  backupList,
  backupStatus,
  restorePlan,
  pluginsList,
  pluginDetails,
  pluginInstallPlan,
  pluginStatus,
  runtimeList,
  databaseStatus,
  sshConnectionStatus,
  sshTestConnection,
  sshCredentialsMetadata,
  approvalStatus,
  operationsJobStatus,
  approvalRequest,
];
