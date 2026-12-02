// P4a — container applications, secrets, deployments, managed routing, GitHub webhooks.
// Source of truth: docs/API_CONTRACTS.md §7.
import { z } from 'zod';
import {
  APP_SLUG_RE,
  containerHealthcheckSchema,
  containerResourcesSchema,
  ENV_KEY_RE,
  IMAGE_DIGEST_REF_RE,
} from './jobs';
import { ENVIRONMENTS } from './server';
import type { DeploymentCompose } from './build';

// ---------------------------------------------------------------- hostnames / domains

/**
 * Strict DNS hostname used for route `server_name` and postcheck `Host` headers: lowercase LDH labels
 * (1–63 chars, no leading/trailing hyphen), ≥ 2 labels, alphabetic TLD (no bare IPs), ≤ 253 chars.
 * Anything else (spaces, `;`, `{`, `$`, `*`, quotes, newlines …) is rejected — the route template
 * interpolates domains verbatim, so this regex is the injection boundary.
 */
export const HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function isValidHostname(value: unknown): value is string {
  return typeof value === 'string' && HOSTNAME_RE.test(value);
}

export const domainSchema = z
  .string()
  .trim()
  .toLowerCase()
  .refine(isValidHostname, { message: 'must be a valid DNS hostname (e.g. app.example.com)' });

const uniqueStrings = (a: string[]) => new Set(a).size === a.length;

/** Operator-provided certificate paths that already exist on the host (ACME issuance is P4 BLOCKED). */
export const TLS_PATH_RE = /^\/etc\/(?:ssl|letsencrypt\/live)\/[A-Za-z0-9._\/-]{1,200}$/;
const tlsPathSchema = z
  .string()
  .regex(TLS_PATH_RE)
  .refine((p) => !p.split('/').includes('..') && !p.includes('//'), {
    message: 'path must be canonical (no .. or //)',
  });
export const containerTlsSchema = z
  .object({ certPath: tlsPathSchema, keyPath: tlsPathSchema })
  .strict();

export const containerVolumeSchema = z
  .object({
    name: z.string().regex(/^[a-z0-9][a-z0-9-]{0,40}$/),
    mountPath: z
      .string()
      .regex(/^\/[A-Za-z0-9._\/-]{1,200}$/)
      .refine((p) => !p.split('/').includes('..'), { message: 'mountPath must be canonical' }),
  })
  .strict();

const envRecordSchema = z
  .record(z.string().regex(ENV_KEY_RE), z.string().max(4096))
  .refine((r) => Object.keys(r).length <= 100, { message: 'at most 100 env keys' });

// ---------------------------------------------------------------- container applications (§7.1)

export const createContainerAppSchema = z
  .object({
    serverId: z.string().uuid(),
    name: z.string().regex(APP_SLUG_RE, 'name must be a lowercase slug (a-z0-9-, ≤ 41 chars)'),
    /** Optional; must equal the target server's environment when given. */
    environment: z.enum(ENVIRONMENTS).optional(),
    domains: z.array(domainSchema).min(1).max(10).refine(uniqueStrings, 'domains must be unique'),
    containerPort: z.number().int().min(1).max(65535),
    healthcheck: containerHealthcheckSchema.optional(),
    resources: containerResourcesSchema.optional(),
    /** Plain, non-secret env. Secret values go through PUT /applications/:id/secrets/:key. */
    env: envRecordSchema.optional(),
    /** Declared secret keys; preflight `secrets_present` requires all of them to be set. */
    secretKeys: z
      .array(z.string().regex(ENV_KEY_RE))
      .max(100)
      .refine(uniqueStrings, 'secretKeys must be unique')
      .optional(),
    volumes: z.array(containerVolumeSchema).max(10).optional(),
    tls: containerTlsSchema.optional(),
  })
  .strict();
export type CreateContainerAppInput = z.infer<typeof createContainerAppSchema>;

/** PATCH /applications/:id/container (extension) — changes invalidate pending approvals (planHash). */
export const updateContainerAppSchema = z
  .object({
    domains: z
      .array(domainSchema)
      .min(1)
      .max(10)
      .refine(uniqueStrings, 'domains must be unique')
      .optional(),
    containerPort: z.number().int().min(1).max(65535).optional(),
    healthcheck: containerHealthcheckSchema.optional(),
    resources: containerResourcesSchema.optional(),
    env: envRecordSchema.optional(),
    secretKeys: z
      .array(z.string().regex(ENV_KEY_RE))
      .max(100)
      .refine(uniqueStrings, 'secretKeys must be unique')
      .optional(),
    volumes: z.array(containerVolumeSchema).max(10).optional(),
    tls: containerTlsSchema.nullable().optional(),
  })
  .strict();
export type UpdateContainerAppInput = z.infer<typeof updateContainerAppSchema>;

export interface ContainerAppConfig {
  containerPort: number;
  healthcheck: z.infer<typeof containerHealthcheckSchema>;
  resources: z.infer<typeof containerResourcesSchema>;
  /** plain env (non-secret) */
  env: Record<string, string>;
  secretKeys: string[];
  volumes: Array<z.infer<typeof containerVolumeSchema>>;
  tls: z.infer<typeof containerTlsSchema> | null;
  currentDeploymentId: string | null;
  previousDeploymentId: string | null;
  /** host port of the currently serving container (127.0.0.1 only) */
  hostPort: number | null;
  /** container name currently serving */
  containerName: string | null;
  /** nginx route file managed by pPanel */
  routePath: string;
  /** `true` when the previous container still exists (rollback possible) */
  rollbackAvailable: boolean;
  /**
   * 0.9.0-rc.2: state of the serving container from the agent's latest heartbeat sample (`ContainerSample`).
   * `unknown` = no current container, the agent does not report containers, or the sample is older than
   * CONTAINER_RUNTIME_STALE_SEC.
   */
  runtimeState: ContainerRuntimeState;
  /** container health from the same sample (null when unknown or no healthcheck) */
  runtimeHealth: 'healthy' | 'unhealthy' | 'starting' | null;
  /** when that sample was taken (UTC ISO); null when there is none */
  runtimeSampledAt: string | null;
}

export const CONTAINER_RUNTIME_STATES = ['running', 'restarting', 'stopped', 'unknown'] as const;
export type ContainerRuntimeState = (typeof CONTAINER_RUNTIME_STATES)[number];
/** a sample older than this (3 heartbeats + slack) does not count */
export const CONTAINER_RUNTIME_STALE_SEC = 90;

// ---------------------------------------------------------------- secrets (§7.2)

/** Reserved secret key holding the registry credential JSON. */
export const REGISTRY_AUTH_SECRET_KEY = '__REGISTRY_AUTH__';

export const putSecretSchema = z.object({ value: z.string().min(1).max(32_768) }).strict();

export const registryAuthSchema = z
  .object({
    serveraddress: z
      .string()
      .trim()
      .toLowerCase()
      .regex(/^[a-z0-9.-]{1,253}(?::[0-9]{1,5})?$/, 'serveraddress must be host[:port]'),
    username: z.string().min(1).max(256),
    password: z.string().min(1).max(4096),
  })
  .strict();
export type RegistryAuthInput = z.infer<typeof registryAuthSchema>;

export interface SecretSummary {
  key: string;
  set: true;
  version: number;
  updatedAt: string;
}

export interface RegistryAuthView {
  serveraddress: string | null;
  username: string | null;
  set: boolean;
  version?: number;
  updatedAt?: string;
}

/** Response of the agent's fetch-once call (mTLS gateway). */
export interface AgentSecretsResponse {
  env: Record<string, string>;
  registryAuth?: { username: string; password: string; serveraddress: string };
  /** P4b `image.build` / `source.inspect`: `{ header: "Authorization: Basic …" }` for git (never logged). */
  gitAuth?: { header: string };
  /** P6 `backup.*` / `restore.run`: restic repo password + rest-server credentials (env only, never argv). */
  restic?: { repoPassword: string; restUser: string; restPassword: string };
}

// ---------------------------------------------------------------- deployments (§7.3)

export const DEPLOYMENT_STATUSES = [
  'queued',
  'preflight',
  'pulling',
  'starting',
  'health_check',
  'routing',
  'succeeded',
  'failed',
  'rollback_pending',
  'rolled_back',
  'requires_manual_recovery',
  'cancelled',
  'expired',
  'awaiting_approval',
] as const;
export type DeploymentStatus = (typeof DEPLOYMENT_STATUSES)[number];

/** At most one deployment per application may be in one of these states (DB partial unique index). */
export const DEPLOYMENT_ACTIVE_STATUSES = [
  'queued',
  'preflight',
  'pulling',
  'starting',
  'health_check',
  'routing',
  'rollback_pending',
  'awaiting_approval',
] as const satisfies readonly DeploymentStatus[];

/** Cancel is allowed only before route_switch. */
export const DEPLOYMENT_CANCELLABLE_STATUSES = [
  'awaiting_approval',
  'queued',
  'preflight',
  'pulling',
  'starting',
] as const satisfies readonly DeploymentStatus[];

export const DEPLOYMENT_TRIGGERS = ['manual', 'webhook', 'rollback', 'redeploy'] as const;
export type DeploymentTrigger = (typeof DEPLOYMENT_TRIGGERS)[number];

/**
 * `preflight|pull_start|health_check|route_switch|stop_previous` from the contract, plus:
 * `start_target` (rollback: container.start of the previous container),
 * `cleanup_stop`/`cleanup_remove` (candidate removal after a failed route switch / cancel),
 * `prune_remove` (retention: remove containers older than the last 2).
 */
export const DEPLOYMENT_STEP_NAMES = [
  'preflight',
  'pull_start',
  'start_target',
  'health_check',
  'route_switch',
  'stop_previous',
  'cleanup_stop',
  'cleanup_remove',
  'prune_remove',
  // P4b compose: Center-side digest resolution, then compose.apply on the agent
  'resolve_images',
  'compose_apply',
] as const;
export type DeploymentStepName = (typeof DEPLOYMENT_STEP_NAMES)[number];
export const DEPLOYMENT_STEP_STATUSES = [
  'pending',
  'running',
  'succeeded',
  'failed',
  'skipped',
] as const;
export type DeploymentStepStatus = (typeof DEPLOYMENT_STEP_STATUSES)[number];

export const PREFLIGHT_CHECKS = [
  'agent_online',
  'managed_routing',
  'image_pinned',
  'secrets_present',
  'domain_conflict',
  'port_alloc',
  'disk',
  'lock',
] as const;
export type PreflightCheckName = (typeof PREFLIGHT_CHECKS)[number];

export interface PreflightCheck {
  check: PreflightCheckName;
  ok: boolean;
  code?: string;
  message: string;
  /** non-blocking warning (e.g. DISK_UNKNOWN outside production) */
  warning?: boolean;
  details?: unknown;
}

export const sourceRefSchema = z
  .object({
    repo: z
      .string()
      .regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/)
      .optional(),
    commitSha: z
      .string()
      .regex(/^[a-f0-9]{40}$/)
      .optional(),
    branch: z
      .string()
      .regex(/^[A-Za-z0-9._\/-]{1,255}$/)
      .optional(),
    tag: z
      .string()
      .regex(/^[A-Za-z0-9._-]{1,128}$/)
      .optional(),
  })
  .strict();
export type SourceRef = z.infer<typeof sourceRefSchema>;

export const createDeploymentSchema = z
  .object({
    /**
     * Container apps: required, pinned by digest (`registry/repo@sha256:…`) → else 422 IMAGE_NOT_PINNED.
     * Compose apps (P4b): omitted — the latest (or `composeVersion`) compose version is deployed.
     */
    image: z.string().trim().min(1).max(400).optional(),
    /** P13: container apps — deploy the digest a succeeded build of this app pushed (instead of `image`) */
    buildId: z.string().uuid().optional(),
    composeVersion: z.number().int().min(1).optional(),
    sourceRef: sourceRefSchema.optional(),
    reason: z.string().trim().max(500).optional(),
  })
  .strict();
export type CreateDeploymentInput = z.infer<typeof createDeploymentSchema>;

export const deploymentPreflightSchema = z
  .object({ image: z.string().trim().min(1).max(400).optional() })
  .strict();

export const approveDeploymentSchema = z
  .object({ planHash: z.string().regex(/^[a-f0-9]{64}$/) })
  .strict();

export const rollbackSchema = z.object({ reason: z.string().trim().max(500).optional() }).strict();

export function isDigestPinned(image: string): boolean {
  return IMAGE_DIGEST_REF_RE.test(image);
}

export interface DeploymentStep {
  name: DeploymentStepName;
  status: DeploymentStepStatus;
  jobId: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  message: string | null;
  logTail: string[];
  /** agent error code when the step failed */
  errorCode?: string | null;
}

export const DEPLOYMENT_ACTIONS = ['approve', 'cancel'] as const;
export type DeploymentAction = (typeof DEPLOYMENT_ACTIONS)[number];

export interface Deployment {
  id: string;
  applicationId: string;
  /** display label (P8) */
  applicationName?: string;
  serverId: string;
  number: number;
  trigger: DeploymentTrigger;
  image: string;
  sourceRef: SourceRef | null;
  reason: string | null;
  status: DeploymentStatus;
  preflight: PreflightCheck[];
  steps: DeploymentStep[];
  container: { name: string; hostPort: number } | null;
  previousDeploymentId: string | null;
  /** rollback only: the deployment whose container is being restored */
  rollbackOfDeploymentId: string | null;
  planHash: string;
  approval: {
    required: boolean;
    approvedBy: string | null;
    approvedAt: string | null;
    expiresAt: string | null;
  };
  createdBy: string | null;
  /** display label of the creator (P8); null for webhook/system triggers */
  createdByLabel?: string | null;
  createdAt: string;
  updatedAt: string;
  finishedAt: string | null;
  error: { code: string; message: string; details?: unknown } | null;
  allowedActions: DeploymentAction[];
  version: number;
  /** P4b: build that produced the image (deployAfter / build-mode webhook) */
  buildId?: string | null;
  /** P4b: present iff the application is a compose app */
  compose?: DeploymentCompose | null;
}

/** POST /applications/:id/restart|start|stop → 202 */
export interface ContainerOperationAccepted {
  jobId: string;
  operation: 'restart' | 'start' | 'stop';
  container: string;
  /** P4b compose `start`: re-apply of the current plan runs as a deployment */
  deploymentId?: string;
}

export interface ContainerLogs {
  jobId: string;
  status: 'succeeded' | 'pending';
  lines: string[];
  truncated: boolean;
  container: string | null;
}

// ---------------------------------------------------------------- managed routing

export const MANAGED_ROUTING_CONF_PATH = '/etc/nginx/conf.d/ppanel-managed.conf';
export const MANAGED_ROUTING_CONF_CONTENT = 'include /etc/nginx/ppanel-managed/*/*.conf;\n';
export const MANAGED_ROUTING_STATUSES = [
  'awaiting_approval',
  'applying',
  'enabled',
  'failed',
  'requires_manual_recovery',
] as const;
export type ManagedRoutingStatus = (typeof MANAGED_ROUTING_STATUSES)[number];

export interface ManagedRouting {
  serverId: string;
  enabled: boolean;
  status: ManagedRoutingStatus | 'disabled';
  revisionId: string | null;
  planHash: string | null;
  path: string;
  applyJobId: string | null;
  approval: {
    required: boolean;
    approvedBy: string | null;
    approvedAt: string | null;
    expiresAt: string | null;
  };
  error: { code?: string; message?: string } | null;
  createdBy: string | null;
  allowedActions: Array<'enable' | 'approve'>;
  updatedAt: string | null;
}

// ---------------------------------------------------------------- GitHub integrations / auto-deploy (§7.5)

export const createGithubIntegrationSchema = z
  .object({
    name: z.string().trim().min(1).max(100),
    webhookSecret: z.string().min(16).max(256),
  })
  .strict();

export interface Integration {
  id: string;
  kind: 'github';
  name: string;
  webhookUrl: string;
  webhookSecret: { set: true };
  enabled: boolean;
  createdBy: string;
  createdAt: string;
}

export const BRANCH_PATTERN_RE = /^[A-Za-z0-9._\/*-]{1,255}$/;
/**
 * `registry-host[:port]/repo[/…]:<tag template>`; placeholders `{sha}` (40 hex), `{sha7}`, `{branch}`
 * (sanitised to the Docker tag alphabet). The registry host must be explicit — the first segment
 * contains `.` or `:` or is `localhost` — so digest resolution never guesses a registry (Docker Hub).
 */
export const IMAGE_TEMPLATE_RE =
  /^(?=[^/]*[.:]|localhost\/)[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)+:(?:[A-Za-z0-9_.-]|\{sha\}|\{sha7\}|\{branch\}){1,128}$/;

export const AUTO_DEPLOY_MODES = ['image', 'build'] as const;
export type AutoDeployMode = (typeof AUTO_DEPLOY_MODES)[number];

export const autoDeployPolicySchema = z
  .object({
    integrationId: z.string().uuid(),
    /** P4b: `image` (resolve imageTemplate → digest) or `build` (build the pushed commit, then deploy). */
    mode: z.enum(AUTO_DEPLOY_MODES).default('image'),
    repo: z.string().regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/),
    branches: z
      .array(z.string().regex(BRANCH_PATTERN_RE))
      .min(1)
      .max(20)
      .refine(uniqueStrings, 'branches must be unique'),
    /** Required in `image` mode (422 otherwise); ignored in `build` mode. */
    imageTemplate: z
      .string()
      .max(300)
      .regex(IMAGE_TEMPLATE_RE, 'imageTemplate must be registry-host/repo:tag-template')
      .refine((s) => /\{sha7?\}/.test(s), 'imageTemplate must contain {sha} or {sha7}')
      .optional(),
    enabled: z.boolean().default(true),
  })
  .strict();
export type AutoDeployPolicyInput = z.infer<typeof autoDeployPolicySchema>;
export const updateAutoDeployPolicySchema = autoDeployPolicySchema
  .omit({ integrationId: true })
  .partial()
  .strict();

export interface AutoDeployPolicy {
  id: string;
  applicationId: string;
  integrationId: string;
  repo: string;
  branches: string[];
  mode: AutoDeployMode;
  imageTemplate: string | null;
  enabled: boolean;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export const WEBHOOK_DELIVERY_RESULTS = [
  'deployed',
  'awaiting_approval',
  'ignored',
  'failed',
  /** P4b build mode: a build was queued (it deploys when it succeeds) */
  'building',
  /**
   * P7 (F-7): a deployment of the app was in progress; this commit is the app's pending commit and
   * deploys automatically when the running deployment ends (then the delivery becomes deployed /
   * awaiting_approval / failed).
   */
  'queued',
  /** P7 (F-7): was queued, then a newer push for the same app replaced it (latest wins); never deployed */
  'superseded',
] as const;
export type WebhookDeliveryResult = (typeof WEBHOOK_DELIVERY_RESULTS)[number];

export interface WebhookDelivery {
  id: string;
  integrationId: string;
  deliveryId: string;
  event: string;
  repo: string | null;
  ref: string | null;
  after: string | null;
  signatureOk: boolean;
  result: WebhookDeliveryResult;
  /**
   * e.g. `not_push`, `no_matching_policy`, `already_deployed`, `already_queued`,
   * `queued_behind_deployment`, `superseded_by:<deliveryId>`, `dequeued`, `IMAGE_RESOLVE_FAILED`
   */
  reasons: string[];
  deploymentIds: string[];
  /** P4b build-mode policies */
  buildIds: string[];
  receivedAt: string;
}

/**
 * Exact match, or `*` glob (matches any run of characters, including `/`). Linear-time-ish matcher
 * (two pointers, backtracking only to the most recent `*`: O(pattern × branch) worst case) — never a
 * RegExp, so a crafted pattern cannot cause catastrophic backtracking on a pushed branch name.
 */
export function branchMatches(pattern: string, branch: string): boolean {
  if (!pattern.includes('*')) return pattern === branch;
  let p = 0;
  let b = 0;
  let star = -1; // index in pattern of the last `*` seen
  let mark = 0; // branch index the last `*` currently extends to
  while (b < branch.length) {
    if (p < pattern.length && pattern[p] !== '*' && pattern[p] === branch[b]) {
      p++;
      b++;
    } else if (p < pattern.length && pattern[p] === '*') {
      star = p++;
      mark = b;
    } else if (star >= 0) {
      p = star + 1;
      b = ++mark;
    } else return false;
  }
  while (p < pattern.length && pattern[p] === '*') p++;
  return p === pattern.length;
}

/** Docker tag grammar. */
export const DOCKER_TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
const RENDERED_REF_RE =
  /^[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)+:([^:/@]+)$/;

/** Branch → tag fragment: invalid characters → `-`, leading `.`/`-` stripped, at most `max` chars. */
export function sanitizeBranchForTag(branch: string, max = 128): string {
  return branch
    .replace(/[^A-Za-z0-9_.-]/g, '-')
    .replace(/^[.-]+/, '')
    .slice(0, Math.max(0, max));
}

/**
 * Expand an image template for a commit. `{branch}` is sanitised (Docker tag alphabet, no leading
 * `.`/`-`) and shortened so the whole tag fits 128 characters. Returns null when the rendered
 * reference is not a valid `host/repo:tag` (e.g. an empty branch for a `…:{branch}` template).
 */
export function renderImageTemplate(template: string, sha: string, branch: string): string | null {
  const withSha = template.replace(/\{sha\}/g, sha).replace(/\{sha7\}/g, sha.slice(0, 7));
  const colon = withSha.lastIndexOf(':');
  const tagTemplate = colon >= 0 ? withSha.slice(colon + 1) : '';
  const count = tagTemplate.split('{branch}').length - 1;
  const budget = count ? Math.floor((128 - (tagTemplate.length - count * 8)) / count) : 128;
  const b = sanitizeBranchForTag(branch, Math.min(128, budget));
  const out = withSha.replace(/\{branch\}/g, b);
  const m = RENDERED_REF_RE.exec(out);
  if (!m || !DOCKER_TAG_RE.test(m[1]!)) return null;
  return out;
}

// ---------------------------------------------------------------- compose / detect requests (§7.6)

export const COMPOSE_MAX_BYTES = 262_144;
export const composeValidateSchema = z
  .object({
    yaml: z.string().max(COMPOSE_MAX_BYTES),
    environment: z.enum(ENVIRONMENTS).optional(),
  })
  .strict();

export const DETECT_MAX_FILE_BYTES = 65_536;
export const detectSchema = z
  .object({
    files: z
      .record(z.string().regex(/^[A-Za-z0-9._\/-]{1,200}$/), z.string().max(DETECT_MAX_FILE_BYTES))
      .refine((r) => Object.keys(r).length <= 50, 'at most 50 files'),
  })
  .strict();
