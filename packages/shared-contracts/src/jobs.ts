import { z } from 'zod';
import { sshKeysSyncParams } from './ssh';
import {
  firewallApplyParams,
  firewallConfirmParams,
  firewallInspectParams,
  firewallRollbackParams,
} from './firewall';
import {
  dbPostgresCreateParams,
  dbPostgresDropParams,
  dbPostgresRotateParams,
  dbPostgresStatusParams,
  pluginOperationParams,
  pluginPreflightParams,
} from './plugins';

/** systemd unit name accepted by typed jobs (no path traversal, must start alphanumeric). */
export const SYSTEMD_UNIT_RE = /^[a-zA-Z0-9][a-zA-Z0-9@._-]{0,127}\.service$/;
export const systemdUnitSchema = z
  .string()
  .regex(SYSTEMD_UNIT_RE)
  .refine((u) => !u.includes('..'), { message: "unit must not contain '..'" });

// ---- P3: Nginx typed jobs (see docs/AGENT_PROTOCOL.md §Nginx) ----

/** Absolute nginx config path under /etc/nginx; no traversal, no NUL/newline, no glob. */
export const NGINX_PATH_RE = /^\/etc\/nginx\/[A-Za-z0-9._\/-]{1,200}$/;
/** Canonical absolute path: no `.`/`..` segment, no `//`, no trailing `/` (Go filepath.Clean(p) == p). */
export function isCanonicalAbsPath(p: string): boolean {
  if (!p.startsWith('/') || p.includes('//')) return false;
  if (p.length > 1 && p.endsWith('/')) return false;
  return !p.split('/').some((s) => s === '.' || s === '..');
}
/** Mirrors the agent's nginxops.ValidPath (regex + no `//`, no `..`, filepath.Clean(p) == p). */
export const nginxPathSchema = z.string().regex(NGINX_PATH_RE).refine(isCanonicalAbsPath, {
  message: 'path must be canonical (no . or .. segments, no //, no trailing /)',
});
/** Files pPanel may create (never pre-existing operator files). */
export const NGINX_MANAGED_DIR = '/etc/nginx/ppanel-managed/';
/** P9: managed Gateway reverse-proxy files (one `<domain>.conf` each), created only by gateway plans. */
export const NGINX_GATEWAY_DIR = '/etc/nginx/ppanel-gateway/';
/** P9: the one conf.d file a gateway plan creates: `include /etc/nginx/ppanel-gateway/*.conf;`. */
export const GATEWAY_INCLUDE_CONF_PATH = '/etc/nginx/conf.d/ppanel-gateway.conf';
export const GATEWAY_INCLUDE_CONF_CONTENT =
  '# Managed by pPanel (P9 gateway routing). Do not edit.\ninclude /etc/nginx/ppanel-gateway/*.conf;\n';
export const NGINX_MAX_FILE_BYTES = 262144;
export const sha256HexSchema = z.string().regex(/^[a-f0-9]{64}$/);

export const nginxFileChangeSchema = z
  .object({
    path: nginxPathSchema,
    /** sha256 of current content; null = file must NOT exist yet (create, only under NGINX_MANAGED_DIR). */
    expectedSha256Before: sha256HexSchema.nullable(),
    /** Full new content (UTF-8). */
    content: z.string().max(NGINX_MAX_FILE_BYTES),
  })
  .strict();

/** Loopback-only HTTP probe run by the agent after reload (SSRF-safe: host is fixed to 127.0.0.1). */
export const nginxPostcheckSchema = z
  .object({
    hostHeader: z.string().regex(/^[A-Za-z0-9.-]{1,253}$/),
    path: z
      .string()
      .regex(/^\/[A-Za-z0-9._~\/?=&%-]{0,200}$/)
      .default('/'),
    scheme: z.enum(['http', 'https']).default('http'),
    port: z.number().int().min(1).max(65535).optional(),
    expectStatus: z.array(z.number().int().min(100).max(599)).min(1).max(10).default([200]),
  })
  .strict();

const nginxRevisionParams = z
  .object({
    revisionId: z.string().uuid(),
    files: z
      .array(nginxFileChangeSchema)
      .min(1)
      .max(20)
      .refine((a) => new Set(a.map((f) => f.path)).size === a.length, {
        message: 'paths must be unique',
      }),
  })
  .strict();

// ---- P4: container typed jobs (see docs/AGENT_PROTOCOL.md §Containers) ----

/** Application slug used in container/network/route names. */
export const APP_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,40}$/;
export const appSlugSchema = z.string().regex(APP_SLUG_RE);
/** Image reference pinned by digest: `registry/repo@sha256:<64 hex>` (tags alone are refused). */
export const IMAGE_DIGEST_REF_RE =
  /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]{1,5})?(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*@sha256:[a-f0-9]{64}$/;
export const imageDigestRefSchema = z.string().max(400).regex(IMAGE_DIGEST_REF_RE);
/** Managed container name: ppanel-<app>-<8 hex deployment short id>. */
export const MANAGED_CONTAINER_RE = /^ppanel-[a-z0-9][a-z0-9-]{0,40}-[a-f0-9]{8}$/;
export const managedContainerSchema = z.string().regex(MANAGED_CONTAINER_RE);
export const ENV_KEY_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
/** Host ports pPanel may bind; always on 127.0.0.1 only (nginx proxies to it). */
export const MANAGED_PORT_MIN = 20000;
export const MANAGED_PORT_MAX = 29999;

export const containerHealthcheckSchema = z
  .object({
    path: z
      .string()
      .regex(/^\/[A-Za-z0-9._~\/?=&%-]{0,200}$/)
      .default('/'),
    expectStatus: z.array(z.number().int().min(100).max(599)).min(1).max(10).default([200]),
    intervalSec: z.number().int().min(1).max(30).default(2),
    timeoutSec: z.number().int().min(1).max(30).default(3),
    /** Total time the candidate has to become healthy. */
    startPeriodSec: z.number().int().min(1).max(600).default(60),
  })
  .strict();

export const containerResourcesSchema = z
  .object({
    memoryMb: z.number().int().min(32).max(65536).default(512),
    cpus: z.number().min(0.1).max(64).default(1),
    pids: z.number().int().min(16).max(32768).default(512),
  })
  .strict();

export const containerRunCandidateParams = z
  .object({
    deploymentId: z.string().uuid(),
    app: appSlugSchema,
    name: managedContainerSchema,
    image: imageDigestRefSchema,
    containerPort: z.number().int().min(1).max(65535),
    hostPort: z.number().int().min(MANAGED_PORT_MIN).max(MANAGED_PORT_MAX),
    /** Non-secret env, plain values. */
    env: z.record(z.string().regex(ENV_KEY_RE), z.string().max(4096)).default({}),
    /** Secret env keys; values are fetched once via POST /agent/v1/tasks/:jobId/secrets. */
    secretEnvKeys: z.array(z.string().regex(ENV_KEY_RE)).max(100).default([]),
    /** True when a registry credential must be fetched with the secrets call. */
    registryAuth: z.boolean().default(false),
    /** Named volumes only (`ppanel-<app>-<name>`), never host paths. */
    volumes: z
      .array(
        z
          .object({
            name: z.string().regex(/^[a-z0-9][a-z0-9-]{0,40}$/),
            mountPath: z.string().regex(/^\/[A-Za-z0-9._\/-]{1,200}$/),
          })
          .strict(),
      )
      .max(10)
      .default([]),
    resources: containerResourcesSchema.default({}),
    healthcheck: containerHealthcheckSchema.default({}),
    command: z.array(z.string().max(1024)).max(64).optional(),
    user: z
      .string()
      .regex(/^[A-Za-z0-9_.-]{1,64}(:[A-Za-z0-9_.-]{1,64})?$/)
      .optional(),
    readOnlyRootfs: z.boolean().default(false),
  })
  .strict();

// ---- P4b: builds and compose execution (see docs/AGENT_PROTOCOL.md §Builds, §Compose) ----

export const COMMIT_SHA_RE = /^[a-f0-9]{40}$/;
/** Repository-relative path as the agent's buildops.relPathOK: not absolute, no `//`, no `..` or
 * `.git` segment (empty = repository root). */
export function isRepoRelPath(p: string): boolean {
  if (p.startsWith('/') || p.includes('//')) return false;
  return !p.split('/').some((s) => s === '..' || s.toLowerCase() === '.git');
}
/** Git source: https URL (or git:// in dev/lab when the agent's allowlist permits it). Host must be
 * in the agent's `build.gitHostsAllowlist`; no credentials in the URL. */
export const GIT_URL_RE =
  /^(https|git):\/\/[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?\/[A-Za-z0-9._~\/-]{1,300}$/;
export const gitSourceSchema = z
  .object({
    url: z.string().max(600).regex(GIT_URL_RE),
    commitSha: z.string().regex(COMMIT_SHA_RE),
    /** Build context sub-directory inside the repo. */
    subdir: z
      .string()
      .regex(/^[A-Za-z0-9._\/-]{0,200}$/)
      .refine(
        isRepoRelPath,
        'subdir must be a relative path inside the repository (no .., no .git)',
      )
      .default(''),
    /** true → a git auth header is fetched via the job secrets call. */
    auth: z.boolean().default(false),
  })
  .strict();

export const DOCKERFILE_TEMPLATES = ['nextjs', 'nestjs', 'laravel'] as const;
/** Image repository to push to (no tag/digest): `registry[:port]/path`. */
export const IMAGE_REPO_RE =
  /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]{1,5})?(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)+$/;

export const imageBuildParams = z
  .object({
    buildId: z.string().uuid(),
    app: appSlugSchema,
    source: gitSourceSchema,
    /** Either a Dockerfile path inside the context or a built-in template (agent-embedded). */
    dockerfile: z
      .string()
      .regex(/^[A-Za-z0-9._\/-]{1,200}$/)
      .refine(
        (p) => !p.split('/').includes('..') && !p.startsWith('/'),
        'dockerfile must be relative',
      )
      .optional(),
    template: z.enum(DOCKERFILE_TEMPLATES).optional(),
    /** Non-secret build args only (secret build args are not supported by the classic builder). */
    buildArgs: z.record(z.string().regex(ENV_KEY_RE), z.string().max(1024)).default({}),
    target: z
      .string()
      .regex(/^[A-Za-z0-9._-]{1,64}$/)
      .optional(),
    /** Push destination repository; the agent tags `<pushRepo>:build-<buildId first 12 hex>`. */
    pushRepo: z.string().max(300).regex(IMAGE_REPO_RE),
    registryAuth: z.boolean().default(false),
    network: z.enum(['default', 'none']).default('default'),
    limits: z
      .object({
        memoryMb: z.number().int().min(256).max(32768).default(2048),
        cpus: z.number().min(0.5).max(32).default(2),
        timeoutSec: z.number().int().min(60).max(3600).default(900),
      })
      .strict()
      .default({}),
  })
  .strict()
  .refine((p) => (p.dockerfile ? !p.template : !!p.template), {
    message: 'exactly one of dockerfile or template is required',
  });

/** Read-only: shallow fetch at commit and return small, allowlisted files for framework detection. */
export const SOURCE_INSPECT_FILES = [
  'package.json',
  'composer.json',
  'Dockerfile',
  'docker-compose.yml',
  'docker-compose.yaml',
  'compose.yml',
  'compose.yaml',
  'artisan',
  'next.config.js',
  'next.config.mjs',
  'next.config.ts',
  'nest-cli.json',
] as const;

/** Normalised compose service (produced by the Center from validated YAML; never raw YAML). */
export const composeServiceSchema = z
  .object({
    service: z.string().regex(/^[a-z0-9][a-z0-9-]{0,30}$/),
    /** Container name ppanel-<app>-<service>-<8hex>. */
    name: managedContainerSchema,
    image: imageDigestRefSchema,
    /** sha256 of the normalised service spec; unchanged + running → kept as is. */
    specHash: z.string().regex(/^[a-f0-9]{64}$/),
    env: z.record(z.string().regex(ENV_KEY_RE), z.string().max(4096)).default({}),
    /** VAR → application secret key (fetched once via the secrets call). */
    secretEnv: z.record(z.string().regex(ENV_KEY_RE), z.string().regex(ENV_KEY_RE)).default({}),
    command: z.array(z.string().max(1024)).max(64).optional(),
    volumes: z
      .array(
        z
          .object({
            name: z.string().regex(/^[a-z0-9][a-z0-9-]{0,40}$/),
            mountPath: z.string().regex(/^\/[A-Za-z0-9._\/-]{1,200}$/),
          })
          .strict(),
      )
      .max(10)
      .default([]),
    dependsOn: z
      .array(z.string().regex(/^[a-z0-9][a-z0-9-]{0,30}$/))
      .max(20)
      .default([]),
    /** Container-level healthcheck: HTTP probe (route service) or Docker exec-free TCP check. */
    health: z
      .discriminatedUnion('type', [
        z.object({ type: z.literal('http'), port: z.number().int().min(1).max(65535) }).merge(
          containerHealthcheckSchema.pick({
            path: true,
            expectStatus: true,
            intervalSec: true,
            timeoutSec: true,
            startPeriodSec: true,
          }),
        ),
        z
          .object({
            type: z.literal('tcp'),
            port: z.number().int().min(1).max(65535),
            startPeriodSec: z.number().int().min(1).max(600).default(60),
          })
          .strict(),
        z
          .object({
            type: z.literal('running'),
            startPeriodSec: z.number().int().min(1).max(600).default(10),
          })
          .strict(),
      ])
      .default({ type: 'running', startPeriodSec: 10 }),
    resources: containerResourcesSchema.default({}),
    /** Only the route service gets a 127.0.0.1 host port. */
    hostPort: z.number().int().min(MANAGED_PORT_MIN).max(MANAGED_PORT_MAX).optional(),
    containerPort: z.number().int().min(1).max(65535).optional(),
  })
  .strict();

export const composeApplyParams = z
  .object({
    deploymentId: z.string().uuid(),
    app: appSlugSchema,
    /** Services in dependency order (Center topologically sorts and rejects cycles). */
    services: z.array(composeServiceSchema).min(1).max(20),
    /** Service that receives traffic (candidate + health, Center switches the route afterwards). */
    routeService: z
      .string()
      .regex(/^[a-z0-9][a-z0-9-]{0,30}$/)
      .optional(),
    registryAuth: z.boolean().default(false),
  })
  .strict();

// ---- P6: backups and restores (see docs/AGENT_PROTOCOL.md §Backups) ----

/** Absolute host path for path backups/restores (no traversal, no NUL/newline). */
export const HOST_PATH_RE = /^\/[A-Za-z0-9._@+\/-]{0,400}$/;
/** Canonical host path syntax (the agent's backupops.CheckHostPath minus the denied roots). Used by
 * backup policy input, where the Center reports forbidden roots itself (BACKUP_TARGET_INVALID). */
export const hostPathSyntaxSchema = z
  .string()
  .regex(HOST_PATH_RE)
  .refine(isCanonicalAbsPath, 'path must be canonical (no . or .. segments, no //, no trailing /)');
/** Pseudo/runtime filesystems never backed up or restored (agent deniedRoots ∪ /run). */
export const HOST_PATH_DENIED_ROOTS = ['/proc', '/sys', '/dev', '/run'] as const;
/** Host path accepted by the agent's backup/restore jobs: canonical, not `/`, not under a denied root. */
export const hostPathSchema = hostPathSyntaxSchema.refine(
  (p) => p !== '/' && !HOST_PATH_DENIED_ROOTS.some((r) => p === r || p.startsWith(`${r}/`)),
  'path must not be / or under /proc, /sys, /dev or /run',
);
/** restic snapshot id (full 64 hex or short 8 hex). */
export const RESTIC_SNAPSHOT_RE = /^[a-f0-9]{8}([a-f0-9]{56})?$/;
export const BACKUP_TAG_RE = /^[a-z0-9][a-z0-9_.=:-]{0,80}$/;

export const backupTargetSchema = z.discriminatedUnion('type', [
  /** Host paths backed up with the host restic binary. */
  z
    .object({
      type: z.literal('paths'),
      paths: z.array(hostPathSchema).min(1).max(50),
      excludes: z
        .array(z.string().regex(/^[A-Za-z0-9._*?\/\[\]-]{1,200}$/))
        .max(100)
        .default([]),
    })
    .strict(),
  /** A managed app's named volume, mounted read-only into the backup helper container. */
  z
    .object({
      type: z.literal('volume'),
      app: appSlugSchema,
      volume: z.string().regex(/^[a-z0-9][a-z0-9-]{0,40}$/),
    })
    .strict(),
  /** Logical DB dump via the helper (`restic backup --stdin-from-command -- pg_dump …`). */
  z
    .object({
      type: z.enum(['postgres', 'mysql']),
      app: appSlugSchema,
      /** Compose service (network alias) of the DB on the app network. */
      service: z.string().regex(/^[a-z0-9][a-z0-9-]{0,30}$/),
      database: z.string().regex(/^[A-Za-z0-9_-]{1,63}$/),
      user: z.string().regex(/^[A-Za-z0-9_-]{1,63}$/),
      /** App secret key holding the DB password (delivered via the secrets call). */
      passwordSecretKey: z.string().regex(ENV_KEY_RE),
      port: z.number().int().min(1).max(65535).optional(),
    })
    .strict(),
]);

/**
 * P12: logical dump of a pPanel-managed PostgreSQL database on the HOST (not an app network).
 * Same `postgres` type as the P6 DB target; `source: 'managed_database'` selects the host
 * connection (`host` = 127.0.0.1 or the server's private IPv4). The password is delivered through
 * the P6 secrets call (`env[passwordSecretKey]`), resolved by the Center from `credentialRefId`.
 */
export const managedPostgresBackupTargetSchema = z
  .object({
    type: z.literal('postgres'),
    source: z.literal('managed_database'),
    managedDatabaseId: z.string().uuid(),
    credentialRefId: z.string().uuid(),
    host: z.string().ip({ version: 'v4' }),
    port: z.number().int().min(1).max(65535),
    database: z.string().regex(/^[a-z][a-z0-9_]{0,62}$/),
    user: z.string().regex(/^[a-z][a-z0-9_]{0,62}$/),
    passwordSecretKey: z.string().regex(ENV_KEY_RE),
  })
  .strict();
/** Isolated (scratch) restore of a managed-database dump — never in place. */
export const managedPostgresRestoreTargetSchema = managedPostgresBackupTargetSchema
  .extend({
    mode: z.literal('scratch'),
    scratchImage: imageDigestRefSchema.optional(),
  })
  .strict();
export const backupRepoRefSchema = z
  .object({
    /** rest-server URL incl. the server's private repo path, e.g. https://backup:8000/<serverUser>/ (no credentials). */
    url: z
      .string()
      .max(500)
      .regex(/^(rest:)?https?:\/\/[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?\/[A-Za-z0-9._\/-]{0,200}$/),
    repositoryId: z.string().uuid(),
  })
  .strict();

export const backupRunParams = z
  .object({
    runId: z.string().uuid(),
    policyId: z.string().uuid(),
    repo: backupRepoRefSchema,
    targets: z
      .array(z.union([backupTargetSchema, managedPostgresBackupTargetSchema]))
      .min(1)
      .max(20),
    tags: z.array(z.string().regex(BACKUP_TAG_RE)).max(20).default([]),
    /** Helper image (restic + pg_dump + mysqldump), must equal the agent's `backup.helperImage`. */
    helperImage: imageDigestRefSchema.optional(),
    limits: z
      .object({
        timeoutSec: z.number().int().min(60).max(86400).default(3600),
        uploadKiBps: z.number().int().min(0).max(10_000_000).default(0),
      })
      .strict()
      .default({}),
  })
  .strict();

/** One hashed file of a paths / volume target (computed by the agent from the source during backup). */
export const backupManifestFileSchema = z
  .object({
    path: z.string().min(1).max(4096),
    size: z.number().int().min(0),
    sha256: sha256HexSchema,
  })
  .strict();
/**
 * Manifest of ONE backed-up target (backup.run result `manifest[]`, one entry per target; stored by the
 * Center and handed back verbatim to backup.verify / restore.run for the compare). Files for paths /
 * volume targets (≤ BACKUP_MANIFEST_MAX_ENTRIES per run, `truncated` beyond); dump facts for DB targets.
 */
export const backupManifestEntrySchema = z
  .object({
    target: z.number().int().min(0).max(19),
    type: z.enum(['paths', 'volume', 'postgres', 'mysql']),
    snapshotId: z.string().regex(RESTIC_SNAPSHOT_RE),
    paths: z.array(z.string().max(4096)).max(50).optional(),
    app: z.string().max(64).optional(),
    volume: z.string().max(64).optional(),
    files: z.array(backupManifestFileSchema).max(10_000).optional(),
    fileCount: z.number().int().min(0).default(0),
    truncated: z.boolean().default(false),
    database: z
      .string()
      .regex(/^[A-Za-z0-9_-]{1,63}$/)
      .optional(),
    bytes: z.number().int().min(0).optional(),
    sha256: sha256HexSchema.optional(),
    tables: z
      .array(
        z
          .object({
            name: z.string().regex(/^[A-Za-z0-9_$.]{1,130}$/),
            rows: z.number().int().min(0),
          })
          .strict(),
      )
      .max(200)
      .optional(),
    constraints: z.array(z.string().max(500)).max(1000).optional(),
  })
  .strict();
export type BackupManifestEntry = z.infer<typeof backupManifestEntrySchema>;
/** Max hashed files per run manifest (agent sets `truncated: true` beyond). */
export const BACKUP_MANIFEST_MAX_ENTRIES = 10_000;

export const restoreTargetSchema = z.discriminatedUnion('type', [
  /** Restore files into an isolated staging dir (default) or in place (approval-gated by the Center). */
  z
    .object({
      type: z.literal('paths'),
      include: z.array(hostPathSchema).max(50).default([]),
      mode: z.enum(['staging', 'in_place']),
    })
    .strict(),
  z
    .object({
      type: z.literal('volume'),
      app: appSlugSchema,
      volume: z.string().regex(/^[a-z0-9][a-z0-9-]{0,40}$/),
      /** staging → a NEW volume ppanel-<app>-restore-<8hex>; in_place → the original volume (app stopped first by the Center). */
      mode: z.enum(['staging', 'in_place']),
    })
    .strict(),
  /** DB restore into an isolated scratch DB container (verification) or into the app DB (approval-gated). */
  z
    .object({
      type: z.enum(['postgres', 'mysql']),
      app: appSlugSchema,
      service: z.string().regex(/^[a-z0-9][a-z0-9-]{0,30}$/),
      database: z.string().regex(/^[A-Za-z0-9_-]{1,63}$/),
      user: z.string().regex(/^[A-Za-z0-9_-]{1,63}$/),
      passwordSecretKey: z.string().regex(ENV_KEY_RE),
      mode: z.enum(['scratch', 'in_place']),
      /** Image for the scratch DB container (digest-pinned; same major as the source). */
      scratchImage: imageDigestRefSchema.optional(),
    })
    .strict(),
]);

export const restoreRunParams = z
  .object({
    restoreId: z.string().uuid(),
    repo: backupRepoRefSchema,
    snapshotId: z.string().regex(RESTIC_SNAPSHOT_RE),
    target: z.union([restoreTargetSchema, managedPostgresRestoreTargetSchema]),
    dryRun: z.boolean().default(false),
    helperImage: imageDigestRefSchema.optional(),
    /** Verification after restore: compare with the snapshot manifest (files) / row counts (DB). */
    verify: z.boolean().default(true),
    /** P6: expected manifest of this snapshot's target (from the backup.run result) for the compare. */
    manifest: z.array(backupManifestEntrySchema).max(20).optional(),
    timeoutSec: z.number().int().min(60).max(86400).default(3600),
  })
  .strict();

// ---- P9: network diagnostics + HTTP probes (read-only; see docs/P9_NETWORK_CONTRACT.md §4, §5) ----

/** Same rule as deploy.ts HOSTNAME_RE (duplicated here to avoid a circular import). */
export const PROBE_HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** Ports `network.diagnose` may dial without an explicit `allowedPorts` entry. */
export const DIAGNOSE_DEFAULT_PORTS = [22, 80, 443, 4443, 4444, 5432, 6379, 3306] as const;

function v4Int(ip: string): number {
  return ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
}
function v4In(ip: string, base: string, bits: number): boolean {
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (v4Int(ip) & mask) === (v4Int(base) & mask);
}
const IPV4_LITERAL_RE =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
export function isIpv4Literal(v: string): boolean {
  return IPV4_LITERAL_RE.test(v);
}
/**
 * Private targets `network.diagnose` may dial: RFC 1918, CGNAT 100.64/10 and IPv6 fd00::/8.
 * (Loopback, link-local, metadata and public addresses are refused unless they are a Center endpoint.)
 */
export function isDiagnosePrivateAddress(ip: string): boolean {
  if (isIpv4Literal(ip))
    return (
      v4In(ip, '10.0.0.0', 8) ||
      v4In(ip, '172.16.0.0', 12) ||
      v4In(ip, '192.168.0.0', 16) ||
      v4In(ip, '100.64.0.0', 10)
    );
  return /^fd[0-9a-f]{2}:/i.test(ip);
}

export const networkDiagnoseParams = z
  .object({
    resolve: z.array(z.string().max(253).regex(PROBE_HOSTNAME_RE)).max(10).default([]),
    tcp: z
      .array(z.object({ host: z.string().ip(), port: z.number().int().min(1).max(65535) }).strict())
      .max(20)
      .default([]),
    includeRoutes: z.boolean().default(false),
    /** App host ports the Center explicitly allows for this run (besides DIAGNOSE_DEFAULT_PORTS). */
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(20).default([]),
  })
  .strict();
export type NetworkDiagnoseParams = z.infer<typeof networkDiagnoseParams>;

/** Ports `http.probe` may target without an `allowedPorts` entry (agent ProbePorts). */
export const HTTP_PROBE_DEFAULT_PORTS = [80, 443, 8080, 8443] as const;
/** `http://<hostname>[/path]` (or https) — the hostname is only the Host/SNI; the agent dials `resolveTo`. */
export const HTTP_PROBE_URL_RE =
  /^https?:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\/[A-Za-z0-9._~\/?=&%-]{0,200})?$/;
export const httpProbeParams = z
  .object({
    url: z.string().max(470).regex(HTTP_PROBE_URL_RE),
    /**
     * The ONLY address the agent connects to (Host/SNI come from `url`; no DNS lookup). The agent
     * requires a private-range literal (RFC 1918, 100.64/10, fd00::/8).
     */
    resolveTo: z.string().ip(),
    /** Port on `resolveTo` (default 80 / 443 by scheme). */
    port: z.number().int().min(1).max(65535).optional(),
    method: z.enum(['GET', 'HEAD']).default('GET'),
    expectStatus: z.array(z.number().int().min(100).max(599)).min(1).max(10).default([200]),
    timeoutSec: z.number().int().min(1).max(10).default(10),
    /** Ports the Center allows for this probe besides HTTP_PROBE_DEFAULT_PORTS (e.g. a backend port). */
    allowedPorts: z.array(z.number().int().min(1).max(65535)).max(20).default([]),
  })
  .strict();
export type HttpProbeParams = z.infer<typeof httpProbeParams>;
/** `http.probe` output (body read ≤ 1 MiB, redirects never followed). */
export interface HttpProbeResult {
  status: number | null;
  latencyMs: number | null;
  bodySha256: string | null;
  bytesRead?: number;
  truncated?: boolean;
  error?: string;
}

export const DISCOVERY_SOURCES = ['nginx', 'docker', 'systemd', 'php-fpm', 'ports'] as const;

export const JOB_STATUSES = [
  'queued',
  'leased',
  'running',
  'succeeded',
  'failed',
  'expired',
  'cancelled',
] as const;
export type JobStatus = (typeof JOB_STATUSES)[number];

/** Typed job allowlist. `mutating` jobs are never re-leased after lease expiry. */
export const JOB_TYPES = {
  'inventory.collect': { mutating: false, params: z.object({}).strict() },
  'discovery.scan': {
    mutating: false,
    params: z
      .object({
        sources: z
          .array(z.enum(DISCOVERY_SOURCES))
          .min(1)
          .refine((a) => new Set(a).size === a.length, { message: 'sources must be unique' }),
      })
      .strict(),
  },
  'service.restart': {
    mutating: true,
    params: z.object({ unit: systemdUnitSchema }).strict(),
  },
  /** Read-only: return content + sha256 of files under /etc/nginx (for diff/preview). */
  'nginx.read_files': {
    mutating: false,
    params: z.object({ paths: z.array(nginxPathSchema).min(1).max(20) }).strict(),
  },
  /** Dry-run: preflight + backup + write + `nginx -t`, then ALWAYS restore originals. Never reloads. */
  'nginx.validate': { mutating: true, params: nginxRevisionParams },
  /** Preflight → backup → atomic write → nginx -t → reload → postcheck → auto-revert on failure. */
  'nginx.apply': {
    mutating: true,
    params: nginxRevisionParams

      .extend({ postchecks: z.array(nginxPostcheckSchema).max(10).default([]) })
      .strict(),
  },
  /** Restore the backup taken by a previous apply of `revisionId`, then nginx -t + reload. */
  'nginx.revert': {
    mutating: true,
    params: z
      .object({
        revisionId: z.string().uuid(),
        /** sha256 the agent must currently see for each file (the revision's after-state) — drift guard. */
        expectedCurrent: z
          .array(z.object({ path: nginxPathSchema, sha256: sha256HexSchema.nullable() }).strict())
          .min(1)
          .max(20),
      })
      .strict(),
  },
  /** Pull by digest, create hardened container on 127.0.0.1:<hostPort>, wait healthy; remove on failure. */
  'container.run_candidate': { mutating: true, params: containerRunCandidateParams },
  /** Stop (not remove) a managed container — keeps it for rollback. */
  'container.stop': {
    mutating: true,
    params: z.object({ app: appSlugSchema, name: managedContainerSchema }).strict(),
  },
  /** Start a stopped managed container and wait for health (rollback / start). */
  'container.start': {
    mutating: true,
    params: z
      .object({
        app: appSlugSchema,
        name: managedContainerSchema,
        hostPort: z.number().int().min(MANAGED_PORT_MIN).max(MANAGED_PORT_MAX),
        healthcheck: containerHealthcheckSchema.default({}),
      })
      .strict(),
  },
  'container.restart': {
    mutating: true,
    params: z
      .object({
        app: appSlugSchema,
        name: managedContainerSchema,
        hostPort: z.number().int().min(MANAGED_PORT_MIN).max(MANAGED_PORT_MAX),
        healthcheck: containerHealthcheckSchema.default({}),
      })
      .strict(),
  },
  'container.remove': {
    mutating: true,
    params: z.object({ app: appSlugSchema, name: managedContainerSchema }).strict(),
  },
  /** Read-only: managed containers of an app (or all managed when app omitted). */
  'container.list': {
    mutating: false,
    params: z.object({ app: appSlugSchema.optional() }).strict(),
  },
  /** Read-only: bounded, redacted container logs. */
  'container.logs': {
    mutating: false,
    params: z
      .object({
        app: appSlugSchema,
        name: managedContainerSchema,
        tailLines: z.number().int().min(1).max(1000).default(200),
        sinceSec: z.number().int().min(1).max(86400).optional(),
      })
      .strict(),
  },
  /** Build on a designated build node from a pinned commit, push, return the digest. */
  'image.build': { mutating: true, params: imageBuildParams },
  /** Read-only: fetch a pinned commit and return allowlisted small files (framework detection). */
  'source.inspect': {
    mutating: false,
    params: z.object({ source: gitSourceSchema }).strict(),
  },
  /** Apply a normalised compose plan (keep unchanged services, recreate changed ones in order). */
  'compose.apply': { mutating: true, params: composeApplyParams },
  /** Stop all managed containers of a compose app (volumes kept). */
  'compose.stop': {
    mutating: true,
    params: z.object({ app: appSlugSchema }).strict(),
  },
  /** Back up targets into the server's append-only restic repo; writes a manifest; never prunes. */
  'backup.run': { mutating: true, params: backupRunParams },
  /** Read-only: list snapshots (optionally of one run) in the server's repo. */
  'backup.snapshots': {
    mutating: false,
    params: z
      .object({
        repo: backupRepoRefSchema,
        tag: z.string().regex(BACKUP_TAG_RE).optional(),
      })
      .strict(),
  },
  /** Read-only: `restic check` (+ optional read-data subset) and manifest re-hash of a snapshot. */
  'backup.verify': {
    mutating: false,
    params: z
      .object({
        repo: backupRepoRefSchema,
        snapshotId: z.string().regex(RESTIC_SNAPSHOT_RE),
        readDataSubsetPct: z.number().int().min(0).max(100).default(5),
        /** Expected manifest of this snapshot (from the backup.run result) for the re-hash compare. */
        manifest: z.array(backupManifestEntrySchema).max(20).optional(),
      })
      .strict(),
  },
  /** Restore a snapshot (staging/scratch by default; in_place only after Center approval). */
  'restore.run': { mutating: true, params: restoreRunParams },
  /** P9 read-only: interfaces, routes, DNS and TCP reachability (never changes OS config). */
  'network.diagnose': { mutating: false, params: networkDiagnoseParams },
  /** P9 read-only: GET/HEAD with Host/SNI override to a fixed address (no redirects, ≤ 1 MiB). */
  'http.probe': { mutating: false, params: httpProbeParams },
  /** P10: rewrite only the pPanel-managed block of ~user/.ssh/authorized_keys (public keys only). */
  'ssh.keys.sync': { mutating: true, params: sshKeysSyncParams },
  /** P11 read-only: firewall backends, pPanel's own rules (normalized) and external rules. */
  'firewall.inspect': { mutating: false, params: firewallInspectParams },
  /** P11: drift guard → snapshot → detached watchdog → apply pPanel's objects → post-apply probe. */
  'firewall.apply': { mutating: true, params: firewallApplyParams },
  /** P11: write the confirmed marker and stop the watchdog. */
  'firewall.confirm': { mutating: true, params: firewallConfirmParams },
  /** P11: restore the apply's snapshot now. */
  'firewall.rollback': { mutating: true, params: firewallRollbackParams },
  /** P12 read-only: re-check OS / adapter / ports / conflicts / disk / sources for a plan target. */
  'plugin.preflight': { mutating: false, params: pluginPreflightParams },
  /** P12: dpkg pre-state → preflight → install → start → verify → (rollback of new packages). */
  'plugin.install': { mutating: true, params: pluginOperationParams },
  /** P12 read-only: the adapter's verification checks. */
  'plugin.verify': { mutating: false, params: pluginOperationParams },
  'plugin.restart': { mutating: true, params: pluginOperationParams },
  'plugin.uninstall': { mutating: true, params: pluginOperationParams },
  'plugin.update': { mutating: true, params: pluginOperationParams },
  /** P12 read-only: databases, roles, grants, service state, listen addresses. */
  'db.postgres.status': { mutating: false, params: dbPostgresStatusParams },
  /** P12: database + role (password via stdin; no CREATEDB / SUPERUSER). Password redacted in storage. */
  'db.postgres.create': { mutating: true, params: dbPostgresCreateParams },
  'db.postgres.rotate': { mutating: true, params: dbPostgresRotateParams },
  'db.postgres.drop': { mutating: true, params: dbPostgresDropParams },
} as const;

/** Agent result error codes added in P6. */
export const BACKUP_ERROR_CODES = [
  'RESTIC_UNAVAILABLE',
  'REPO_UNREACHABLE',
  'REPO_LOCKED',
  'BACKUP_FAILED',
  'BACKUP_PARTIAL',
  'DUMP_FAILED',
  'SNAPSHOT_NOT_FOUND',
  'VERIFY_FAILED',
  'RESTORE_FAILED',
  'RESTORE_TARGET_EXISTS',
  'HELPER_IMAGE_NOT_ALLOWED',
] as const;

/** Agent result error codes added in P4b. */
export const BUILD_ERROR_CODES = [
  'GIT_HOST_NOT_ALLOWED',
  'SOURCE_FETCH_FAILED',
  'DOCKERFILE_NOT_FOUND',
  'BUILD_FAILED',
  'BUILD_TIMEOUT',
  'PUSH_FAILED',
  'NOT_A_BUILD_NODE',
  'COMPOSE_SERVICE_UNHEALTHY',
] as const;

/** Agent result error codes added in P4. */
export const CONTAINER_ERROR_CODES = [
  'DOCKER_UNAVAILABLE',
  'IMAGE_PULL_FAILED',
  'PORT_IN_USE',
  'CONTAINER_EXISTS',
  'CONTAINER_NOT_MANAGED',
  'CONTAINER_NOT_FOUND',
  'CANDIDATE_UNHEALTHY',
  'SECRETS_UNAVAILABLE',
] as const;

export const NGINX_ERROR_CODES = [
  'PATH_NOT_ALLOWED',
  'DRIFT_DETECTED',
  'NGINX_TEST_FAILED',
  'RELOAD_FAILED_REVERTED',
  'POSTCHECK_FAILED_REVERTED',
  'REVERT_FAILED_MANUAL_RECOVERY',
  'BACKUP_NOT_FOUND',
  'NGINX_NOT_PRESENT',
] as const;
export type JobType = keyof typeof JOB_TYPES;

export interface Job {
  id: string;
  serverId: string;
  type: JobType;
  params: Record<string, unknown>;
  status: JobStatus;
  idempotencyKey: string;
  expiresAt: string;
  leaseUntil: string | null;
  attempt: number;
  desiredVersion: number | null;
  actorId: string | null;
  correlationId: string;
  result: unknown;
  createdAt: string;
  updatedAt: string;
}

export interface TaskGrant {
  jobId: string;
  type: JobType;
  params: Record<string, unknown>;
  idempotencyKey: string;
  issuedAt: string;
  expiresAt: string;
  leaseToken: string;
  desiredVersion: number | null;
  serverId: string;
}

// ---- additions (Center API P2.01) ----

export const createJobSchema = z
  .object({
    type: z.string().min(1).max(64),
    params: z.record(z.unknown()).default({}),
    /** Absolute expiry window for the job; after it the job is never delivered. */
    ttlSec: z.number().int().min(30).max(86_400).default(600),
    desiredVersion: z.number().int().nonnegative().optional(),
  })
  .strict();
export type CreateJobInput = z.infer<typeof createJobSchema>;

export interface JobCreated {
  jobId: string;
  status: JobStatus;
  job: Job;
}

export function isJobType(t: string): t is JobType {
  return Object.prototype.hasOwnProperty.call(JOB_TYPES, t);
}
