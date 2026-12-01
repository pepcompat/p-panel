/**
 * Security-suite fixture ("world"): two servers A and B, one resource of every scoped type owned by
 * server A, global resources, and principals with different roles/scopes. Rows are inserted directly
 * (fast, deterministic) except global resources whose secrets must be encrypted by the API.
 */
import {
  bearer,
  bootApp,
  login,
  resetDb,
  type TestApp,
} from '../../../apps/api/test/integration/helpers';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { encryptSecret, sha256Hex } from '../../../apps/api/src/common/crypto';
import { sealDbPassword } from '../../../apps/api/src/plugins/db-credentials';
import { uuidv7 } from '../../../apps/api/src/common/ids';
import { hashPassword } from '../../../apps/api/src/auth/password';
import { credentialAad, generateEd25519 } from '../../../apps/api/src/ssh/ssh-keys';

export const MARK_A = 'MARKA7x9';
export const PASSWORD = 'long-enough-password';
const hex64 = (c: string) => c.repeat(64).slice(0, 64);

export interface Principals {
  owner: string;
  viewer: string;
  deployer: string;
  /** ops_admin scoped to server B only */
  scopedB: string;
  /** platform_owner scoped to server B only (users.manage must still require global) */
  scopedOwnerB: string;
  /** viewer scoped to server B */
  scopedViewerB: string;
}

export interface WorldIds {
  serverA: string;
  serverB: string;
  appA: string;
  composeAppA: string;
  nginxAppA: string;
  deploymentA: string;
  deploymentPendingA: string;
  revisionA: string;
  jobA: string;
  scanA: string;
  buildA: string;
  inspectionA: string;
  ruleA: string;
  incidentA: string;
  channel: string;
  integration: string;
  autoDeployA: string;
  repo: string;
  policyA: string;
  runA: string;
  restoreA: string;
  enrollmentProd: string;
  targetUser: string;
  targetBinding: string;
  groupA: string;
  // P9
  provider: string;
  gatewayA: string;
  routeA: string;
  planA: string;
  diagTestA: string;
  // P10
  sshCredential: string;
  sshDeploymentA: string;
  sshHostKeyA: string;
  sshGrantA: string;
  sshSessionA: string;
  // P11
  fwPolicy: string;
  fwVersion: string;
  fwAssignmentA: string;
  fwBackendA: string;
  fwRolloutA: string;
  fwCloud: string;
  // P12
  pluginPlanA: string;
  pluginOperationA: string;
  pluginInstallationA: string;
  dbInstanceA: string;
  managedDbA: string;
  dbCredentialA: string;
  dbOperationA: string;
  // P13
  mcpClient: string;
  aiPolicy: string;
  approvalRequestA: string;
  invocationA: string;
  oauthRequest: string;
}

const REPO = path.resolve(__dirname, '../../..');

/** P12: a catalog signed at run time with a throw-away key (never committed). */
export function signedCatalog(): Record<string, string> {
  const root = mkdtempSync(path.join(tmpdir(), 'sec-catalog-'));
  const key = path.join(root, 'catalog.key');
  const dir = path.join(root, 'signed');
  const sign = path.join(REPO, 'scripts/catalog/sign.mjs');
  execFileSync(process.execPath, [sign, '--gen-key', key], { stdio: 'pipe' });
  execFileSync(process.execPath, [sign, '--key', key, '--out', dir], { stdio: 'pipe' });
  return {
    PPANEL_CATALOG_DIR: dir,
    PPANEL_CATALOG_TRUSTED_KEYS: readFileSync(`${key}.pub`, 'utf8').trim(),
  };
}

export interface World {
  t: TestApp;
  p: Principals;
  ids: WorldIds;
  /** every id/marker that a principal scoped to server B must never see */
  aSecrets: string[];
}

/**
 * Fixture users are inserted directly (like the dev seeder): since P14 (SEC-P14-01) `POST /users`
 * needs step-up, and enrolling the owner's TOTP here would change every suite that enrols it itself.
 * The API path (step-up, audit) is covered by rbac-admin.spec and tests/security/high-risk.
 */
async function createUser(
  t: TestApp,
  ownerId: string,
  email: string,
  bindings: Array<Record<string, string>>,
): Promise<string> {
  const id = uuidv7();
  await t.prisma.user.create({
    data: {
      id,
      email,
      displayName: email.split('@')[0]!,
      passwordHash: await hashPassword(PASSWORD),
    },
  });
  for (const b of bindings)
    await t.prisma.roleBinding.create({
      data: {
        id: uuidv7(),
        userId: id,
        roleKey: b.roleKey!,
        scopeType: b.scopeType!,
        scopeId: b.scopeId ?? null,
        createdById: ownerId,
      },
    });
  return id;
}

export async function loginEmail(t: TestApp, email: string, password = PASSWORD): Promise<string> {
  const r = await t.http.post('/api/v1/auth/login').send({ email, password });
  if (r.status !== 200) throw new Error(`login ${email}: ${r.status} ${JSON.stringify(r.body)}`);
  return r.body.data.accessToken as string;
}

export async function buildWorld(
  existing?: TestApp,
  overrides?: Record<string, string>,
): Promise<World> {
  const t = existing ?? (await bootApp({ ...signedCatalog(), ...overrides }));
  t.limiter.reset();
  await resetDb(t.prisma);
  const db = t.prisma;
  const owner = await login(t, 'superadmin');
  const ownerId = (await db.user.findUniqueOrThrow({ where: { email: 'superadmin@ppanel.local' } }))
    .id;
  const now = new Date();

  const groupA = uuidv7();
  await db.serverGroup.create({ data: { id: groupA, name: 'grp-global' } });
  const serverA = uuidv7();
  const serverB = uuidv7();
  for (const [id, name] of [
    [serverA, `srv-${MARK_A}`],
    [serverB, 'srv-b'],
  ] as const) {
    await db.server.create({
      data: {
        id,
        name,
        hostname: `${name}.lab`,
        environment: 'development',
        status: 'online',
        lastHeartbeatAt: now,
        agentVersion: '0.1.0',
        groupId: id === serverA ? groupA : null,
        tags: id === serverA ? [`tag-${MARK_A}`] : [],
      },
    });
  }

  // ---------------------------------------------------------------- applications on A
  const appA = uuidv7();
  const composeAppA = uuidv7();
  const nginxAppA = uuidv7();
  await db.application.create({
    data: {
      id: appA,
      serverId: serverA,
      name: `app-${MARK_A.toLowerCase()}`,
      kind: 'container',
      ownershipMode: 'managed',
      domains: [`a-${MARK_A.toLowerCase()}.example.test`],
      sourceFindingFingerprint: `container:${appA}`,
    },
  });
  await db.application.create({
    data: {
      id: composeAppA,
      serverId: serverA,
      name: `compose-${MARK_A.toLowerCase()}`,
      kind: 'compose',
      ownershipMode: 'managed',
      sourceFindingFingerprint: `compose:${composeAppA}`,
    },
  });
  await db.application.create({
    data: {
      id: nginxAppA,
      serverId: serverA,
      name: `nginx-${MARK_A.toLowerCase()}`,
      kind: 'nginx_static',
      ownershipMode: 'adopted',
      sourceFindingFingerprint: `nginx:${nginxAppA}`,
      nginxFiles: [],
    },
  });
  for (const id of [appA, composeAppA])
    await db.containerApp.create({
      data: {
        applicationId: id,
        containerPort: 8080,
        healthcheck: { path: '/healthz' },
        resources: {},
        secretKeys: ['API_KEY'],
        createdBy: ownerId,
      },
    });
  await db.composeAppVersion.create({
    data: {
      id: uuidv7(),
      applicationId: composeAppA,
      version: 1,
      yaml: `services:\n  web:\n    image: nginx@sha256:${hex64('a')}\n    labels: { mark: ${MARK_A} }\n`,
      yamlSha256: hex64('b'),
      routeService: 'web',
      routePort: 80,
      plan: {},
      createdBy: ownerId,
    },
  });
  await db.secret.create({
    data: {
      id: uuidv7(),
      applicationId: appA,
      key: 'API_KEY',
      valueEncrypted: encryptSecret(
        t.config.masterKey,
        `secret-${MARK_A}`,
        `secret:${appA}:API_KEY`,
      ),
      createdBy: ownerId,
      updatedBy: ownerId,
    },
  });

  // ---------------------------------------------------------------- jobs / discovery
  const jobA = uuidv7();
  await db.job.create({
    data: {
      id: jobA,
      serverId: serverA,
      type: 'inventory.collect',
      params: { mark: MARK_A },
      status: 'succeeded',
      mutating: false,
      idempotencyKey: `idem-${MARK_A}`,
      expiresAt: new Date(Date.now() + 3600_000),
      correlationId: `corr-${MARK_A}`,
      actorId: ownerId,
    },
  });
  const scanA = uuidv7();
  const scanJob = uuidv7();
  await db.job.create({
    data: {
      id: scanJob,
      serverId: serverA,
      type: 'discovery.scan',
      status: 'succeeded',
      mutating: false,
      idempotencyKey: `scan-${MARK_A}`,
      expiresAt: new Date(Date.now() + 3600_000),
      correlationId: `scan-${MARK_A}`,
    },
  });
  await db.discoveryScan.create({
    data: { id: scanA, serverId: serverA, jobId: scanJob, status: 'completed', completedAt: now },
  });
  await db.discoveryFinding.create({
    data: {
      id: uuidv7(),
      scanId: scanA,
      serverId: serverA,
      kind: 'nginx_server',
      fingerprint: `fp-${MARK_A}`,
      title: `finding-${MARK_A}`,
      confidence: 'high',
    },
  });

  // ---------------------------------------------------------------- deployments / revisions / builds
  const deploymentA = uuidv7();
  const deploymentPendingA = uuidv7();
  await db.deployment.create({
    data: {
      id: deploymentA,
      applicationId: appA,
      serverId: serverA,
      number: 1,
      trigger: 'manual',
      image: `registry.example.test/${MARK_A.toLowerCase()}@sha256:${hex64('c')}`,
      status: 'succeeded',
      planHash: hex64('d'),
      approvalRequired: false,
      createdBy: ownerId,
      reason: `reason-${MARK_A}`,
    },
  });
  await db.deploymentStep.create({
    data: { id: uuidv7(), deploymentId: deploymentA, seq: 1, name: 'pull', status: 'succeeded' },
  });
  await db.deployment.create({
    data: {
      id: deploymentPendingA,
      applicationId: appA,
      serverId: serverA,
      number: 2,
      trigger: 'manual',
      image: `registry.example.test/x@sha256:${hex64('e')}`,
      status: 'awaiting_approval',
      planHash: hex64('f'),
      approvalRequired: true,
      createdBy: ownerId,
    },
  });
  const revisionA = uuidv7();
  await db.nginxConfigRevision.create({
    data: {
      id: revisionA,
      serverId: serverA,
      applicationId: nginxAppA,
      status: 'draft',
      files: [],
      planHash: hex64('1'),
      approvalRequired: true,
      createdBy: ownerId,
    },
  });
  await db.buildConfig.create({
    data: {
      applicationId: appA,
      repoUrl: `https://git.example.test/${MARK_A}/repo.git`,
      buildServerId: serverA,
      pushRepo: 'registry.example.test/a',
      dockerfile: 'Dockerfile',
      createdBy: ownerId,
      updatedBy: ownerId,
    },
  });
  const buildA = uuidv7();
  await db.build.create({
    data: {
      id: buildA,
      applicationId: appA,
      buildServerId: serverA,
      status: 'succeeded',
      commitSha: hex64('2').slice(0, 40),
      trigger: 'manual',
      pushRepo: 'registry.example.test/a',
      deployAfter: false,
      log: [`build-log-${MARK_A}`],
      logTail: [`build-log-${MARK_A}`],
    },
  });
  const inspectionA = uuidv7();
  const inspJob = uuidv7();
  await db.job.create({
    data: {
      id: inspJob,
      serverId: serverA,
      type: 'source.inspect',
      status: 'succeeded',
      mutating: false,
      idempotencyKey: `insp-${MARK_A}`,
      expiresAt: new Date(Date.now() + 3600_000),
      correlationId: `insp-${MARK_A}`,
      result: { mark: MARK_A },
    },
  });
  await db.sourceInspection.create({
    data: {
      id: inspectionA,
      applicationId: appA,
      jobId: inspJob,
      commitSha: hex64('3').slice(0, 40),
      createdBy: ownerId,
    },
  });
  await db.managedRouting.create({
    data: {
      serverId: serverA,
      status: 'awaiting_approval',
      revisionId: uuidv7(),
      planHash: hex64('4'),
      approvalRequired: true,
      createdBy: ownerId,
    },
  });

  // ---------------------------------------------------------------- observability
  const ruleA = uuidv7();
  await db.alertRule.create({
    data: {
      id: ruleA,
      name: `rule-${MARK_A}`,
      scopeType: 'server',
      scopeId: serverA,
      kind: 'server_offline',
      severity: 'critical',
      createdBy: ownerId,
    },
  });
  const incidentA = uuidv7();
  await db.incident.create({
    data: {
      id: incidentA,
      ruleId: ruleA,
      ruleName: `rule-${MARK_A}`,
      kind: 'server_offline',
      targetType: 'server',
      targetId: serverA,
      targetName: `srv-${MARK_A}`,
      serverId: serverA,
      environment: 'development',
      severity: 'critical',
      startedAt: now,
    },
  });
  const ch = await t.http
    .post('/api/v1/notification-channels')
    .set(bearer(owner))
    .send({
      type: 'webhook',
      name: `chan-${MARK_A}`,
      config: { url: 'https://hooks.example.test/x', signingSecret: 'signing-secret-0123456789' },
    });
  if (ch.status !== 201) throw new Error(`channel: ${ch.status} ${JSON.stringify(ch.body)}`);
  const channel = ch.body.data.channel?.id ?? ch.body.data.id;

  const ig = await t.http
    .post('/api/v1/integrations/github')
    .set(bearer(owner))
    .send({ name: 'gh-global', webhookSecret: 'webhook-secret-0123456789' });
  if (ig.status !== 201) throw new Error(`integration: ${ig.status} ${JSON.stringify(ig.body)}`);
  const integration = ig.body.data.integration?.id ?? ig.body.data.id;
  const autoDeployA = uuidv7();
  await db.autoDeployPolicy.create({
    data: {
      id: autoDeployA,
      applicationId: appA,
      integrationId: integration,
      repo: `org/${MARK_A}`,
      branches: ['main'],
      imageTemplate: 'registry.example.test/a:{sha}',
      createdBy: ownerId,
    },
  });

  await db.webhookDelivery.create({
    data: {
      id: uuidv7(),
      integrationId: integration,
      deliveryId: `dlv-${MARK_A}`,
      event: 'push',
      repo: `org/${MARK_A}`,
      ref: 'refs/heads/main',
      after: hex64('8').slice(0, 40),
      signatureOk: true,
      result: 'deployed',
      deploymentIds: [deploymentA],
    },
  });

  // ---------------------------------------------------------------- backups
  const repo = uuidv7();
  await db.backupRepository.create({
    data: {
      id: repo,
      name: 'repo-global',
      baseUrl: 'https://backup.example.test',
      createdBy: ownerId,
    },
  });
  await db.backupRepoAccess.create({
    data: {
      repositoryId: repo,
      serverId: serverA,
      restUser: `ru-${MARK_A.toLowerCase()}`,
      restPasswordEnc: encryptSecret(t.config.masterKey, 'x', 'x'),
      repoPasswordEnc: encryptSecret(t.config.masterKey, 'x', 'x'),
      createdBy: ownerId,
      initializedAt: now,
    },
  });
  const policyA = uuidv7();
  await db.backupPolicy.create({
    data: {
      id: policyA,
      name: `policy-${MARK_A}`,
      serverId: serverA,
      repositoryId: repo,
      targets: [{ type: 'paths', paths: ['/srv/a'] }],
      scheduleCron: '0 3 * * *',
      timezone: 'UTC',
      retention: { keepDaily: 7 },
      verify: { level: 'check' },
      createdBy: ownerId,
      updatedBy: ownerId,
    },
  });
  const runA = uuidv7();
  await db.backupRun.create({
    data: {
      id: runA,
      policyId: policyA,
      serverId: serverA,
      repositoryId: repo,
      trigger: 'manual',
      status: 'uploaded',
      targets: [{ type: 'paths', paths: ['/srv/a'] }],
      snapshots: [{ targetIndex: 0, snapshotId: hex64('5'), tag: MARK_A }],
    },
  });
  const restoreA = uuidv7();
  await db.restore.create({
    data: {
      id: restoreA,
      runId: runA,
      snapshotId: hex64('5'),
      serverId: serverA,
      repositoryId: repo,
      target: { type: 'paths', paths: ['/srv/a'] },
      targetIndex: 0,
      status: 'planned',
      impact: { mark: MARK_A },
      planHash: hex64('6'),
      approvalRequired: true,
      createdBy: ownerId,
    },
  });

  // ---------------------------------------------------------------- P9 network / gateway on A
  const provider = uuidv7();
  await db.providerIntegration.create({
    data: {
      id: provider,
      provider: 'digitalocean',
      name: 'do-global',
      tokenEnc: encryptSecret(
        t.config.masterKey,
        `TEST_FAKE_DO_${MARK_A}`,
        `provider_integration:${provider}`,
      ),
      apiBase: 'https://api.digitalocean.com',
      status: 'ok',
      createdBy: ownerId,
    },
  });
  await db.serverNetworkInventory.create({
    data: {
      id: uuidv7(),
      serverId: serverA,
      source: 'inventory',
      region: 'lab1',
      vpcUuid: `vpc-${MARK_A.toLowerCase()}`,
      vpcName: `vpcname-${MARK_A}`,
      privateIpv4: '10.77.0.1',
      observedAt: now,
    },
  });
  const gwApp = uuidv7();
  await db.application.create({
    data: {
      id: gwApp,
      serverId: serverA,
      name: 'ppanel-gateway',
      kind: 'gateway',
      ownershipMode: 'managed',
      sourceFindingFingerprint: `gateway:server:${serverA}`,
    },
  });
  const gatewayA = uuidv7();
  await db.gateway.create({
    data: {
      id: gatewayA,
      serverId: serverA,
      name: `gw-${MARK_A.toLowerCase()}`,
      applicationId: gwApp,
      createdBy: ownerId,
    },
  });
  const routeA = uuidv7();
  await db.gatewayRoute.create({
    data: {
      id: routeA,
      gatewayId: gatewayA,
      domain: `r-${MARK_A.toLowerCase()}.example.test`,
      mode: 'hybrid',
      backends: [{ serverId: serverA, address: '10.77.0.1', port: 8080 }],
    },
  });
  const planA = uuidv7();
  await db.gatewayChangePlan.create({
    data: {
      id: planA,
      gatewayId: gatewayA,
      status: 'awaiting_approval',
      routesSnapshot: [],
      rendered: [],
      planHash: hex64('7'),
      shadowResults: [],
      createdBy: ownerId,
    },
  });
  const diagTestA = uuidv7();
  await db.networkConnectivityTest.create({
    data: {
      id: diagTestA,
      serverId: serverA,
      kind: 'diagnose',
      params: { mark: MARK_A },
      result: { mark: MARK_A },
      status: 'succeeded',
      requestedBy: ownerId,
      finishedAt: now,
    },
  });

  // ---------------------------------------------------------------- P10 SSH (server A)
  const sshKey = generateEd25519();
  const sshCredential = uuidv7();
  await db.sshCredential.create({
    data: {
      id: sshCredential,
      name: 'global ssh key',
      kind: 'generated',
      algorithm: sshKey.algorithm,
      publicKey: sshKey.publicKey,
      fingerprintSha256: sshKey.fingerprintSha256,
      privateKeyEnc: encryptSecret(
        t.config.masterKey,
        sshKey.privateOpenSsh,
        credentialAad(sshCredential),
      ),
      createdBy: ownerId,
    },
  });
  const sshDeploymentA = uuidv7();
  await db.sshKeyDeployment.create({
    data: {
      id: sshDeploymentA,
      serverId: serverA,
      credentialId: sshCredential,
      sshUser: 'ops',
      status: 'installed',
      lastError: `dep-${MARK_A}`,
    },
  });
  const sshEndpointA = uuidv7();
  await db.sshEndpoint.create({
    data: {
      id: sshEndpointA,
      serverId: serverA,
      path: 'private',
      host: '10.77.0.1',
      port: 22,
      allowedUsers: ['ops'],
    },
  });
  const sshHostKeyA = uuidv7();
  await db.sshHostKey.create({
    data: {
      id: sshHostKeyA,
      serverId: serverA,
      endpointId: sshEndpointA,
      algorithm: 'ssh-ed25519',
      fingerprintSha256: `SHA256:${MARK_A}${'h'.repeat(35)}`,
      publicKey: `ssh-ed25519 AAAA${MARK_A}`,
      status: 'trusted',
      seenVia: 'scan',
      trustedBy: ownerId,
      trustedAt: now,
    },
  });
  const sshGrantA = uuidv7();
  await db.sshAccessGrant.create({
    data: {
      id: sshGrantA,
      userId: ownerId,
      serverId: serverA,
      sshUser: 'ops',
      endpointPath: 'private',
      reason: `grant-${MARK_A}`,
      durationMin: 60,
      status: 'active',
      grantHash: hex64('9'),
      startsAt: now,
      expiresAt: new Date(now.getTime() + 3_600_000),
    },
  });
  const sshSessionA = uuidv7();
  await db.sshSession.create({
    data: {
      id: sshSessionA,
      grantId: sshGrantA,
      userId: ownerId,
      serverId: serverA,
      sshUser: 'ops',
      endpointPath: 'private',
      endpointHost: '10.77.0.1',
      endpointPort: 22,
      credentialFingerprint: sshKey.fingerprintSha256,
      status: 'closed',
      endReason: 'client_closed',
      clientIp: '127.0.0.1',
      closedAt: now,
    },
  });

  // ---------------------------------------------------------------- P11 firewall on A
  const fwBackendA = uuidv7();
  const nftCaps = {
    ingress: true,
    egress: true,
    deny: true,
    ranges: true,
    ipv6: true,
    interfaces: true,
    defaults: true,
    atomicApply: true,
    timedRollback: true,
    centerTimedRollback: false,
    implicitDeny: false,
  };
  await db.firewallBackend.create({
    data: {
      id: fwBackendA,
      kind: 'nftables',
      serverId: serverA,
      name: 'nftables',
      capabilities: nftCaps,
      status: 'ok',
      lastAppliedSha256: hex64('1'),
    },
  });
  // an unreviewed drift on A (pPanel table edited by hand)
  await db.firewallObservation.create({
    data: {
      id: uuidv7(),
      serverId: serverA,
      backendId: fwBackendA,
      inspectedAt: now,
      ppanelPresent: true,
      ppanelSha256: hex64('2'),
      ppanelRules: [],
      external: { nftables: [{ family: 'inet', table: `ext-${MARK_A}`, chains: [] }], ufw: [] },
      rawSha256: hex64('3'),
      drift: true,
    },
  });
  const fwCloud = uuidv7();
  await db.firewallBackend.create({
    data: {
      id: fwCloud,
      kind: 'do_cloud',
      providerIntegrationId: provider,
      externalId: 'fw-global',
      name: 'do-fw-global',
      capabilities: {
        ...nftCaps,
        deny: false,
        interfaces: false,
        defaults: false,
        implicitDeny: true,
      },
      status: 'ok',
      cloudState: {
        status: 'succeeded',
        dropletIds: [],
        tags: [],
        inboundRules: [],
        outboundRules: [],
      },
    },
  });
  const fwPolicy = uuidv7();
  const fwVersion = uuidv7();
  const fwRules = [
    {
      id: 'ssh-center',
      direction: 'in',
      action: 'allow',
      protocol: 'tcp',
      ports: '22',
      sources: [{ kind: 'center' }],
    },
  ];
  await db.firewallPolicy.create({
    data: { id: fwPolicy, name: 'fw-global', targetKind: 'host', createdBy: ownerId },
  });
  await db.firewallPolicyVersion.create({
    data: {
      id: fwVersion,
      policyId: fwPolicy,
      version: 1,
      rules: fwRules,
      defaults: { inbound: 'drop', outbound: 'accept' },
      sha256: hex64('4'),
      createdBy: ownerId,
    },
  });
  const fwAssignmentA = uuidv7();
  await db.firewallAssignment.create({
    data: {
      id: fwAssignmentA,
      policyId: fwPolicy,
      scopeType: 'server',
      scopeId: serverA,
      createdBy: ownerId,
    },
  });
  const fwRolloutA = uuidv7();
  await db.firewallRollout.create({
    data: {
      id: fwRolloutA,
      policyId: fwPolicy,
      versionId: fwVersion,
      status: 'partially_applied',
      plan: {
        versionSha256: hex64('4'),
        risk: 'low',
        requiredAcknowledgements: [],
        targets: [],
      },
      planHash: hex64('5'),
      approvalRequired: false,
      createdBy: ownerId,
      targets: {
        create: [
          {
            id: uuidv7(),
            backendId: fwBackendA,
            serverId: serverA,
            stage: 'batch',
            position: 0,
            status: 'committed',
            desired: { rules: [], defaults: { inbound: 'accept', outbound: 'accept' } },
            previousRules: { present: false, rules: [], defaults: null, sha256: null },
          },
          {
            id: uuidv7(),
            backendId: fwBackendA,
            serverId: serverA,
            stage: 'batch',
            position: 1,
            status: 'failed',
            errorCode: `ERR_${MARK_A}`,
            desired: { rules: [], defaults: { inbound: 'accept', outbound: 'accept' } },
          },
        ],
      },
    },
  });

  // ---------------------------------------------------------------- P12 plugins / databases on A
  const f2b = JSON.parse(readFileSync(path.join(REPO, 'catalog/plugins/fail2ban.json'), 'utf8'));
  const pluginPlanA = uuidv7();
  await db.pluginPlan.create({
    data: {
      id: pluginPlanA,
      pluginId: 'fail2ban',
      action: 'install',
      versionId: 'archive',
      options: { banTime: '1h' },
      manifest: f2b,
      manifestSha256: hex64('6'),
      risk: 'low',
      status: 'awaiting_approval',
      planHash: hex64('7'),
      approvalRequired: true,
      approvalReasons: ['production'],
      createdBy: ownerId,
      expiresAt: new Date(Date.now() + 3_600_000),
      targets: {
        create: [
          {
            id: uuidv7(),
            serverId: serverA,
            position: 0,
            status: 'ok',
            preflightDone: true,
            actions: [`install on srv-${MARK_A}`],
            installationState: null,
          },
        ],
      },
    },
  });
  const pluginInstallationA = uuidv7();
  const pluginOperationA = uuidv7();
  await db.pluginInstallation.create({
    data: {
      id: pluginInstallationA,
      serverId: serverA,
      pluginId: 'postgresql',
      versionId: '16',
      adapter: 'postgresql',
      scope: 'host',
      options: { bind: 'localhost', port: 5432 },
      state: 'installed',
      manifestSha256: hex64('8'),
      lastOperationId: pluginOperationA,
      recovery: [`recover-${MARK_A}`],
    },
  });
  await db.pluginOperation.create({
    data: {
      id: pluginOperationA,
      serverId: serverA,
      pluginId: 'postgresql',
      installationId: pluginInstallationA,
      action: 'install',
      versionId: '16',
      status: 'succeeded',
      result: { status: 'installed', note: `op-${MARK_A}` },
      createdBy: ownerId,
    },
  });
  const dbInstanceA = uuidv7();
  await db.databaseInstance.create({
    data: {
      id: dbInstanceA,
      serverId: serverA,
      engine: 'postgresql',
      version: '16.10',
      pluginInstallationId: pluginInstallationA,
      port: 5432,
      bind: 'localhost',
      listenAddress: '127.0.0.1',
      status: 'active',
    },
  });
  const dbCredentialA = uuidv7();
  await db.databaseCredentialRef.create({
    data: {
      id: dbCredentialA,
      role: 'dba_marka',
      secretEnc: sealDbPassword(t.config.masterKey, dbCredentialA, 'w'.repeat(43)),
    },
  });
  const managedDbA = uuidv7();
  await db.managedDatabase.create({
    data: {
      id: managedDbA,
      instanceId: dbInstanceA,
      name: 'db_marka',
      ownerRole: 'dba_marka',
      credentialRefId: dbCredentialA,
      status: 'ready',
      createdBy: ownerId,
    },
  });
  const dbOperationA = uuidv7();
  await db.databaseOperation.create({
    data: {
      id: dbOperationA,
      kind: 'rotate',
      instanceId: dbInstanceA,
      managedDatabaseId: managedDbA,
      status: 'awaiting_approval',
      params: { role: 'dba_marka' },
      planHash: hex64('9'),
      approvalRequired: true,
      createdBy: ownerId,
    },
  });

  // ---------------------------------------------------------------- enrollment / users
  const en = await t.http
    .post('/api/v1/enrollments')
    .set(bearer(owner))
    .send({ name: `enr-${MARK_A.toLowerCase()}`, environment: 'production' });
  if (en.status !== 201) throw new Error(`enrollment: ${en.status} ${JSON.stringify(en.body)}`);
  const enrollmentProd = en.body.data.enrollment?.id ?? en.body.data.id;

  const targetUser = await createUser(t, ownerId, `target-${MARK_A.toLowerCase()}@ppanel.local`, [
    { roleKey: 'viewer', scopeType: 'server', scopeId: serverA },
  ]);
  const targetBinding = (await db.roleBinding.findFirstOrThrow({ where: { userId: targetUser } }))
    .id;
  await createUser(t, ownerId, 'scoped-b@ppanel.local', [
    { roleKey: 'ops_admin', scopeType: 'server', scopeId: serverB },
  ]);
  await createUser(t, ownerId, 'scoped-owner-b@ppanel.local', [
    { roleKey: 'platform_owner', scopeType: 'server', scopeId: serverB },
  ]);
  await createUser(t, ownerId, 'scoped-viewer-b@ppanel.local', [
    { roleKey: 'viewer', scopeType: 'server', scopeId: serverB },
  ]);

  // ---------------------------------------------------------------- P13 MCP / approvals
  await t.http.get('/api/v1/oauth/jwks'); // signing key created up front (snapshots stay stable)
  const mcpClient = uuidv7();
  await db.mcpClient.create({
    data: {
      id: mcpClient,
      name: 'sec-agent',
      kind: 'custom',
      ownerUserId: ownerId,
      grantTypes: ['client_credentials', 'authorization_code'],
      redirectUris: ['http://127.0.0.1:33418/cb'],
      scopes: ['fleet:read', 'deploy:read', 'deploy:uat', 'approvals:request'],
      environments: ['development', 'uat'],
      createdBy: ownerId,
    },
  });
  const aiPolicy = uuidv7();
  await db.aiAutomationPolicy.create({
    data: {
      id: aiPolicy,
      clientId: mcpClient,
      environment: 'development',
      mode: 'active',
      createdBy: ownerId,
    },
  });
  const approvalRequestA = uuidv7();
  await db.approvalRequest.create({
    data: {
      id: approvalRequestA,
      subjectType: 'deployment',
      subjectId: deploymentPendingA,
      requestedByKind: 'mcp_client',
      requestedById: mcpClient,
      environment: 'development',
      serverId: serverA,
      applicationId: appA,
      action: 'deployment.create',
      artifact: { image: `registry.example.test/${MARK_A.toLowerCase()}@sha256:${hex64('e')}` },
      planHash: hex64('f'),
      risk: 'HIGH',
      expiresAt: new Date(Date.now() + 3600_000),
    },
  });
  const invocationA = uuidv7();
  await db.mcpToolInvocation.create({
    data: {
      id: invocationA,
      clientId: mcpClient,
      tool: 'w3_deployment_status',
      outcome: 'ok',
      correlationId: `corr-${MARK_A}`,
      resourceType: 'deployment',
      resourceId: deploymentA,
    },
  });
  const oauthRequest = uuidv7();
  await db.mcpOAuthCode.create({
    data: {
      id: oauthRequest,
      clientId: mcpClient,
      status: 'pending',
      redirectUri: 'http://127.0.0.1:33418/cb',
      scopes: ['fleet:read'],
      state: 'sec-state',
      codeChallenge: 'x'.repeat(43),
      resource: t.config.PPANEL_MCP_RESOURCE_URL,
      expiresAt: new Date(Date.now() + 3600_000),
    },
  });

  const p: Principals = {
    owner,
    viewer: await login(t, 'user1'),
    deployer: await login(t, 'dev'),
    scopedB: await loginEmail(t, 'scoped-b@ppanel.local'),
    scopedOwnerB: await loginEmail(t, 'scoped-owner-b@ppanel.local'),
    scopedViewerB: await loginEmail(t, 'scoped-viewer-b@ppanel.local'),
  };
  const ids: WorldIds = {
    serverA,
    serverB,
    appA,
    composeAppA,
    nginxAppA,
    deploymentA,
    deploymentPendingA,
    revisionA,
    jobA,
    scanA,
    buildA,
    inspectionA,
    ruleA,
    incidentA,
    channel,
    integration,
    autoDeployA,
    repo,
    policyA,
    runA,
    restoreA,
    enrollmentProd,
    targetUser,
    targetBinding,
    groupA,
    provider,
    gatewayA,
    routeA,
    planA,
    diagTestA,
    sshCredential,
    sshDeploymentA,
    sshHostKeyA,
    sshGrantA,
    sshSessionA,
    fwPolicy,
    fwVersion,
    fwAssignmentA,
    fwBackendA,
    fwRolloutA,
    fwCloud,
    pluginPlanA,
    pluginOperationA,
    pluginInstallationA,
    dbInstanceA,
    managedDbA,
    dbCredentialA,
    dbOperationA,
    mcpClient,
    aiPolicy,
    approvalRequestA,
    invocationA,
    oauthRequest,
  };
  void sha256Hex;
  // server-B principals must never see any of these (global admin objects included: they need a
  // *global* binding).
  // Server-B principals must never see any of these. Excluded (global, non-secret metadata that a
  // scoped principal legitimately needs, accepted in SECURITY_TEST_REPORT.md SEC-P7-A1): server group
  // ids/names, GitHub integration ids/names, backup repository ids/names/baseUrl. The repository's
  // per-server access entries (restUser, url) of server A stay in the set via MARK_A.
  // P10: SSH credentials are global objects (public key metadata; deployments filtered by scope).
  const GLOBAL_OK = new Set([
    'serverB',
    'groupA',
    'integration',
    'repo',
    'provider',
    'sshCredential',
    // P11: firewall policies / versions / cloud firewalls are global objects (assignments and
    // rollout targets of server A are filtered by scope)
    'fwPolicy',
    'fwVersion',
    'fwCloud',
  ]);
  const aSecrets = [
    MARK_A,
    MARK_A.toLowerCase(),
    ...Object.entries(ids)
      .filter(([k]) => !GLOBAL_OK.has(k))
      .map(([, v]) => v),
  ];
  return { t, p, ids, aSecrets };
}
