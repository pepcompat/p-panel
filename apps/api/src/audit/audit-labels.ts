/**
 * 0.9.0-rc.2: display names for audit events, resolved at read time (never stored, never logged).
 * One query per actor/target type per page; unknown types or rows that no longer exist → null.
 */
import { UUID_RE } from '../common/ids';
import type { PrismaService } from '../common/prisma.service';

type Lookup = (ids: string[]) => Promise<Array<{ id: string; label: string | null }>>;

function lookups(prisma: PrismaService): Record<string, Lookup> {
  const byName =
    (
      find: (args: {
        where: { id: { in: string[] } };
        select: { id: true; name: true };
      }) => Promise<Array<{ id: string; name: string }>>,
    ): Lookup =>
    async (ids) =>
      (await find({ where: { id: { in: ids } }, select: { id: true, name: true } })).map((r) => ({
        id: r.id,
        label: r.name,
      }));
  const users: Lookup = async (ids) =>
    (
      await prisma.user.findMany({
        where: { id: { in: ids } },
        select: { id: true, displayName: true, email: true },
      })
    ).map((u) => ({ id: u.id, label: u.displayName.trim() || u.email }));
  return {
    user: users,
    server: byName((a) => prisma.server.findMany(a)),
    application: byName((a) => prisma.application.findMany(a)),
    mcp_client: byName((a) => prisma.mcpClient.findMany(a)),
    firewall_policy: byName((a) => prisma.firewallPolicy.findMany(a)),
    backup_policy: byName((a) => prisma.backupPolicy.findMany(a)),
    backup_repository: byName((a) => prisma.backupRepository.findMany(a)),
    gateway: byName((a) => prisma.gateway.findMany(a)),
    ssh_credential: byName((a) => prisma.sshCredential.findMany(a)),
    managed_database: byName((a) => prisma.managedDatabase.findMany(a)),
    notification_channel: byName((a) => prisma.notificationChannel.findMany(a)),
    alert_rule: byName((a) => prisma.alertRule.findMany(a)),
    server_group: byName((a) => prisma.serverGroup.findMany(a)),
    provider_integration: byName((a) => prisma.providerIntegration.findMany(a)),
    integration: byName((a) => prisma.integration.findMany(a)),
  };
}

/** actorType → lookup kind (agent actors are servers). */
const ACTOR_KIND: Record<string, string> = {
  user: 'user',
  agent: 'server',
  mcp_client: 'mcp_client',
};

export interface LabelInput {
  actorId: string | null;
  actorType: string;
  targetId: string | null;
  targetType: string | null;
}

export async function resolveAuditLabels(
  prisma: PrismaService,
  rows: LabelInput[],
): Promise<Array<{ actorLabel: string | null; targetLabel: string | null }>> {
  const table = lookups(prisma);
  const wanted = new Map<string, Set<string>>();
  const want = (kind: string | undefined | null, id: string | null) => {
    if (!kind || !id || !table[kind] || !UUID_RE.test(id)) return;
    let s = wanted.get(kind);
    if (!s) wanted.set(kind, (s = new Set()));
    s.add(id.toLowerCase());
  };
  for (const r of rows) {
    want(ACTOR_KIND[r.actorType], r.actorId);
    want(r.targetType, r.targetId);
  }
  const resolved = new Map<string, Map<string, string | null>>();
  await Promise.all(
    [...wanted.entries()].map(async ([kind, ids]) => {
      const found = await table[kind]!([...ids]);
      resolved.set(kind, new Map(found.map((f) => [f.id.toLowerCase(), f.label])));
    }),
  );
  const label = (kind: string | undefined | null, id: string | null): string | null => {
    if (!kind || !id) return null;
    return resolved.get(kind)?.get(id.toLowerCase()) ?? null;
  };
  return rows.map((r) => ({
    actorLabel: label(ACTOR_KIND[r.actorType], r.actorId),
    targetLabel: label(r.targetType, r.targetId),
  }));
}
