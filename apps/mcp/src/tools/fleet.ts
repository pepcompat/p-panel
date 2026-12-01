import { z } from 'zod';
import { cursor, environment, id, limit, listOf, obj, pagedList, pick, record } from './common';
import { redactDeep } from './sanitize';
import { defineTool } from './types';

const SERVER_SUMMARY = [
  'id',
  'name',
  'hostname',
  'environment',
  'groupId',
  'tags',
  'status',
  'lastHeartbeatAt',
  'agentVersion',
  'os',
  'capabilities',
  'metrics',
  'connectionPolicy',
] as const;

export const serversList = defineTool({
  name: 'w3_servers_list',
  title: 'List servers',
  description:
    'List servers in your scope (name, environment, status, heartbeat, latest metrics). Filters: environment, status, q (name search). Paginated (limit ≤ 50, opaque cursor).',
  input: z
    .object({
      environment: environment.optional(),
      status: z.enum(['enrolling', 'online', 'degraded', 'offline', 'stale', 'revoked']).optional(),
      q: z.string().trim().min(1).max(100).optional().describe('name / hostname search'),
      limit,
      cursor,
    })
    .strict(),
  output: listOf(record),
  handler: (input, ctx) =>
    pagedList(
      ctx,
      'w3_servers_list',
      '/servers',
      input,
      { environment: input.environment, status: input.status, q: input.q },
      (s) => pick(s, SERVER_SUMMARY),
    ),
});

export const serverGet = defineTool({
  name: 'w3_server_get',
  title: 'Get server',
  description:
    'Get one server: environment, status, OS, provider, addresses, capabilities, latest metrics.',
  input: z.object({ serverId: id('server') }).strict(),
  output: record,
  async handler(input, ctx) {
    const res = await ctx.get(`/servers/${input.serverId}`);
    return { data: redactDeep(res.data), resourceId: input.serverId };
  },
});

export const serverHealth = defineTool({
  name: 'w3_server_health',
  title: 'Server health',
  description:
    'Health of one server: status (online/degraded/stale/offline), last heartbeat, latest metrics (stale metrics are flagged, never zeroed) and recent heartbeats.',
  input: z
    .object({
      serverId: id('server'),
      heartbeats: z
        .number()
        .int()
        .min(0)
        .max(20)
        .default(5)
        .describe('recent heartbeats to include'),
    })
    .strict(),
  output: z
    .object({
      server: record,
      heartbeats: z.array(record),
    })
    .passthrough(),
  async handler(input, ctx) {
    const srv = await ctx.get(`/servers/${input.serverId}`);
    let heartbeats: unknown[] = [];
    if (input.heartbeats > 0) {
      const hb = await ctx.get<unknown[]>(`/servers/${input.serverId}/heartbeats`, {
        limit: input.heartbeats,
      });
      heartbeats = Array.isArray(hb.data) ? hb.data.slice(0, input.heartbeats) : [];
    }
    return {
      data: redactDeep({
        server: pick(srv.data, [
          'id',
          'name',
          'environment',
          'status',
          'lastHeartbeatAt',
          'agentVersion',
          'metrics',
        ]),
        heartbeats,
      }),
      status: String(obj(srv.data).status ?? ''),
      resourceId: input.serverId,
    };
  },
});

export const serverNetwork = defineTool({
  name: 'w3_server_network',
  title: 'Server network',
  description:
    'Network view of one server: addresses (public/private, verified), connection policy, provider (region, VPC) and its place in the topology.',
  input: z.object({ serverId: id('server') }).strict(),
  output: record,
  async handler(input, ctx) {
    const srv = await ctx.get(`/servers/${input.serverId}`);
    const s = obj(srv.data);
    return {
      data: redactDeep({
        serverId: s.id,
        name: s.name,
        environment: s.environment,
        addresses: s.addresses ?? [],
        connectionPolicy: s.connectionPolicy ?? null,
        managementPath: s.managementPath ?? null,
        provider: s.provider ?? null,
      }),
      resourceId: input.serverId,
    };
  },
});

export const networkDiagnostics = defineTool({
  name: 'w3_network_diagnostics',
  title: 'Network diagnostics results',
  description:
    'Results of network diagnostics already run on a server (results only: this tool never starts a test). Pass testId for one result.',
  input: z
    .object({
      serverId: id('server'),
      testId: z.string().uuid().optional(),
      limit,
      cursor,
    })
    .strict(),
  output: z.union([listOf(record), record]),
  async handler(input, ctx) {
    if (input.testId) {
      const res = await ctx.get(`/network-diagnostics/${input.testId}`);
      return { data: redactDeep(res.data), resourceId: input.testId };
    }
    return pagedList(
      ctx,
      'w3_network_diagnostics',
      `/servers/${input.serverId}/network-diagnostics`,
      input,
    );
  },
});

export const fleetTools = [serversList, serverGet, serverHealth, serverNetwork, networkDiagnostics];
