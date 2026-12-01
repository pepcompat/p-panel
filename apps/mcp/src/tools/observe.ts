import { LOG_LEVELS, LOG_SOURCES } from '@ppanel/shared-contracts';
import { z } from 'zod';
import { cursor, environment, id, limit, listOf, obj, pagedList, record } from './common';
import { decodeCursor, encodeCursor, redactDeep, untrusted } from './sanitize';
import { defineTool, UNTRUSTED_NOTE, type ToolContext, type ToolOutcome } from './types';

export const monitoringSummary = defineTool({
  name: 'w3_monitoring_summary',
  title: 'Monitoring summary',
  description:
    'Fleet monitoring summary: per server status, latest CPU/memory/disk sample (stale samples are flagged, never zeroed), containers and log-shipping health, plus counts.',
  input: z.object({ environment: environment.optional() }).strict(),
  output: z.object({ counts: record, servers: z.array(record) }).passthrough(),
  async handler(input, ctx) {
    const res = await ctx.get<unknown[]>('/metrics/fleet');
    let servers = (Array.isArray(res.data) ? res.data : []).map(obj);
    if (input.environment) servers = servers.filter((s) => s.environment === input.environment);
    const counts: Record<string, number> = { total: servers.length };
    for (const s of servers) {
      const k = String(s.status ?? 'unknown');
      counts[k] = (counts[k] ?? 0) + 1;
    }
    counts.stale = servers.filter((s) => s.stale === true).length;
    return { data: redactDeep({ counts, servers }) };
  },
});

export const monitoringAlerts = defineTool({
  name: 'w3_monitoring_alerts',
  title: 'Alerts and incidents',
  description: 'Incidents (fired alerts) in your scope. Filters: status, severity. Paginated.',
  input: z
    .object({
      status: z.enum(['firing', 'acknowledged', 'resolved']).optional(),
      severity: z.enum(['info', 'warning', 'critical']).optional(),
      limit,
      cursor,
    })
    .strict(),
  output: listOf(record),
  handler: (input, ctx) =>
    pagedList(ctx, 'w3_monitoring_alerts', '/incidents', input, {
      status: input.status,
      severity: input.severity,
    }),
});

export const logsQuery = defineTool({
  name: 'w3_logs_query',
  title: 'Query logs',
  description: `Search redacted logs of a server or application (plain substring search, never raw LogQL; ≤ 7 days), paginated with an opaque cursor. With appId + tail: the live container log tail of a container application instead (redacted by the Center). ${UNTRUSTED_NOTE}`,
  input: z
    .object({
      serverId: z.string().uuid().optional(),
      appId: z.string().uuid().optional(),
      source: z.enum(LOG_SOURCES).optional(),
      level: z.enum(LOG_LEVELS).optional().describe('minimum level'),
      q: z.string().min(1).max(200).optional().describe('plain substring'),
      from: z.string().datetime().optional().describe('ISO-8601 (default: to − 1h)'),
      to: z.string().datetime().optional().describe('ISO-8601 (default: now)'),
      tail: z
        .number()
        .int()
        .min(1)
        .max(500)
        .optional()
        .describe('with appId: live container log tail (last N lines) instead of the log store'),
      limit,
      cursor,
    })
    .strict()
    .refine((v) => Boolean(v.serverId || v.appId), {
      message: 'serverId or appId is required',
      path: ['serverId'],
    })
    .refine((v) => v.tail === undefined || Boolean(v.appId), {
      message: 'tail needs appId',
      path: ['tail'],
    }),
  output: z.object({ items: z.array(record), retention: z.unknown().optional() }).passthrough(),
  async handler(input, ctx) {
    if (input.tail !== undefined && input.appId) return containerTail(ctx, input.appId, input.tail);
    const state = decodeCursor('w3_logs_query', input.cursor);
    const res = await ctx.get<unknown[]>('/logs/query', {
      serverId: input.serverId,
      appId: input.appId,
      source: input.source,
      level: input.level,
      q: input.q,
      from: input.from,
      to: input.to,
      limit: input.limit,
      cursor: state?.c,
    });
    const rows = (Array.isArray(res.data) ? res.data : []).map(obj);
    const items = rows.map((r) => ({
      ts: r.ts,
      serverId: r.serverId ?? null,
      appId: r.appId ?? null,
      source: r.source ?? null,
      level: r.level ?? null,
      line: untrusted(`log.${String(r.source ?? 'unknown')}`, r.line ?? ''),
    }));
    const next = res.paginate?.nextCursor;
    const hasMore = Boolean(res.paginate?.hasMore && next);
    return {
      data: { items, retention: obj(res.meta).retention ?? undefined },
      page: {
        cursor: hasMore ? encodeCursor({ t: 'w3_logs_query', c: String(next) }) : null,
        hasMore,
      },
    };
  },
});

/** GET /applications/:id/logs?tail= → 200 lines, or 202 pending (poll with jobId, ≤ ~20 s). */
async function containerTail(ctx: ToolContext, appId: string, tail: number): Promise<ToolOutcome> {
  let res = await ctx.get(`/applications/${appId}/logs`, { tail });
  const deadline = Date.now() + 20_000;
  while (res.status === 202 && Date.now() < deadline) {
    const jobId = obj(res.data).jobId;
    await new Promise((r) => setTimeout(r, 1000));
    res = await ctx.get(`/applications/${appId}/logs`, {
      tail,
      jobId: typeof jobId === 'string' ? jobId : undefined,
    });
  }
  const d = obj(res.data);
  if (res.status === 202) {
    return {
      data: { items: [], pending: true },
      status: 'pending',
      ...(typeof d.jobId === 'string' ? { jobId: d.jobId } : {}),
    };
  }
  const lines = Array.isArray(d.lines) ? d.lines : [];
  return {
    data: {
      items: lines.map((l) => ({
        source: 'container',
        appId,
        line: untrusted('log.container', typeof l === 'string' ? l : (obj(l).line ?? l)),
      })),
      truncated: d.truncated === true,
      container: redactDeep(d.container ?? null),
    },
    status: String(d.status ?? 'succeeded'),
    resourceId: appId,
    ...(typeof d.jobId === 'string' ? { jobId: d.jobId } : {}),
    page: { cursor: null, hasMore: false },
  };
}

export const incidentDiagnose = defineTool({
  name: 'w3_incident_diagnose',
  title: 'Diagnose an incident',
  description: `Gather facts about one incident: the incident and its timeline, the target's current health, and (with logs:read) recent warning/error log lines around it. Read only; suggests nothing is executed. ${UNTRUSTED_NOTE}`,
  input: z
    .object({
      incidentId: id('incident'),
      logLines: z.number().int().min(0).max(100).default(30),
    })
    .strict(),
  output: z
    .object({
      incident: record,
      target: record.nullable(),
      logs: z.array(record),
      notes: z.array(z.string()),
    })
    .passthrough(),
  async handler(input, ctx) {
    const inc = obj(redactDeep((await ctx.get(`/incidents/${input.incidentId}`)).data));
    const notes: string[] = [];
    const timeline = Array.isArray(inc.timeline)
      ? inc.timeline.map((t) => {
          const e = obj(t);
          return {
            ...e,
            detail: e.detail === undefined ? undefined : untrusted('incident.timeline', e.detail),
          };
        })
      : [];
    const serverId = typeof inc.serverId === 'string' ? inc.serverId : undefined;
    const target = obj(inc.target);
    const appId = target.type === 'app' && typeof target.id === 'string' ? target.id : undefined;
    let health: Record<string, unknown> | null = null;
    if (serverId) {
      try {
        const s = obj((await ctx.get(`/servers/${serverId}`)).data);
        health = {
          serverId,
          status: s.status,
          lastHeartbeatAt: s.lastHeartbeatAt,
          metrics: s.metrics,
        };
      } catch {
        try {
          const hb = await ctx.get<unknown[]>(`/servers/${serverId}/heartbeats`, { limit: 3 });
          health = {
            serverId,
            recentHeartbeats: Array.isArray(hb.data) ? hb.data.slice(0, 3) : [],
          };
        } catch {
          notes.push('server health unavailable');
        }
      }
    }
    let logs: Record<string, unknown>[] = [];
    if (input.logLines > 0 && (serverId || appId)) {
      if (!ctx.hasScope('logs:read')) {
        notes.push('logs omitted: the token has no logs:read scope');
      } else {
        try {
          const started =
            typeof inc.startedAt === 'string' ? Date.parse(inc.startedAt) : Date.now();
          const from = new Date(
            Math.max(started - 15 * 60_000, Date.now() - 7 * 86400_000),
          ).toISOString();
          const res = await ctx.get<unknown[]>('/logs/query', {
            serverId: appId ? undefined : serverId,
            appId,
            level: 'warn',
            from,
            limit: input.logLines,
          });
          logs = (Array.isArray(res.data) ? res.data : []).map(obj).map((r) => ({
            ts: r.ts,
            level: r.level ?? null,
            source: r.source ?? null,
            line: untrusted(`log.${String(r.source ?? 'unknown')}`, r.line ?? ''),
          }));
        } catch {
          notes.push('logs unavailable (log backend or permission)');
        }
      }
    }
    return {
      data: {
        incident: { ...inc, timeline },
        target: redactDeep(health) as Record<string, unknown> | null,
        logs,
        notes,
      },
      status: String(inc.status ?? ''),
      resourceId: input.incidentId,
    };
  },
});

export const observeTools = [monitoringSummary, monitoringAlerts, logsQuery, incidentDiagnose];
