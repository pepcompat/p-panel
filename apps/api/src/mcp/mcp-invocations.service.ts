import { Injectable } from '@nestjs/common';
import type { McpInvocationOutcome, McpToolInvocationView } from '@ppanel/shared-contracts';
import { type McpToolInvocation, Prisma } from '@prisma/client';
import { AppError } from '../common/app-error';
import { Paginated } from '../common/envelope';
import { uuidv7 } from '../common/ids';
import { logger, redact } from '../common/logger';
import { PrismaService } from '../common/prisma.service';
import { buildWhere, paginate, type ParsedQuery } from '../common/query-builder';

const RANK: Record<McpInvocationOutcome, number> = { pending: 0, ok: 1, error: 2, denied: 3 };

/** Worst-of merge: an outcome can only get worse (pending < ok < error < denied). */
export function worseOutcome(
  a: McpInvocationOutcome,
  b: McpInvocationOutcome,
): McpInvocationOutcome {
  return RANK[b] > RANK[a] ? b : a;
}

export function outcomeOfStatus(status: number): McpInvocationOutcome {
  if (status < 400) return 'ok';
  if (status === 401 || status === 403) return 'denied';
  return 'error';
}

/** Inputs are stored redacted and bounded (16 KiB of JSON). */
export function redactInput(raw: unknown): Prisma.InputJsonValue | undefined {
  if (raw === undefined || raw === null) return undefined;
  const red = redact(raw);
  const s = JSON.stringify(red);
  if (s.length > 16 * 1024) return { truncated: true, size: s.length };
  return red as Prisma.InputJsonValue;
}

/**
 * McpToolInvocation: one row per MCP tool call, created by the Center when the MCP server exchanges
 * a token for that tool (so a call cannot reach the Center without a row), then updated by every
 * Center request made with that token (outcome worst-of, call count, duration).
 */
@Injectable()
export class McpInvocationsService {
  constructor(private readonly prisma: PrismaService) {}

  async create(data: {
    clientId: string;
    tool: string;
    sessionId: string | null;
    correlationId: string;
    idempotencyKey: string | null;
    input: unknown;
    outcome: McpInvocationOutcome;
    errorCode?: string | null;
    tokenJti?: string | null;
  }): Promise<McpToolInvocation> {
    return this.prisma.mcpToolInvocation.create({
      data: {
        id: uuidv7(),
        clientId: data.clientId,
        tool: data.tool.slice(0, 100),
        sessionId: data.sessionId?.slice(0, 200) ?? null,
        correlationId: data.correlationId,
        idempotencyKey: data.idempotencyKey,
        inputRedacted: redactInput(data.input),
        outcome: data.outcome,
        errorCode: data.errorCode ?? null,
        tokenJti: data.tokenJti ?? null,
        durationMs: data.outcome === 'pending' ? null : 0,
      },
    });
  }

  /**
   * Atomic worst-of merge in SQL (concurrent Center calls / reports of the same invocation never
   * overwrite a worse outcome).
   */
  private async merge(
    id: string,
    outcome: McpInvocationOutcome,
    errorCode: string | null,
    countCall: boolean,
  ): Promise<number> {
    const rank = (col: Prisma.Sql) =>
      Prisma.sql`(CASE ${col} WHEN 'denied' THEN 3 WHEN 'error' THEN 2 WHEN 'ok' THEN 1 ELSE 0 END)`;
    const o = Prisma.sql`${outcome}`;
    return this.prisma.$executeRaw`
      UPDATE mcp_tool_invocations SET
        outcome = CASE WHEN ${rank(o)} > ${rank(Prisma.sql`outcome`)} THEN ${outcome} ELSE outcome END,
        error_code = CASE
          WHEN error_code IS NULL AND ${errorCode}::text IS NOT NULL AND ${outcome} <> 'ok'
          THEN ${errorCode}::text ELSE error_code END,
        center_calls = center_calls + ${countCall ? 1 : 0},
        duration_ms = (EXTRACT(EPOCH FROM (now() - created_at)) * 1000)::int,
        updated_at = now()
      WHERE id = ${id}::uuid`;
  }

  /** One Center request finished with `status` (and error `code`). Never throws. */
  async recordCall(id: string, status: number, code: string | null): Promise<void> {
    try {
      await this.merge(
        id,
        outcomeOfStatus(status),
        status >= 400 && code ? code.slice(0, 64) : null,
        true,
      );
    } catch (err) {
      logger.emit('error', 'mcp invocation record failed', { err });
    }
  }

  async attach(
    id: string,
    data: { resourceType?: string; resourceId?: string; jobId?: string | null },
  ): Promise<void> {
    await this.prisma.mcpToolInvocation.updateMany({
      where: { id },
      data: {
        ...(data.resourceType ? { resourceType: data.resourceType } : {}),
        ...(data.resourceId ? { resourceId: data.resourceId } : {}),
        ...(data.jobId ? { jobId: data.jobId } : {}),
      },
    });
  }

  /** MCP server reports the tool-level outcome; it can only make the recorded outcome worse. */
  async report(id: string, outcome: McpInvocationOutcome, errorCode?: string): Promise<void> {
    if ((await this.merge(id, outcome, errorCode ?? null, false)) !== 1)
      throw AppError.notFound('Invocation');
  }

  async view(rows: McpToolInvocation[]): Promise<McpToolInvocationView[]> {
    const ids = [...new Set(rows.map((r) => r.clientId))];
    const clients = ids.length
      ? await this.prisma.mcpClient.findMany({
          where: { id: { in: ids } },
          select: { id: true, name: true },
        })
      : [];
    const names = new Map(clients.map((c) => [c.id, c.name]));
    return rows.map((r) => ({
      id: r.id,
      clientId: r.clientId,
      clientName: names.get(r.clientId) ?? null,
      sessionId: r.sessionId,
      tool: r.tool,
      inputRedacted: r.inputRedacted ?? null,
      outcome: r.outcome as McpInvocationOutcome,
      errorCode: r.errorCode,
      correlationId: r.correlationId,
      idempotencyKey: r.idempotencyKey,
      resourceType: r.resourceType,
      resourceId: r.resourceId,
      jobId: r.jobId,
      centerCalls: r.centerCalls,
      durationMs: r.durationMs,
      createdAt: r.createdAt.toISOString(),
    }));
  }

  async list(pq: ParsedQuery) {
    const where = buildWhere(pq, {
      client_id: { prop: 'clientId', type: 'uuid' },
      tool: { prop: 'tool', type: 'string' },
      outcome: { prop: 'outcome', type: 'string' },
      resource_id: { prop: 'resourceId', type: 'string' },
      correlation_id: { prop: 'correlationId', type: 'string' },
      created_at: { prop: 'createdAt', type: 'date' },
    }) as Prisma.McpToolInvocationWhereInput;
    const [total, rows] = await Promise.all([
      this.prisma.mcpToolInvocation.count({ where }),
      this.prisma.mcpToolInvocation.findMany({
        where,
        orderBy: [{ [pq.sort]: pq.order }, { id: pq.order }],
        skip: pq.skip,
        take: pq.limit,
      }),
    ]);
    return new Paginated(await this.view(rows), paginate(pq, total));
  }

  async get(id: string): Promise<McpToolInvocationView> {
    const row = await this.prisma.mcpToolInvocation.findUnique({ where: { id } });
    if (!row) throw AppError.notFound('Invocation');
    return (await this.view([row]))[0]!;
  }
}
