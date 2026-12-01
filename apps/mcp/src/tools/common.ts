import { z } from 'zod';
import { decodeCursor, encodeCursor, pageInfo, redactDeep } from './sanitize';
import type { QueryValue, ToolContext, ToolOutcome } from './types';

export const id = (what: string) => z.string().uuid().describe(`${what} id (UUID)`);
export const limit = z
  .number()
  .int()
  .min(1)
  .max(50)
  .default(20)
  .describe('page size, 1–50 (default 20)');
export const cursor = z
  .string()
  .min(1)
  .max(1024)
  .optional()
  .describe('opaque cursor from a previous page (page.cursor)');
export const environment = z.enum(['development', 'uat', 'production']);

/** Loose object: the Center read model, passed through after redaction. */
export const record = z.record(z.unknown());
export const listOf = (item: z.ZodTypeAny = record) =>
  z.object({ items: z.array(item) }).passthrough();

/** Page-based Center list (`page`/`limit` + `paginate`) behind an opaque cursor. */
export async function pagedList(
  ctx: ToolContext,
  tool: string,
  path: string,
  input: { limit: number; cursor?: string },
  query: Record<string, QueryValue> = {},
  mapItem: (item: Record<string, unknown>) => unknown = (x) => x,
): Promise<ToolOutcome> {
  const state = decodeCursor(tool, input.cursor);
  const page = state?.p ?? 1;
  const res = await ctx.get<unknown[]>(path, { ...query, page, limit: input.limit });
  const rows = Array.isArray(res.data) ? (res.data as Record<string, unknown>[]) : [];
  if (!res.paginate) {
    // Unpaginated Center list (returns everything): page locally so the cursor still advances.
    const offset = (page - 1) * input.limit;
    const slice = rows.slice(offset, offset + input.limit);
    const hasMore = rows.length > offset + input.limit;
    return {
      data: { items: slice.map((r) => redactDeep(mapItem(r))) },
      page: { cursor: hasMore ? encodeCursor({ t: tool, p: page + 1 }) : null, hasMore },
    };
  }
  return {
    data: { items: rows.map((r) => redactDeep(mapItem(r))) },
    page: pageInfo(tool, page, input.limit, res.paginate, rows.length),
  };
}

export function obj(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

export function pick(v: unknown, keys: readonly string[]): Record<string, unknown> {
  const o = obj(v);
  const out: Record<string, unknown> = {};
  for (const k of keys) if (k in o) out[k] = o[k];
  return out;
}
