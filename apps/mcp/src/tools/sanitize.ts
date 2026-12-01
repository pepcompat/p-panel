import { redactLine } from '@ppanel/shared-contracts';
import { ToolError, type Untrusted } from './types';

const MAX_UNTRUSTED_CHARS = 16_000;
/** Keys whose values are never returned, whatever the Center sends (defence in depth). */
const SECRET_KEYS =
  /^(password|passwd|secret|secretValue|token|accessToken|refreshToken|privateKey|private_key|apiKey|api_key|clientSecret|client_secret|repoPassword|restPassword|botToken|signingSecret|webhookSecret|authorization|cookie|stepUpToken|mfaToken|setupToken|leaseToken|tailToken)$/i;

/**
 * Deep copy with shared redaction rules applied to every string and secret-bearing keys removed.
 * `{ set: true }` style secret markers and `ref` strings pass through; raw values do not.
 */
export function redactDeep(value: unknown, depth = 0): unknown {
  if (depth > 12) return '[TRUNCATED]';
  if (typeof value === 'string') return redactLine(value);
  if (Array.isArray(value)) return value.slice(0, 1000).map((v) => redactDeep(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SECRET_KEYS.test(k)) {
        // `{ set: true }` markers keep their shape; any scalar value is replaced.
        if (v && typeof v === 'object') out[k] = redactDeep(v, depth + 1);
        else if (typeof v === 'boolean' || v === null || v === undefined) out[k] = v;
        else out[k] = '[REDACTED]';
        continue;
      }
      out[k] = redactDeep(v, depth + 1);
    }
    return out;
  }
  return value;
}

/** Wraps text that came from outside pPanel's control. Redacted, bounded, never interpreted. */
export function untrusted(source: string, content: unknown): Untrusted {
  let text: string;
  if (typeof content === 'string') text = content;
  else if (Array.isArray(content))
    text = content.map((l) => (typeof l === 'string' ? l : JSON.stringify(l))).join('\n');
  else if (content === undefined || content === null) text = '';
  else text = JSON.stringify(content);
  // Bound first (redaction cost is linear in the input), then redact line by line.
  const truncated = text.length > MAX_UNTRUSTED_CHARS;
  if (truncated) text = text.slice(0, MAX_UNTRUSTED_CHARS);
  text = text
    .split('\n')
    .map((l) => redactLine(l))
    .join('\n');
  if (truncated) text = `${text}\n[TRUNCATED]`;
  return { untrusted: { source, content: text } };
}

// ---- opaque cursors ----------------------------------------------------------------------------------------

interface CursorState {
  t: string; // tool
  p?: number; // page (page-based Center lists)
  c?: string; // Center cursor (cursor-based Center lists)
}

export function encodeCursor(state: CursorState): string {
  return Buffer.from(JSON.stringify(state), 'utf8').toString('base64url');
}

export function decodeCursor(tool: string, cursor: string | undefined): CursorState | undefined {
  if (!cursor) return undefined;
  try {
    const s = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8')) as CursorState;
    if (
      s &&
      s.t === tool &&
      (s.p === undefined || (Number.isInteger(s.p) && s.p >= 1 && s.p <= 100000))
    ) {
      if (s.c !== undefined && (typeof s.c !== 'string' || s.c.length > 512))
        throw new Error('bad');
      return s;
    }
  } catch {
    /* fallthrough */
  }
  throw new ToolError('INVALID_CURSOR', 'validation', 'cursor is invalid for this tool');
}

/** page-based Center list → {page cursor}. */
export function pageInfo(
  tool: string,
  page: number,
  limit: number,
  paginate: { total?: number; hasMore?: boolean } | undefined,
  received: number,
): { cursor: string | null; hasMore: boolean } {
  const hasMore =
    paginate?.hasMore ??
    (typeof paginate?.total === 'number' ? page * limit < paginate.total : received >= limit);
  return { cursor: hasMore ? encodeCursor({ t: tool, p: page + 1 }) : null, hasMore };
}
