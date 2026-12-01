import type { FetchLike } from '../auth/as-metadata';
import type { McpConfig } from '../config';

export type ErrorCategory =
  | 'auth'
  | 'forbidden'
  | 'validation'
  | 'conflict'
  | 'not_found'
  | 'rate_limit'
  | 'unavailable'
  | 'internal';

/** A refusal or failure from the Center, carried to the MCP result unchanged (never relaxed). */
export class CenterError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details?: unknown,
    readonly requestId?: string,
  ) {
    super(message);
  }

  get category(): ErrorCategory {
    return categoryFor(this.status, this.code);
  }
}

const FORBIDDEN_CODES = new Set([
  'FORBIDDEN',
  'FORBIDDEN_TOOL',
  'POLICY_DENIED',
  'SCOPE_DENIED',
  'CLIENT_DISABLED',
  'AI_CANNOT_APPROVE',
  'SELF_APPROVAL_FORBIDDEN',
  'ORIGIN_FORBIDDEN',
  'insufficient_scope',
]);
const CONFLICT_CODES = new Set([
  'ALREADY_DEPLOYED',
  'IDEMPOTENCY_CONFLICT',
  'APPROVAL_INVALIDATED',
  'APPROVAL_EXPIRED',
  'DEPLOYMENT_IN_PROGRESS',
  'VERSION_CONFLICT',
  'ROLLBACK_UNAVAILABLE',
]);

export function categoryFor(status: number, code?: string): ErrorCategory {
  if (code && FORBIDDEN_CODES.has(code)) return 'forbidden';
  if (code && CONFLICT_CODES.has(code)) return 'conflict';
  if (code === 'RATE_LIMITED') return 'rate_limit';
  if (code === 'IDEMPOTENCY_KEY_REQUIRED') return 'validation';
  if (status === 401) return 'auth';
  if (status === 403) return 'forbidden';
  if (status === 404) return 'not_found';
  if (status === 409) return 'conflict';
  if (status === 400 || status === 413 || status === 422) return 'validation';
  if (status === 429) return 'rate_limit';
  if (status === 0 || status === 502 || status === 503 || status === 504) return 'unavailable';
  return 'internal';
}

export interface CenterResponse<T = unknown> {
  status: number;
  data: T;
  paginate?: {
    page?: number;
    limit?: number;
    total?: number;
    hasMore?: boolean;
    nextCursor?: string;
  };
  requestId?: string;
  meta?: Record<string, unknown>;
}

export interface CenterRequest {
  token: string;
  correlationId: string;
  query?: Record<string, string | number | boolean | undefined | null>;
  body?: unknown;
  headers?: Record<string, string>;
}

/**
 * Thin client for existing Center REST APIs (`/api/v1/...`, COMPATTANA envelopes) called with the exchanged
 * Center token. It has no other credential and no DB access; the MCP server never talks to agents.
 */
export class CenterClient {
  constructor(
    private readonly config: McpConfig,
    private readonly fetchImpl: FetchLike = fetch,
  ) {}

  async request<T = unknown>(
    method: string,
    path: string,
    req: CenterRequest,
  ): Promise<CenterResponse<T>> {
    const url = new URL(`${this.config.centerUrl}/api/v1${path}`);
    for (const [k, v] of Object.entries(req.query ?? {})) {
      if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
    }
    const headers: Record<string, string> = {
      accept: 'application/json',
      authorization: `Bearer ${req.token}`,
      'x-request-id': req.correlationId,
      'x-client-version': this.config.version,
      ...(req.headers ?? {}),
    };
    let body: string | undefined;
    if (req.body !== undefined) {
      headers['content-type'] = 'application/json';
      body = JSON.stringify(req.body);
    }
    let res: Response;
    try {
      res = await this.fetchImpl(url, {
        method,
        headers,
        body,
        redirect: 'error',
        signal: AbortSignal.timeout(this.config.centerTimeoutMs),
      });
    } catch {
      throw new CenterError(0, 'CENTER_UNAVAILABLE', 'the Center API is unreachable');
    }
    const text = await res.text();
    let json: Record<string, unknown> = {};
    if (text) {
      try {
        json = JSON.parse(text) as Record<string, unknown>;
      } catch {
        json = {};
      }
    }
    const meta = (json.meta as Record<string, unknown> | undefined) ?? undefined;
    const requestId =
      (typeof meta?.requestId === 'string' ? meta.requestId : undefined) ??
      res.headers.get('x-request-id') ??
      undefined;
    if (!res.ok) {
      const err = (json.error as Record<string, unknown> | undefined) ?? {};
      const code =
        typeof err.code === 'string'
          ? err.code
          : typeof json.error === 'string'
            ? json.error
            : `HTTP_${res.status}`;
      const message =
        typeof err.message === 'string'
          ? err.message
          : typeof json.error_description === 'string'
            ? json.error_description
            : `Center returned ${res.status}`;
      throw new CenterError(res.status, code, message, err.details, requestId);
    }
    return {
      status: res.status,
      data: (('data' in json ? json.data : json) ?? null) as T,
      paginate: json.paginate as CenterResponse['paginate'],
      requestId,
      meta,
    };
  }

  get<T = unknown>(path: string, req: CenterRequest) {
    return this.request<T>('GET', path, req);
  }
  post<T = unknown>(path: string, req: CenterRequest) {
    return this.request<T>('POST', path, req);
  }
}
