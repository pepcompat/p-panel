/**
 * P13 pure rights helpers (unit-tested): scope → permission grants, route binding of exchanged
 * tokens, allowed tools, PKCE S256, scope parsing/intersection.
 */
import { createHash } from 'node:crypto';
import {
  MCP_COMMON_ROUTES,
  MCP_DISCOVERY_TOOL,
  MCP_ROUTE_SCOPES,
  MCP_SCOPE_PERMISSIONS,
  MCP_TOOL_ROUTES,
  MCP_TOOLS,
  type McpScope,
  type McpToolName,
  isMcpScope,
  type Permission,
} from '@ppanel/shared-contracts';
import { safeEqual } from '../common/crypto';

/** permission → environments (∩ client environments) granted by the scopes. */
export function computeGrants(
  scopes: readonly string[],
  clientEnvironments: readonly string[],
): Record<string, string[]> {
  const out: Record<string, Set<string>> = {};
  for (const s of scopes) {
    if (!isMcpScope(s)) continue;
    for (const g of MCP_SCOPE_PERMISSIONS[s]) {
      const envs = (g.environments ?? clientEnvironments).filter((e) =>
        clientEnvironments.includes(e),
      );
      if (envs.length === 0) continue;
      const set = (out[g.permission] ??= new Set());
      for (const e of envs) set.add(e);
    }
  }
  return Object.fromEntries(Object.entries(out).map(([k, v]) => [k, [...v].sort()]));
}

/** Space-separated scope string → known scopes (unknown ones returned separately). */
export function parseScopeParam(raw: string | undefined | null): {
  scopes: McpScope[];
  unknown: string[];
} {
  const parts = (raw ?? '').split(/\s+/).filter(Boolean);
  const scopes: McpScope[] = [];
  const unknown: string[] = [];
  for (const p of parts) {
    if (isMcpScope(p)) {
      if (!scopes.includes(p)) scopes.push(p);
    } else unknown.push(p);
  }
  return { scopes, unknown };
}

/** requested ⊆ allowed? (empty request = all allowed) → granted scopes, or null when not a subset. */
export function narrowScopes(
  requested: readonly McpScope[],
  allowed: readonly string[],
): McpScope[] | null {
  if (requested.length === 0) return allowed.filter(isMcpScope);
  if (requested.some((s) => !allowed.includes(s))) return null;
  return [...requested];
}

export type RouteDecision =
  { ok: true } | { ok: false; code: 'SCOPE_DENIED' | 'AI_CANNOT_APPROVE'; reason: string };

/**
 * May an exchanged token for `tool` with `scopes` call `routeKey` (`METHOD /api/v1/...`)?
 * Routes guarded by `approvals.decide` are never reachable (AI_CANNOT_APPROVE).
 */
export function routeDecision(
  routeKey: string,
  tool: string,
  scopes: readonly string[],
  routePermission?: string,
): RouteDecision {
  if (routePermission === 'approvals.decide' || /\/(approve|reject)$/.test(routeKey))
    return { ok: false, code: 'AI_CANNOT_APPROVE', reason: 'AI clients can never approve' };
  const mapped = MCP_ROUTE_SCOPES[routeKey];
  if (!mapped) return { ok: false, code: 'SCOPE_DENIED', reason: 'route_not_mapped' };
  const common = (MCP_COMMON_ROUTES as readonly string[]).includes(routeKey);
  if (!common) {
    if (tool === MCP_DISCOVERY_TOOL)
      return { ok: false, code: 'SCOPE_DENIED', reason: 'discovery_token' };
    const routes = MCP_TOOL_ROUTES[tool as McpToolName];
    if (!routes || !routes.includes(routeKey))
      return { ok: false, code: 'SCOPE_DENIED', reason: 'route_not_bound_to_tool' };
  }
  if (mapped !== '*' && !mapped.some((s) => scopes.includes(s)))
    return { ok: false, code: 'SCOPE_DENIED', reason: 'scope_missing' };
  return { ok: true };
}

/**
 * Tools allowed for scopes ∩ the owner's permissions: a tool needs one of its scopes, and every
 * permission that scope contributes must be held by the owner somewhere in the client's environments.
 */
export function allowedTools(
  scopes: readonly string[],
  ownerHas: (perm: Permission, environments: readonly string[]) => boolean,
  clientEnvironments: readonly string[],
): McpToolName[] {
  const scopeOk = (s: McpScope) =>
    scopes.includes(s) &&
    MCP_SCOPE_PERMISSIONS[s].every((g) => {
      const envs = (g.environments ?? clientEnvironments).filter((e) =>
        clientEnvironments.includes(e),
      );
      return envs.length > 0 && ownerHas(g.permission, envs);
    });
  return MCP_TOOLS.filter((t) => t.scopes.some(scopeOk)).map((t) => t.name);
}

/** RFC 7636 S256: BASE64URL(SHA256(verifier)) === challenge (verifier 43–128 unreserved chars). */
export function verifyPkceS256(verifier: string | undefined, challenge: string): boolean {
  if (!verifier || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return false;
  const computed = createHash('sha256').update(verifier).digest('base64url');
  return safeEqual(computed, challenge);
}

export const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;

/** Issue time in ms (iat_ms claim; falls back to iat seconds). */
export function issuedMs(c: { iat?: number; iat_ms?: unknown }): number {
  return typeof c.iat_ms === 'number' ? c.iat_ms : (c.iat ?? 0) * 1000;
}
