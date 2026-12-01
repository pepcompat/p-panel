/**
 * P13 MCP contract: client registration never accepts a non-https / non-loopback redirect URI or an
 * unknown scope; tool discovery never grants a tool without one of its scopes; no scope ever maps to
 * an approval / admin permission; every tool route is in the MCP route table. Property tests.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  createMcpClientSchema,
  MCP_ROUTE_SCOPES,
  MCP_SCOPE_PERMISSIONS,
  MCP_SCOPES,
  MCP_TOOL_ROUTES,
  MCP_TOOLS,
  mcpErrorCategory,
  oauthDecisionSchema,
  toolsForScopes,
} from './index';
import { NUM_RUNS } from './fuzz-helpers.fuzz.test';

const base = {
  name: 'agent',
  kind: 'custom',
  grantTypes: ['authorization_code'],
  scopes: ['fleet:read'],
  environments: ['uat'],
};

describe('MCP client registration', () => {
  it('redirect URIs: only https or http loopback, never fragments', () => {
    fc.assert(
      fc.property(fc.webUrl({ withFragments: true, withQueryParameters: true }), (u) => {
        const r = createMcpClientSchema.safeParse({ ...base, redirectUris: [u] });
        if (!r.success) return;
        const url = new URL(u);
        expect(url.hash).toBe('');
        expect(
          url.protocol === 'https:' ||
            ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname.toLowerCase()),
        ).toBe(true);
      }),
      { numRuns: NUM_RUNS },
    );
    for (const bad of [
      'javascript:alert(1)',
      'http://evil.test/cb',
      'https://x.test/cb#frag',
      'ftp://127.0.0.1/',
    ])
      expect(createMcpClientSchema.safeParse({ ...base, redirectUris: [bad] }).success).toBe(false);
  });

  it('unknown scopes / keys are rejected', () => {
    fc.assert(
      fc.property(fc.string({ minLength: 1, maxLength: 40 }), (s) => {
        const r = createMcpClientSchema.safeParse({
          ...base,
          redirectUris: ['https://a.test/cb'],
          scopes: [s],
        });
        expect(r.success).toBe((MCP_SCOPES as readonly string[]).includes(s));
      }),
      { numRuns: NUM_RUNS },
    );
    expect(
      createMcpClientSchema.safeParse({
        ...base,
        redirectUris: ['https://a.test/cb'],
        approve: true,
      }).success,
    ).toBe(false);
    expect(
      oauthDecisionSchema.safeParse({
        requestId: crypto.randomUUID(),
        state: 's',
        approve: true,
        scopes: ['admin'],
      }).success,
    ).toBe(false);
  });
});

describe('MCP rights tables', () => {
  it('a tool is only discoverable with one of its scopes', () => {
    fc.assert(
      fc.property(fc.subarray([...MCP_SCOPES]), (scopes) => {
        for (const name of toolsForScopes(scopes)) {
          const t = MCP_TOOLS.find((x) => x.name === name)!;
          expect(t.scopes.some((s) => scopes.includes(s))).toBe(true);
        }
      }),
      { numRuns: NUM_RUNS },
    );
    expect(toolsForScopes([])).toEqual([]);
  });

  it('no scope grants approval / admin / secret permissions', () => {
    const forbidden = [
      'approvals.decide',
      'users.manage',
      'ai.admin',
      'credentials.manage',
      'ssh.connect',
      'policies.manage',
      'plugins.install',
      'db.manage',
      'backups.restore',
    ];
    for (const grants of Object.values(MCP_SCOPE_PERMISSIONS))
      for (const g of grants) expect(forbidden).not.toContain(g.permission);
  });

  it('every tool route is mapped; no approve/reject route is mapped', () => {
    for (const routes of Object.values(MCP_TOOL_ROUTES))
      for (const r of routes) expect(MCP_ROUTE_SCOPES[r]).toBeDefined();
    for (const r of Object.keys(MCP_ROUTE_SCOPES)) expect(r).not.toMatch(/\/(approve|reject)$/);
  });

  it('error categories cover every HTTP status', () => {
    fc.assert(
      fc.property(fc.integer({ min: 400, max: 599 }), (s) => {
        expect(typeof mcpErrorCategory(s)).toBe('string');
      }),
      { numRuns: NUM_RUNS },
    );
  });
});
