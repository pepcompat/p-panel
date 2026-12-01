import { generateKeyPair } from 'jose';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import {
  INIT,
  mintToken,
  rawPost,
  startFakeCenter,
  startMcp,
  type FakeCenter,
  type RunningMcp,
} from './helpers';

let center: FakeCenter;
let mcp: RunningMcp;

beforeAll(async () => {
  center = await startFakeCenter();
  mcp = await startMcp(center);
});
afterAll(async () => {
  await mcp.close();
  await center.close();
});

function wwwAuth(h: Headers): string {
  return h.get('www-authenticate') ?? '';
}

describe('RFC 9728 metadata', () => {
  it('publishes protected resource metadata at both well-known paths', async () => {
    for (const p of [
      '/.well-known/oauth-protected-resource',
      '/.well-known/oauth-protected-resource/mcp',
    ]) {
      const res = await fetch(new URL(p, mcp.url));
      expect(res.status).toBe(200);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body.resource).toBe(mcp.resource);
      expect(body.authorization_servers).toEqual([center.issuer]);
      expect(body.bearer_methods_supported).toEqual(['header']);
      expect(body.scopes_supported).toContain('fleet:read');
    }
  });

  it('health endpoint', async () => {
    const res = await fetch(new URL('/healthz', mcp.url));
    expect(res.status).toBe(200);
    expect(((await res.json()) as { status: string }).status).toBe('ok');
  });
});

describe('bearer authentication', () => {
  it('no token → 401 with resource_metadata', async () => {
    const r = await rawPost(mcp.url, INIT);
    expect(r.status).toBe(401);
    expect(wwwAuth(r.headers)).toContain('resource_metadata="');
    expect(wwwAuth(r.headers)).toContain('/.well-known/oauth-protected-resource/mcp');
  });

  it('expired token → 401 invalid_token', async () => {
    const t = await mintToken(center, mcp.resource, { expSec: -120 });
    const r = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(401);
    expect(wwwAuth(r.headers)).toContain('error="invalid_token"');
    expect(wwwAuth(r.headers)).toContain('expired');
  });

  it('wrong audience → 401', async () => {
    const t = await mintToken(center, mcp.resource, { aud: 'http://elsewhere/mcp' });
    const r = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(401);
    expect(wwwAuth(r.headers)).toContain('audience');
  });

  it('center-api audience (an exchanged token) is not accepted by the MCP server → 401', async () => {
    const t = await mintToken(center, mcp.resource, { aud: 'center-api' });
    const r = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(401);
  });

  it('wrong issuer → 401', async () => {
    const t = await mintToken(center, mcp.resource, { iss: 'http://evil/api/v1/oauth' });
    const r = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(401);
    expect(wwwAuth(r.headers)).toContain('issuer');
  });

  it('bad signature (other key, same kid) → 401', async () => {
    const { privateKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
    const t = await mintToken(center, mcp.resource, { key: privateKey });
    const r = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(401);
    expect(wwwAuth(r.headers)).toContain('error="invalid_token"');
  });

  it('not-yet-valid token → 401', async () => {
    const t = await mintToken(center, mcp.resource, { nbfSec: 300 });
    const r = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(401);
  });

  it('lifetime longer than 10 min → 401', async () => {
    const t = await mintToken(center, mcp.resource, { expSec: 3600 });
    const r = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(401);
  });

  it('token in the query string is ignored (401) and never logged', async () => {
    const t = await mintToken(center, mcp.resource);
    const r = await rawPost(`${mcp.url}?access_token=${encodeURIComponent(t)}`, INIT);
    expect(r.status).toBe(401);
    expect(mcp.logs.join('\n')).not.toContain(t);
  });

  it('revoked token (Center refuses the exchange) → 401', async () => {
    const jti = `revoked-${Date.now()}`;
    center.revokedJtis.add(jti);
    const t = await mintToken(center, mcp.resource, { jti });
    const r = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(401);
    expect(wwwAuth(r.headers)).toContain('error="invalid_token"');
  });

  it('token revoked mid-session: the next tools/call is answered 401 (exchanged per call, not cached)', async () => {
    const jti = `mid-${Date.now()}`;
    const t = await mintToken(center, mcp.resource, { jti });
    const init = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(init.status).toBe(200);
    const sid = init.headers.get('mcp-session-id') as string;
    center.revokedJtis.add(jti);
    const r = await rawPost(
      mcp.url,
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'w3_servers_list', arguments: {} },
      },
      { authorization: `Bearer ${t}`, 'mcp-session-id': sid, 'mcp-protocol-version': '2025-11-25' },
    );
    expect(r.status).toBe(401);
    expect(wwwAuth(r.headers)).toContain('error="invalid_token"');
  });

  it('valid token without any pPanel scope → 403 insufficient_scope', async () => {
    const t = await mintToken(center, mcp.resource, { scope: 'openid profile' });
    const r = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(403);
    expect(wwwAuth(r.headers)).toContain('error="insufficient_scope"');
    expect(wwwAuth(r.headers)).toContain('scope="');
  });

  it('valid token initializes a session; the client token never reaches Center REST routes', async () => {
    const t = await mintToken(center, mcp.resource);
    const r = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(200);
    expect(r.headers.get('mcp-session-id')).toBeTruthy();
    expect((r.json as { result: { protocolVersion: string } }).result.protocolVersion).toBe(
      '2025-11-25',
    );
    expect(center.restCalls.every((c) => !c.auth.includes(t))).toBe(true);
    const ex = center.exchanges.at(-1);
    expect(ex?.tool).toBe('_discovery');
    expect(ex?.basicOk).toBe(true);
  });

  it('tokens never appear in logs', async () => {
    const t = await mintToken(center, mcp.resource);
    await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    const all = mcp.logs.join('\n');
    expect(all).not.toContain(t);
    expect(all).not.toMatch(/ex_[0-9a-f-]{36}/);
    for (const line of mcp.logs) {
      const j = JSON.parse(line) as Record<string, unknown>;
      expect(j).toHaveProperty('level');
      expect(j).toHaveProperty('message');
      expect(j).toHaveProperty('timestamp');
    }
  });
});

describe('Origin, body limit, protocol version, sessions', () => {
  it('disallowed Origin → 403 ORIGIN_FORBIDDEN (before auth)', async () => {
    const r = await rawPost(mcp.url, INIT, { origin: 'http://evil.example' });
    expect(r.status).toBe(403);
    expect(r.text).toContain('ORIGIN_FORBIDDEN');
  });

  it('allowed Origin passes', async () => {
    const t = await mintToken(center, mcp.resource);
    const r = await rawPost(mcp.url, INIT, {
      origin: 'http://allowed.example',
      authorization: `Bearer ${t}`,
    });
    expect(r.status).toBe(200);
  });

  it('body over 256 KiB → 413', async () => {
    const t = await mintToken(center, mcp.resource);
    const big = JSON.stringify({
      ...INIT,
      params: { ...INIT.params, pad: 'x'.repeat(260 * 1024) },
    });
    const r = await rawPost(mcp.url, big, { authorization: `Bearer ${t}` });
    expect(r.status).toBe(413);
  });

  it('unsupported MCP-Protocol-Version header → 400', async () => {
    const t = await mintToken(center, mcp.resource);
    const init = await rawPost(mcp.url, INIT, { authorization: `Bearer ${t}` });
    const sid = init.headers.get('mcp-session-id') as string;
    const r = await rawPost(
      mcp.url,
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      { authorization: `Bearer ${t}`, 'mcp-session-id': sid, 'mcp-protocol-version': '2024-10-07' },
    );
    expect(r.status).toBe(400);
    expect(r.text).toContain('Unsupported protocol version');
  });

  it('an unsupported initialize version negotiates 2025-11-25', async () => {
    const t = await mintToken(center, mcp.resource);
    const r = await rawPost(
      mcp.url,
      { ...INIT, params: { ...INIT.params, protocolVersion: '2024-10-07' } },
      { authorization: `Bearer ${t}` },
    );
    expect(r.status).toBe(200);
    expect((r.json as { result: { protocolVersion: string } }).result.protocolVersion).toBe(
      '2025-11-25',
    );
  });

  it('a session cannot be used with another client token → 404', async () => {
    const ta = await mintToken(center, mcp.resource, { clientId: 'client-a' });
    const tb = await mintToken(center, mcp.resource, { clientId: 'client-b' });
    const init = await rawPost(mcp.url, INIT, { authorization: `Bearer ${ta}` });
    const sid = init.headers.get('mcp-session-id') as string;
    const r = await rawPost(
      mcp.url,
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      {
        authorization: `Bearer ${tb}`,
        'mcp-session-id': sid,
        'mcp-protocol-version': '2025-11-25',
      },
    );
    expect(r.status).toBe(404);
  });

  it('non-initialize request without a session → 400', async () => {
    const t = await mintToken(center, mcp.resource);
    const r = await rawPost(
      mcp.url,
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      { authorization: `Bearer ${t}` },
    );
    expect(r.status).toBe(400);
  });
});

describe('rate limits', () => {
  let limited: RunningMcp;
  afterEach(async () => {
    await limited?.close();
  });

  it('per-client request limit → 429 with Retry-After', async () => {
    limited = await startMcp(center, { rateLimitPerMin: 3 });
    const t = await mintToken(center, limited.resource);
    const statuses: number[] = [];
    for (let i = 0; i < 5; i++)
      statuses.push((await rawPost(limited.url, INIT, { authorization: `Bearer ${t}` })).status);
    expect(statuses.slice(0, 3)).toEqual([200, 200, 200]);
    expect(statuses[3]).toBe(429);
    // another client has its own budget
    const t2 = await mintToken(center, limited.resource, { clientId: 'client-z' });
    expect((await rawPost(limited.url, INIT, { authorization: `Bearer ${t2}` })).status).toBe(200);
  });

  it('mutation limit applies to mutation tool calls only', async () => {
    limited = await startMcp(center, { mutationRateLimitPerMin: 2 });
    const t = await mintToken(center, limited.resource, { scope: 'deploy:uat fleet:read' });
    const init = await rawPost(limited.url, INIT, { authorization: `Bearer ${t}` });
    const sid = init.headers.get('mcp-session-id') as string;
    const h = {
      authorization: `Bearer ${t}`,
      'mcp-session-id': sid,
      'mcp-protocol-version': '2025-11-25',
    };
    const call = (name: string) =>
      rawPost(
        limited.url,
        { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name, arguments: {} } },
        h,
      );
    expect((await call('w3_deployment_create')).status).toBe(200);
    expect((await call('w3_deployment_create')).status).toBe(200);
    const third = await call('w3_deployment_create');
    expect(third.status).toBe(429);
    expect(third.headers.get('retry-after')).toBeTruthy();
    expect(third.text).toContain('RATE_LIMITED');
    // reads are not counted against the mutation budget
    expect((await call('w3_servers_list')).status).toBe(200);
  });
});
