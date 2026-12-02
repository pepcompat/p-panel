/**
 * 0.9.0-rc.4: a Center without a private-labelled gateway listener (the release compose runs one `public`
 * listener) refuses connection policy private_only. Otherwise every agent request would arrive as `public`,
 * be refused with CONNECTION_PATH_NOT_ALLOWED and take the server offline.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { bearer, bootApp, enrollAgent, login, resetDb, type TestApp } from './helpers';

let t: TestApp;
let owner: string;

beforeAll(async () => {
  t = await bootApp({});
});
afterAll(async () => {
  await t.close();
});
beforeEach(async () => {
  t.limiter.reset();
  await resetDb(t.prisma);
  owner = await login(t, 'superadmin');
});

describe('private_only needs a private gateway listener', () => {
  it('422 PRIVATE_PATH_UNVERIFIED (no_private_listener), audited, policy unchanged', async () => {
    expect(t.config.gatewayListeners.map((l) => l.label)).toEqual(['public']);
    const a = await enrollAgent(t, owner);
    const r = await t.http
      .patch(`/api/v1/servers/${a.serverId}`)
      .set(bearer(owner))
      .send({ connectionPolicy: 'private_only' });
    expect(r.status, JSON.stringify(r.body)).toBe(422);
    expect(r.body.error.code).toBe('PRIVATE_PATH_UNVERIFIED');
    expect(r.body.error.details).toEqual({ reason: 'no_private_listener' });
    const row = await t.prisma.server.findUniqueOrThrow({ where: { id: a.serverId } });
    expect(row.connectionPolicy).toBe('auto');
    const audit = await t.prisma.auditEvent.findFirst({
      where: { action: 'servers.connection_policy', targetId: a.serverId, result: 'denied' },
    });
    expect(audit?.metadata).toMatchObject({ reason: 'no_private_listener' });
    // other policies are unaffected
    const ok = await t.http
      .patch(`/api/v1/servers/${a.serverId}`)
      .set(bearer(owner))
      .send({ connectionPolicy: 'public_only' });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
  });
});
