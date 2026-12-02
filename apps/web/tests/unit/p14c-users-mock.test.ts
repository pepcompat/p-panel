/**
 * 0.9.0-rc.4 — mock POST /users: shared createUserSchema validation, step-up in every environment
 * (like role bindings, SEC-P14-01), 409 on a taken email, RBAC.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mockFetch, resetMockState } from '@/mocks/adapter';
import { createApiClient } from '@/lib/api/client';
import { isApiError, type ApiError } from '@/lib/api/errors';
import type { LoginSuccess, UserRecord } from '@/lib/api/types';

function client() {
  let tok: string | null = null;
  const c = createApiClient({
    baseUrl: 'http://mock/api/v1',
    clientVersion: 't',
    fetch: mockFetch as typeof fetch,
    tokenStore: { get: () => tok, set: (t) => (tok = t) },
  });
  return {
    c,
    async login(email: string) {
      const r = await c.post<LoginSuccess | { mfaRequired: true; mfaToken: string }>(
        '/auth/login',
        { email, password: 'password' },
        { auth: false },
      );
      if ('mfaToken' in r) {
        const v = await c.post<LoginSuccess>(
          '/auth/mfa/verify',
          { mfaToken: r.mfaToken, code: '123456' },
          { auth: false },
        );
        tok = v.accessToken;
      } else tok = r.accessToken;
    },
    async stepUp() {
      const r = await c.post<{ stepUpToken: string }>('/auth/step-up', { code: '123456' });
      return r.stepUpToken;
    },
  };
}
const fail = (p: Promise<unknown>) =>
  p.then(
    () => null,
    (e: unknown) => (isApiError(e) ? (e as ApiError) : null),
  );

const NEW = {
  email: '  New.Person@ppanel.local ',
  password: 'correct-horse-battery',
  displayName: ' New Person ',
};

beforeEach(() => resetMockState());
afterEach(() => sessionStorage.clear());

describe('mock POST /users', () => {
  it('creates the user with an initial binding when a step-up token is sent', async () => {
    const { c, login, stepUp } = client();
    await login('superadmin@ppanel.local');
    const su = await stepUp();
    const r = await c.post<{ user: UserRecord }>(
      '/users',
      { ...NEW, bindings: [{ roleKey: 'viewer', scopeType: 'environment', scopeId: 'uat' }] },
      { headers: { 'X-Step-Up': su } },
    );
    expect(r.user.email).toBe('new.person@ppanel.local');
    expect(r.user.displayName).toBe('New Person');
    expect(r.user.mfaEnabled).toBe(false);
    expect(r.user).not.toHaveProperty('password');
    expect(r.user.bindings).toEqual([
      expect.objectContaining({ roleKey: 'viewer', scopeType: 'environment', scopeId: 'uat' }),
    ]);
    const { items } = await c.list<UserRecord>('/users', { query: { limit: 100 } });
    expect(items.map((u) => u.email)).toContain('new.person@ppanel.local');
  });

  it('refuses without a valid step-up token (403 STEP_UP_REQUIRED) and creates nothing', async () => {
    const { c, login } = client();
    await login('superadmin@ppanel.local');
    const e1 = await fail(c.post('/users', NEW));
    expect(e1?.status).toBe(403);
    expect(e1?.code).toBe('STEP_UP_REQUIRED');
    const e2 = await fail(c.post('/users', NEW, { headers: { 'X-Step-Up': 'mock_su_bogus' } }));
    expect(e2?.code).toBe('STEP_UP_REQUIRED');
    const { items } = await c.list<UserRecord>('/users', { query: { limit: 100 } });
    expect(items.some((u) => u.email === 'new.person@ppanel.local')).toBe(false);
  });

  it('422 maps shared-schema issues to fields (short password, bad email, missing name)', async () => {
    const { c, login, stepUp } = client();
    await login('superadmin@ppanel.local');
    const su = await stepUp();
    const e = await fail(
      c.post(
        '/users',
        { email: 'nope', password: 'short', displayName: '' },
        { headers: { 'X-Step-Up': su } },
      ),
    );
    expect(e?.status).toBe(422);
    expect(Object.keys(e!.fieldErrors).sort()).toEqual(['displayName', 'email', 'password']);
  });

  it('422 on an unknown environment scope for the initial binding', async () => {
    const { c, login, stepUp } = client();
    await login('superadmin@ppanel.local');
    const su = await stepUp();
    const e = await fail(
      c.post(
        '/users',
        { ...NEW, bindings: [{ roleKey: 'viewer', scopeType: 'environment', scopeId: 'mars' }] },
        { headers: { 'X-Step-Up': su } },
      ),
    );
    expect(e?.status).toBe(422);
    expect(e!.fieldErrors['bindings.0.scopeId']).toBeTruthy();
  });

  it('409 when the email is taken (case-insensitive)', async () => {
    const { c, login, stepUp } = client();
    await login('superadmin@ppanel.local');
    const su = await stepUp();
    const e = await fail(
      c.post('/users', { ...NEW, email: 'DEV@ppanel.local' }, { headers: { 'X-Step-Up': su } }),
    );
    expect(e?.status).toBe(409);
  });

  it('403 for a user without users.manage', async () => {
    const { c, login } = client();
    await login('user1@ppanel.local');
    const e = await fail(c.post('/users', NEW, { headers: { 'X-Step-Up': 'x' } }));
    expect(e?.status).toBe(403);
    expect(e?.code).not.toBe('STEP_UP_REQUIRED');
  });
});
