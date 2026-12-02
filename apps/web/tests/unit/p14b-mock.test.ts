/**
 * 0.9.0-rc.2 gap closure (API_CONTRACTS §16) — mock routes: fleet Nginx revision list, container
 * runtime fields, backup lastRun.verifiedAt, audit labels, repository create / server access,
 * PATCH container config.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { NginxRevisionListItem, Server } from '@ppanel/shared-contracts';
import { mockFetch, resetMockState } from '@/mocks/adapter';
import { createApiClient } from '@/lib/api/client';
import { isApiError, type ApiError } from '@/lib/api/errors';
import type { Application } from '@/lib/api/p3-types';
import type { BackupPolicy, BackupRepository } from '@/lib/api/p6-types';
import type { AuditEvent, LoginSuccess } from '@/lib/api/types';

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
  };
}
const fail = (p: Promise<unknown>) =>
  p.then(
    () => null,
    (e: unknown) => (isApiError(e) ? (e as ApiError) : null),
  );

beforeEach(() => resetMockState());
afterEach(() => sessionStorage.clear());

async function appByName(c: ReturnType<typeof client>['c'], name: string) {
  const { items } = await c.list<Application>('/applications', { query: { limit: 100 } });
  return items.find((a) => a.name === name)!;
}

describe('GET /nginx-revisions (fleet list)', () => {
  it('defaults to awaiting_approval, drops diffs, carries display names and allowedActions', async () => {
    const { c, login } = client();
    await login('superadmin@ppanel.local');
    const r = await c.list<NginxRevisionListItem>('/nginx-revisions');
    expect(r.items.length).toBeGreaterThan(0);
    expect(r.paginate.total).toBe(r.items.length);
    const it0 = r.items[0]!;
    expect(r.items.every((x) => x.status === 'awaiting_approval')).toBe(true);
    expect(it0.applicationName).toBe('secure-example-lab');
    expect(it0.serverName).toBe('app-uat-01');
    expect(it0.serverEnvironment).toBe('uat');
    expect(it0.createdByLabel).toBe('Ops Admin');
    expect(it0.files.every((f) => !('diff' in f))).toBe(true);
    // superadmin did not create it and may decide approvals
    expect(it0.allowedActions).toContain('approve');
  });

  it('creator cannot approve; status list + filters; unknown status/sort → 422', async () => {
    const { c, login } = client();
    await login('admin@ppanel.local');
    const [mine] = (await c.list<NginxRevisionListItem>('/nginx-revisions')).items;
    expect(mine!.allowedActions).not.toContain('approve');
    const many = await c.list<NginxRevisionListItem>('/nginx-revisions', {
      query: { status: 'applied,reverted', limit: 100 },
    });
    expect(new Set(many.items.map((x) => x.status))).toEqual(new Set(['applied', 'reverted']));
    const viaIn = await c.list<NginxRevisionListItem>('/nginx-revisions', {
      query: { 'status[in]': 'applied' },
    });
    expect(viaIn.items.every((x) => x.status === 'applied')).toBe(true);
    const none = await c.list<NginxRevisionListItem>('/nginx-revisions', {
      query: { 'server_id[eq]': '00000000-0000-0000-0000-000000000000' },
    });
    expect(none.items).toEqual([]);
    expect((await fail(c.list('/nginx-revisions', { query: { status: 'bogus' } })))?.status).toBe(
      422,
    );
    expect((await fail(c.list('/nginx-revisions', { query: { sort: 'name' } })))?.status).toBe(422);
  });
});

describe('container runtime fields', () => {
  it('fresh sample for a live agent; stale sample → unknown with its last time', async () => {
    const { c, login } = client();
    await login('superadmin@ppanel.local');
    const shop = await appByName(c, 'shop-api');
    expect(shop.container!.runtimeState).toBe('running');
    expect(shop.container!.runtimeHealth).toBe('healthy');
    expect(Date.now() - Date.parse(shop.container!.runtimeSampledAt!)).toBeLessThan(90e3);
    const worker = await appByName(c, 'queue-worker');
    expect(worker.container!.runtimeState).toBe('unknown');
    expect(worker.container!.runtimeHealth).toBeNull();
    expect(Date.now() - Date.parse(worker.container!.runtimeSampledAt!)).toBeGreaterThan(90e3);
  });
});

describe('backup lastRun.verifiedAt and audit labels', () => {
  it('verifiedAt set only for passed verifications', async () => {
    const { c, login } = client();
    await login('superadmin@ppanel.local');
    const { items } = await c.list<BackupPolicy>('/backup-policies', { query: { limit: 100 } });
    const runs = items.map((p) => p.lastRun).filter(Boolean);
    expect(runs.length).toBeGreaterThan(0);
    for (const r of runs) {
      const passed =
        r!.verification === 'repository_checked' || r!.verification === 'restore_verified';
      if (!passed) expect(r!.verifiedAt).toBeNull();
    }
  });

  it('audit rows carry actorLabel/targetLabel (null for system actors)', async () => {
    const { c, login } = client();
    await login('superadmin@ppanel.local');
    const { items } = await c.list<AuditEvent>('/audit-events', { query: { limit: 100 } });
    expect(items.every((e) => 'actorLabel' in e && 'targetLabel' in e)).toBe(true);
    expect(items.filter((e) => e.actorType === 'system').every((e) => e.actorLabel === null)).toBe(
      true,
    );
    expect(items.some((e) => e.actorType === 'user' && e.actorLabel)).toBe(true);
  });
});

describe('backup repositories: create + per-server access', () => {
  it('creates with the shared schema, rejects bad input and duplicates; viewer is refused', async () => {
    const { c, login } = client();
    await login('superadmin@ppanel.local');
    const created = await c.post<BackupRepository>('/backup-repositories', {
      name: 'offsite-2',
      kind: 'rest',
      baseUrl: 'https://backup2.lab.internal:8000/',
      offsite: { kind: 's3', endpoint: 'https://s3.lab.internal', bucket: 'ppanel-2' },
    });
    expect(created.servers).toEqual([]);
    expect(created.allowedActions).toContain('manage_access');
    const bad = await fail(
      c.post('/backup-repositories', { name: 'x', kind: 'rest', baseUrl: 'ftp://nope' }),
    );
    expect(bad?.status).toBe(422);
    expect(bad?.fieldErrors.baseUrl).toBeTruthy();
    const dup = await fail(
      c.post('/backup-repositories', { name: 'offsite-2', baseUrl: 'https://b.lab.internal/' }),
    );
    expect(dup?.status).toBe(409);
    const v = client();
    await v.login('user1@ppanel.local');
    expect(
      (await fail(v.c.post('/backup-repositories', { name: 'v', baseUrl: 'https://v.lab/' })))
        ?.status,
    ).toBe(403);
  });

  it('PUT access adds a server (not initialized), validates passwords, never returns them', async () => {
    const { c, login } = client();
    await login('superadmin@ppanel.local');
    const repo = await c.post<BackupRepository>('/backup-repositories', {
      name: 'r3',
      baseUrl: 'https://backup3.lab.internal:8000/',
    });
    const srv = (await c.list<Server>('/servers', { query: { limit: 100 } })).items.find(
      (s) => s.name === 'app-uat-01',
    )!;
    const short = await fail(
      c.request('PUT', `/backup-repositories/${repo.id}/servers/${srv.id}`, {
        body: { restUser: 'app-uat-01', restPassword: 'short' },
      }),
    );
    expect(short?.status).toBe(422);
    const r = await c.request<BackupRepository>(
      'PUT',
      `/backup-repositories/${repo.id}/servers/${srv.id}`,
      { body: { restUser: 'app-uat-01', restPassword: 'a-long-rest-password' } },
    );
    const a = r.data.servers.find((x) => x.serverId === srv.id)!;
    expect(a.initialized).toBe(false);
    expect(a.url).toBe('https://backup3.lab.internal:8000/app-uat-01/');
    expect(JSON.stringify(r.data)).not.toMatch(/a-long-rest-password|"password"/);
  });
});

describe('PATCH /applications/:id/container', () => {
  it('updates with If-Match, bumps the version, rejects stale versions and overlaps', async () => {
    const { c, login } = client();
    await login('superadmin@ppanel.local');
    const shop = await appByName(c, 'shop-api');
    const patch = (body: unknown, version: number) =>
      c.patch<Application>(`/applications/${shop.id}/container`, body, {
        headers: { 'If-Match': String(version) },
        keepNulls: true,
      });
    const up = await patch({ containerPort: 9090, env: { LOG_LEVEL: 'debug' } }, shop.version);
    expect(up.container!.containerPort).toBe(9090);
    expect(up.container!.env).toEqual({ LOG_LEVEL: 'debug' });
    expect(up.version).toBe(shop.version + 1);
    const stale = await fail(patch({ containerPort: 9091 }, shop.version));
    expect(stale).toMatchObject({ status: 409, code: 'VERSION_CONFLICT' });
    const overlap = await fail(patch({ env: { DATABASE_URL: 'x' } }, up.version));
    expect(overlap?.status).toBe(422);
    const noImage = await fail(patch({ image: 'x' }, up.version));
    expect(noImage?.status).toBe(422);
    const cleared = await patch({ tls: null }, up.version);
    expect(cleared.container!.tls).toBeNull();
  });

  it('viewer is refused; the e2e conflict hook simulates a concurrent edit once', async () => {
    const v = client();
    await v.login('user1@ppanel.local');
    const shopV = await appByName(v.c, 'shop-api');
    expect(
      (
        await fail(
          v.c.patch(
            `/applications/${shopV.id}/container`,
            { containerPort: 1 },
            {
              headers: { 'If-Match': String(shopV.version) },
            },
          ),
        )
      )?.status,
    ).toBe(403);
    const { c, login } = client();
    await login('superadmin@ppanel.local');
    const shop = await appByName(c, 'shop-api');
    sessionStorage.setItem('ppanel.mock.containerConflictOnce', '1');
    const first = await fail(
      c.patch(
        `/applications/${shop.id}/container`,
        { containerPort: 8181 },
        {
          headers: { 'If-Match': String(shop.version) },
        },
      ),
    );
    expect(first?.code).toBe('VERSION_CONFLICT');
    const again = await c.patch<Application>(
      `/applications/${shop.id}/container`,
      { containerPort: 8181 },
      { headers: { 'If-Match': String(shop.version + 1) } },
    );
    expect(again.container!.containerPort).toBe(8181);
  });
});
