/**
 * 0.9.0-rc.2 gap closure (§16) — gates and components: container runtime state, container config
 * patch builder + edit gating, backup repository form validation.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import { BUILTIN_ROLES } from '@ppanel/shared-contracts';
import { en } from '@/i18n/en';
import type { Application } from '@/lib/api/p3-types';
import { containerAppsApi } from '@/lib/api/p4-endpoints';
import { ApiError } from '@/lib/api/errors';
import { buildContainerPatch, fieldOfPath, formFromApp } from '@/lib/container-config';
import { lifecycleActions } from '@/lib/p4-gates';
import { runtimeOf } from '@/lib/p4b-gates';
import { RuntimeState } from '@/components/p4/app-tabs';
import { ContainerConfigCard } from '@/components/p4/container-config';
import { buildRepositoryInput, suggestRestUser } from '@/components/p6/repository-forms';
import { meWithRole, renderWith } from './test-utils';

const t = (k: keyof typeof en) => en[k];

const container = (over: Partial<NonNullable<Application['container']>> = {}) => ({
  containerPort: 8080,
  healthcheck: {
    path: '/healthz',
    expectStatus: [200],
    intervalSec: 2,
    timeoutSec: 3,
    startPeriodSec: 60,
  },
  resources: { memoryMb: 512, cpus: 1, pids: 512 },
  env: { NODE_ENV: 'production' },
  secretKeys: ['DATABASE_URL'],
  volumes: [{ name: 'uploads', mountPath: '/app/uploads' }],
  tls: null,
  currentDeploymentId: 'd2',
  previousDeploymentId: 'd1',
  hostPort: 20001,
  containerName: 'ppanel-shop-2',
  routePath: '/etc/nginx/ppanel-managed/shop/route.conf',
  rollbackAvailable: true,
  runtimeState: 'running' as const,
  runtimeHealth: 'healthy' as const,
  runtimeSampledAt: new Date(Date.now() - 5000).toISOString(),
  ...over,
});
const app = (over: Partial<Application> = {}, c = container()) =>
  ({
    id: 'a1',
    name: 'shop-api',
    kind: 'container',
    environment: 'uat',
    domains: ['shop.uat.example.lab'],
    version: 4,
    allowedActions: [
      'deploy',
      'restart',
      'start',
      'stop',
      'redeploy',
      'rollback',
      'edit_container',
    ],
    container: c,
    compose: null,
    ...over,
  }) as unknown as Application;

afterEach(() => vi.restoreAllMocks());

describe('container runtime state (§16)', () => {
  it('runtimeOf passes state, health and sample time; anything unexpected → unknown', () => {
    const r = runtimeOf(app());
    expect(r).toMatchObject({ runtimeState: 'running', runtimeHealth: 'healthy' });
    expect(r.runtimeSampledAt).not.toBeNull();
    const odd = runtimeOf(app({}, container({ runtimeState: 'weird' as never })));
    expect(odd.runtimeState).toBe('unknown');
    expect(runtimeOf({ container: null, compose: null }).runtimeState).toBe('unknown');
  });

  it('lifecycle: unknown blocks neither start nor stop; restarting counts as running', () => {
    const owner = [...BUILTIN_ROLES.platform_owner];
    const gate = (a: Application, action: string) =>
      lifecycleActions(a, owner, false).find((i) => i.action === action)!.gate;
    const unknown = app({}, container({ runtimeState: 'unknown' }));
    expect(gate(unknown, 'start').allowed).toBe(true);
    expect(gate(unknown, 'stop').allowed).toBe(true);
    const restarting = app({}, container({ runtimeState: 'restarting' }));
    expect(gate(restarting, 'start').reason?.key).toBe('life.block.running');
    const stopped = app({}, container({ runtimeState: 'stopped' }));
    expect(gate(stopped, 'stop').reason?.key).toBe('life.block.stopped');
    expect(gate(stopped, 'start').allowed).toBe(true);
    const none = app({}, container({ currentDeploymentId: null, runtimeState: 'unknown' }));
    expect(gate(none, 'start').reason?.key).toBe('life.block.noCurrent');
  });

  it('shows state, health and "as of"; a stale sample shows unknown + "last seen"', () => {
    const { unmount } = renderWith(<RuntimeState rt={runtimeOf(app())} sampled />);
    expect(screen.getByTestId('runtime-state-value')).toHaveTextContent('running');
    expect(screen.getByTestId('runtime-health')).toHaveTextContent('healthy');
    expect(screen.getByTestId('runtime-sampled')).toHaveTextContent(/^as of/);
    unmount();
    const stale = container({
      runtimeState: 'unknown',
      runtimeHealth: null,
      runtimeSampledAt: new Date(Date.now() - 20 * 60e3).toISOString(),
    });
    renderWith(<RuntimeState rt={runtimeOf(app({}, stale))} sampled />);
    expect(screen.getByTestId('runtime-state-value')).toHaveAttribute('data-state', 'unknown');
    expect(screen.getByTestId('runtime-sampled')).toHaveTextContent('last seen 20 min');
    expect(screen.queryByTestId('runtime-health')).toBeNull();
    expect(screen.getByText(/State is not guessed/)).toBeInTheDocument();
  });
});

describe('container config patch builder', () => {
  it('unchanged form → nothing; only changed fields are sent', () => {
    const a = app();
    const f = formFromApp(a);
    const r0 = buildContainerPatch(a, f);
    expect(r0).toMatchObject({ ok: true, changed: [] });
    const r = buildContainerPatch(a, { ...f, containerPort: '9090', memoryMb: '1024' });
    expect(r.ok && r.body).toEqual({
      containerPort: 9090,
      resources: { memoryMb: 1024, cpus: 1, pids: 512 },
    });
  });

  it('removing TLS sends tls: null; invalid values map to section errors', () => {
    const a = app(
      {},
      container({ tls: { certPath: '/etc/ssl/a.pem', keyPath: '/etc/ssl/a.key' } }),
    );
    const f = formFromApp(a);
    const r = buildContainerPatch(a, { ...f, tls: { ...f.tls, enabled: false } });
    expect(r.ok && r.body).toEqual({ tls: null });
    const bad = buildContainerPatch(a, {
      ...f,
      containerPort: '0',
      domains: [],
      env: [{ id: 'x', key: 'DATABASE_URL', value: 'x' }],
      volumes: [{ id: 'v', name: '/srv', mountPath: '/x' }],
    });
    expect(bad.ok).toBe(false);
    if (!bad.ok) {
      expect(bad.errors.containerPort).toBe('wiz.cfg.issue.port');
      expect(bad.errors.domains).toBe('wiz.dom.issue.none');
      expect(bad.errors.secretKeys).toBe('p14b.cfg.err.overlap');
      expect(bad.errors.volumes).toBe('wiz.cfg.vol.err.hostPath');
    }
    expect(fieldOfPath('healthcheck.path')).toBe('healthcheck');
    expect(fieldOfPath('image')).toBeNull();
  });
});

describe('container config card', () => {
  it('edit button only works with edit_container; viewer sees it blocked', () => {
    renderWith(<ContainerConfigCard app={app({ allowedActions: ['deploy'] as never })} />);
    expect(screen.getByTestId('cfg-edit')).toBeDisabled();
  });

  it('saves with If-Match = app version and shows the next-deploy notice', async () => {
    const spy = vi.spyOn(containerAppsApi, 'update').mockResolvedValue(app({ version: 5 }));
    renderWith(<ContainerConfigCard app={app()} />);
    fireEvent.click(screen.getByTestId('cfg-edit'));
    expect(screen.getByTestId('cfg-notice')).toHaveTextContent('next deployment');
    fireEvent.change(screen.getByTestId('cfg-port'), { target: { value: '9000' } });
    fireEvent.click(screen.getByTestId('cfg-save'));
    expect(await screen.findByTestId('cfg-edit')).toBeInTheDocument();
    expect(spy).toHaveBeenCalledWith('a1', { containerPort: 9000 }, 4);
  });

  it('409 VERSION_CONFLICT and DEPLOYMENT_IN_PROGRESS get their own messages', async () => {
    const spy = vi
      .spyOn(containerAppsApi, 'update')
      .mockRejectedValueOnce(
        new ApiError({ status: 409, code: 'VERSION_CONFLICT', message: 'modified' }),
      )
      .mockRejectedValueOnce(
        new ApiError({
          status: 409,
          code: 'DEPLOYMENT_IN_PROGRESS',
          message: 'executing',
          details: { deploymentId: 'dep-9' },
        }),
      );
    renderWith(<ContainerConfigCard app={app()} />, { me: meWithRole('platform_owner') });
    fireEvent.click(screen.getByTestId('cfg-edit'));
    fireEvent.change(screen.getByTestId('cfg-port'), { target: { value: '9000' } });
    fireEvent.click(screen.getByTestId('cfg-save'));
    expect(await screen.findByTestId('cfg-conflict')).toHaveTextContent('Someone else changed');
    fireEvent.click(screen.getByTestId('cfg-save'));
    expect(await screen.findByTestId('cfg-executing')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'View →' })).toHaveAttribute(
      'href',
      '/deployments/dep-9',
    );
    expect(spy).toHaveBeenCalledTimes(2);
  });
});

describe('backup repository form', () => {
  it('validates with the shared schema and translates field errors', () => {
    const ok = buildRepositoryInput(
      { name: ' lab-2 ', baseUrl: 'https://b.lab:8000/', offsite: false, endpoint: '', bucket: '' },
      t,
    );
    expect(ok).toEqual({
      ok: true,
      input: { name: 'lab-2', kind: 'rest', baseUrl: 'https://b.lab:8000/', offsite: null },
    });
    const bad = buildRepositoryInput(
      { name: '', baseUrl: 'ftp://x', offsite: true, endpoint: 'nope', bucket: 'A' },
      t,
    );
    expect(bad.ok).toBe(false);
    if (!bad.ok)
      expect(bad.errors).toEqual({
        name: en['p14b.repo.err.name'],
        baseUrl: en['p14b.repo.err.baseUrl'],
        'offsite.endpoint': en['p14b.repo.err.endpoint'],
        'offsite.bucket': en['p14b.repo.err.bucket'],
      });
  });

  it('suggests a valid rest-server user from the server name', () => {
    expect(suggestRestUser('App_Prod 01')).toBe('app_prod-01');
    expect(suggestRestUser('-db.1')).toBe('db-1');
  });
});
