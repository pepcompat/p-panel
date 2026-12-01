/**
 * P14 UX parity fixes: audit display labels, the real agent's restore dry-run listing shape, and the
 * Nginx revision approvals folded into the Approval Inbox.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { auditLabels } from '@/components/settings/audit-view';
import { parseDryListing } from '@/lib/p6-gates';
import type { AuditEvent } from '@/lib/api/types';
import { applicationsApi } from '@/lib/api/endpoints';
import {
  loadPendingRevisions,
  MAX_NGINX_APPS,
  RevisionApprovals,
} from '@/components/p14/revision-approvals';
import { renderWith } from './test-utils';

const ev = (o: Partial<AuditEvent>): AuditEvent => ({
  id: 'e1',
  actorId: null,
  actorType: 'user',
  action: 'x',
  targetType: null,
  targetId: null,
  result: 'success',
  requestId: null,
  diffHash: null,
  createdAt: '2026-11-30T00:00:00Z',
  ...o,
});

describe('audit display labels', () => {
  const users = new Map([['u1', 'Alice']]);
  const servers = new Map([['s1', 'web-prod-01']]);
  it('resolves user actors and server/user targets from readable lists', () => {
    expect(
      auditLabels(ev({ actorId: 'u1', targetType: 'server', targetId: 's1' }), users, servers),
    ).toEqual({ actor: 'Alice', target: 'web-prod-01' });
    expect(auditLabels(ev({ actorType: 'agent', actorId: 's1' }), users, servers).actor).toBe(
      'web-prod-01',
    );
    expect(auditLabels(ev({ targetType: 'user', targetId: 'u1' }), users, servers).target).toBe(
      'Alice',
    );
  });
  it('prefers API labels; unknown ids stay unresolved (null), never guessed', () => {
    expect(auditLabels(ev({ actorId: 'u1', actorLabel: 'From API' }), users, servers).actor).toBe(
      'From API',
    );
    expect(auditLabels(ev({ actorId: 'u9' }), users, servers)).toEqual({
      actor: null,
      target: null,
    });
  });
});

describe('restore dry-run listing (agent restore.run output)', () => {
  it('parses plan.items / totals / table names', () => {
    const d = parseDryListing(
      {
        restoreId: 'r1',
        dryRun: true,
        restored: [],
        plan: {
          items: [
            { action: 'restored', item: '/srv/a/new.txt', size: 3 },
            { action: 'updated', item: '/srv/a/old.txt', size: 4 },
            { action: 'unchanged', item: '/srv/a/same.txt', size: 5 },
          ],
          itemCount: 3,
          totalFiles: 10,
          totalBytes: 2048,
          tables: ['users'],
        },
        constraints: ['owner differs'],
      },
      true,
    );
    expect(d.entries).toEqual([
      { path: '/srv/a/new.txt', action: 'create' },
      { path: '/srv/a/old.txt', action: 'overwrite' },
      { path: '/srv/a/same.txt', action: 'skip' },
    ]);
    expect(d.files).toBe(10);
    expect(d.bytes).toBe(2048);
    expect(d.tables).toEqual([{ name: 'users', rows: null }]);
    expect(d.warnings).toEqual(['owner differs']);
  });
  it('still accepts the legacy entries shape', () => {
    expect(parseDryListing({ entries: [{ path: '/x' }], files: 1 }, false).entries).toEqual([
      { path: '/x', action: 'create' },
    ]);
  });
});

describe('Nginx revision approvals in the Approval Inbox', () => {
  afterEach(() => vi.restoreAllMocks());
  const app = (id: string, kind: string) => ({ id, name: `app-${id}`, kind, serverId: 's1' });
  const rev = (id: string, status: string, createdAt: string) => ({ id, status, createdAt });

  it('collects awaiting_approval revisions of Nginx applications only, newest first', async () => {
    vi.spyOn(applicationsApi, 'list').mockResolvedValue({
      items: [app('a', 'nginx_static'), app('b', 'container'), app('c', 'nginx_proxy')],
    } as never);
    const spy = vi.spyOn(applicationsApi, 'revisions').mockImplementation(
      async (id: string) =>
        ({
          items:
            id === 'a'
              ? [rev('r1', 'awaiting_approval', '2026-11-01T00:00:00Z'), rev('r0', 'applied', 'x')]
              : [rev('r2', 'awaiting_approval', '2026-11-02T00:00:00Z')],
        }) as never,
    );
    const r = await loadPendingRevisions();
    expect(spy).toHaveBeenCalledTimes(2);
    expect(r.items.map((x) => x.revision.id)).toEqual(['r2', 'r1']);
    expect(r.truncated).toBe(false);
  });

  it('caps per-application reads and says so', async () => {
    vi.spyOn(applicationsApi, 'list').mockResolvedValue({
      items: Array.from({ length: MAX_NGINX_APPS + 3 }, (_, i) => app(`n${i}`, 'nginx_php')),
    } as never);
    const spy = vi.spyOn(applicationsApi, 'revisions').mockResolvedValue({ items: [] } as never);
    const r = await loadPendingRevisions();
    expect(spy).toHaveBeenCalledTimes(MAX_NGINX_APPS);
    expect(r.truncated).toBe(true);
  });

  it('renders a review link to the application Nginx tab', async () => {
    vi.spyOn(applicationsApi, 'list').mockResolvedValue({
      items: [app('a', 'nginx_static')],
    } as never);
    vi.spyOn(applicationsApi, 'revisions').mockResolvedValue({
      items: [rev('r1abcdef99', 'awaiting_approval', new Date().toISOString())],
    } as never);
    renderWith(<RevisionApprovals now={Date.now()} />);
    expect(await screen.findByTestId('pending-revision')).toHaveTextContent('app-a');
    expect(screen.getByRole('link', { name: 'Review →' })).toHaveAttribute(
      'href',
      '/applications/a/nginx',
    );
    expect(screen.getByText('Nginx revisions awaiting approval (1)')).toBeInTheDocument();
  });
});
