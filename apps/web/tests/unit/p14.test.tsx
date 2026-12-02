/**
 * P14 UX parity fixes: audit display labels, the real agent's restore dry-run listing shape, and the
 * Nginx revision approvals folded into the Approval Inbox.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { auditLabels } from '@/components/settings/audit-view';
import { parseDryListing } from '@/lib/p6-gates';
import type { AuditEvent } from '@/lib/api/types';
import { revisionsApi } from '@/lib/api/endpoints';
import { loadPendingRevisions, RevisionApprovals } from '@/components/p14/revision-approvals';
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
  actorLabel: null,
  targetLabel: null,
  ...o,
});

describe('audit display labels', () => {
  it('uses the API labels (§16); null stays null so the row shows the raw id', () => {
    expect(
      auditLabels(ev({ actorId: 'u1', actorLabel: 'Alice', targetId: 's1', targetLabel: 'web-1' })),
    ).toEqual({ actor: 'Alice', target: 'web-1' });
    expect(auditLabels(ev({ actorId: 'u9' }))).toEqual({ actor: null, target: null });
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
  const item = (id: string, over: Record<string, unknown> = {}) => ({
    id,
    serverId: 's1',
    applicationId: 'a1',
    status: 'awaiting_approval',
    files: [],
    createdBy: 'u1',
    createdAt: new Date().toISOString(),
    applicationName: 'shop-web',
    serverName: 'web-prod-01',
    serverEnvironment: 'production',
    createdByLabel: 'Alice Admin',
    ...over,
  });

  it('asks the fleet route for awaiting_approval revisions, one page at a time', async () => {
    const spy = vi
      .spyOn(revisionsApi, 'list')
      .mockResolvedValue({ items: [], paginate: { page: 2, limit: 20, total: 0 } } as never);
    await loadPendingRevisions(2);
    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({ status: 'awaiting_approval', page: 2, limit: 20 }),
    );
  });

  it('shows application, server + environment, creator and a link to the Nginx tab', async () => {
    vi.spyOn(revisionsApi, 'list').mockResolvedValue({
      items: [item('r1abcdef99')],
      paginate: { page: 1, limit: 20, total: 1 },
    } as never);
    renderWith(<RevisionApprovals now={Date.now()} />);
    const row = await screen.findByTestId('pending-revision');
    expect(row).toHaveTextContent('shop-web');
    expect(row).toHaveTextContent('web-prod-01');
    expect(row).toHaveTextContent('PRODUCTION');
    expect(row).toHaveTextContent('Alice Admin');
    expect(row).toHaveTextContent('r1abcdef');
    expect(screen.getByRole('link', { name: 'Review →' })).toHaveAttribute(
      'href',
      '/applications/a1/nginx',
    );
    expect(screen.getByText('Nginx revisions awaiting approval (1)')).toBeInTheDocument();
  });

  it('falls back to the creator id (mono) and paginates beyond one page', async () => {
    vi.spyOn(revisionsApi, 'list').mockResolvedValue({
      items: [item('r2', { createdByLabel: null, createdBy: 'u-raw-id' })],
      paginate: { page: 1, limit: 20, total: 45 },
    } as never);
    renderWith(<RevisionApprovals now={Date.now()} />);
    expect(await screen.findByTestId('pending-revision')).toHaveTextContent('u-raw-id');
    expect(screen.getByText('Nginx revisions awaiting approval (45)')).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Pagination' })).toHaveTextContent('1');
  });
});
