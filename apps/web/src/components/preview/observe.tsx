'use client';

import { useState } from 'react';
import { useT } from '@/i18n/provider';
import type { DesignTone } from '@/mocks/use-design-data';
import { Card } from '@/components/ui/card';
import { ToneBadge } from '@/components/ui/badge';
import { Input } from '@/components/ui/form';
import { Notice } from '@/components/ui/states';
import { cn } from '@/lib/utils';
import { PreviewAction, PreviewPage, Table, Td, Th } from './shared';

export function BackupsPreview() {
  const t = useT();
  const [target, setTarget] = useState<'sandbox' | 'prod'>('sandbox');
  const [confirm, setConfirm] = useState('');
  const snaps: Array<[string, string, DesignTone, string, string, string, string]> = [
    ['snap-1117', '17 Nov 02:00 ICT', 'stale', 'Snapshot OK', '4.2 GB', 'copied', 'b7e2…19af'],
    ['snap-1116', '16 Nov 02:00 ICT', 'ok', 'Restore verified', '4.1 GB', 'copied', '5c90…aa01'],
    ['snap-1115', '15 Nov 02:00 ICT', 'ok', 'Restore verified', '4.1 GB', 'copied', '1d2e…7b3c'],
    ['snap-1114', '14 Nov 02:00 ICT', 'crit', 'Failed · disk full', '—', '—', '—'],
  ];
  return (
    <PreviewPage
      title={t('preview.backups.title')}
      crumb={t('preview.backups.crumb')}
      subtitle={t('preview.backups.subtitle')}
    >
      <div className="flex flex-wrap gap-4 text-[12.5px]">
        <span>
          <b className="text-ok">●</b> Restore verified = restore tested
        </span>
        <span>
          <b className="text-stale">◐</b> Snapshot OK = backup succeeded, restore never tested
        </span>
      </div>
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Table
          head={
            <>
              <Th>Snapshot</Th>
              <Th>Status</Th>
              <Th>Size</Th>
              <Th>Offsite</Th>
              <Th>Checksum</Th>
              <Th />
            </>
          }
        >
          {snaps.map(([id, time, tone, st, size, off, sum]) => (
            <tr key={id}>
              <Td>
                <div className="font-mono text-[12.5px]">{id}</div>
                <div className="text-[12px] text-fg-muted">{time}</div>
              </Td>
              <Td>
                <ToneBadge tone={tone}>{st}</ToneBadge>
              </Td>
              <Td className="font-mono text-[12px]">{size}</Td>
              <Td className="text-[12.5px]">{off}</Td>
              <Td className="font-mono text-[12px]">{sum}</Td>
              <Td>
                <PreviewAction size="sm">Restore…</PreviewAction>
              </Td>
            </tr>
          ))}
        </Table>
        <Card as="aside" className="flex flex-col gap-3 p-4">
          <h2 className="m-0 text-[16px] font-semibold">Restore snap-1117</h2>
          <Notice tone="warn" glyph="▲">
            Data restore ≠ config rollback or app rollback
          </Notice>
          <div role="radiogroup" aria-label="Restore target" className="flex flex-col gap-2">
            {(
              [
                ['sandbox', 'Isolated target (default)', 'restore-sandbox-01 / shop_db_verify'],
                ['prod', 'Overwrite production', 'destructive · approval required'],
              ] as const
            ).map(([k, a, b]) => (
              <button
                key={k}
                type="button"
                role="radio"
                aria-checked={target === k}
                onClick={() => setTarget(k)}
                className={cn(
                  'flex flex-col items-start rounded-md border p-2.5 text-left text-[13px]',
                  target === k ? 'border-accent-strong bg-info-bg' : 'border-line bg-surface',
                )}
              >
                <b>
                  {target === k ? '◉' : '○'} {a}
                </b>
                <span className="text-[12px] text-fg-muted">{b}</span>
              </button>
            ))}
          </div>
          <ul className="m-0 flex list-none flex-col gap-1 p-0 text-[12.5px]">
            <li>
              <span className="text-ok">●</span> checksum matches manifest
            </li>
            <li>
              <span className="text-ok">●</span> 48 tables · 2.31M rows
            </li>
            {target === 'prod' && (
              <li>
                <span className="text-crit">✕</span> Data after 02:00 ICT will be lost (~3,420
                orders)
              </li>
            )}
          </ul>
          {target === 'prod' && (
            <label className="flex flex-col gap-1 text-[12.5px]">
              Type <code>shop-db</code> to confirm · the request goes to Platform Owner for approval
              <Input
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                className="font-mono"
              />
            </label>
          )}
          <PreviewAction variant={target === 'prod' ? 'danger' : 'primary'}>
            {target === 'prod' ? 'Request approval' : 'Restore to sandbox'}
          </PreviewAction>
        </Card>
      </div>
    </PreviewPage>
  );
}
