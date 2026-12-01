'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { useI18n } from '@/i18n/provider';
import { Button } from '@/components/ui/button';
import { CopyButton } from '@/components/ui/copy-button';
import { Notice } from '@/components/ui/states';

export interface RevealedSecret {
  clientId: string;
  clientName: string;
  /** null for authorization_code clients (no secret exists) */
  secret: string | null;
}

/**
 * Holds a freshly created / rotated client secret in component state only — never in the query
 * cache, storage or the URL — until the user confirms they stored it (or the view unmounts).
 */
export function useOneTimeSecret() {
  const [revealed, setRevealed] = useState<RevealedSecret | null>(null);
  const reveal = useCallback((r: RevealedSecret) => setRevealed(r), []);
  const clear = useCallback(() => setRevealed(null), []);
  return { revealed, reveal, clear };
}

export function OneTimeSecretPanel({
  revealed,
  onDone,
}: {
  revealed: RevealedSecret;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.focus();
  }, []);
  return (
    <div ref={ref} tabIndex={-1} className="outline-none" data-testid="one-time-secret">
      <Notice
        tone={revealed.secret ? 'warn' : 'info'}
        glyph={revealed.secret ? '▲' : '◆'}
        role="status"
        title={
          revealed.secret
            ? t('p13.secret.title', { name: revealed.clientName })
            : t('p13.secret.createdTitle', { name: revealed.clientName })
        }
      >
        <div className="mt-2 flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2 text-[13px]">
            <span className="text-fg-muted">{t('p13.secret.clientId')}</span>
            <code className="font-mono text-[12.5px]" data-testid="client-id">
              {revealed.clientId}
            </code>
            <CopyButton text={revealed.clientId} ariaLabel={t('p13.secret.copyId')} />
          </div>
          {revealed.secret ? (
            <>
              <span>{t('p13.secret.body')}</span>
              <div className="flex flex-wrap items-center gap-2">
                <code
                  className="rounded bg-terminal px-2 py-1 font-mono text-[12.5px] break-all text-terminal-fg select-all"
                  data-testid="secret-value"
                >
                  {revealed.secret}
                </code>
                <CopyButton
                  text={revealed.secret}
                  variant="secondary"
                  size="sm"
                  label={t('p13.secret.copy')}
                />
              </div>
            </>
          ) : (
            <span>{t('p13.secret.noSecret')}</span>
          )}
          <div>
            <Button variant="primary" size="sm" onClick={onDone} data-testid="secret-done">
              {revealed.secret ? t('p13.secret.done') : t('common.close')}
            </Button>
          </div>
        </div>
      </Notice>
    </div>
  );
}
