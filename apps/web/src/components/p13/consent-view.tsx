'use client';

import { useEffect, useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useMutation, useQuery } from '@tanstack/react-query';
import type { MessageKey } from '@/i18n/en';
import { useI18n } from '@/i18n/provider';
import { useAuth } from '@/lib/auth/auth-provider';
import { authApi } from '@/lib/api/endpoints';
import { isApiError, type ApiError } from '@/lib/api/errors';
import { oauthConsentApi } from '@/lib/api/p13-endpoints';
import { consentNeedsStepUp, isProductionScope } from '@/lib/p13-gates';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { ErrorState, Notice } from '@/components/ui/states';
import { wrap } from '@/components/p3/action-dialog';
import { StepUpField } from '@/components/p3/bits';
import { Env, KV, KVList, ScopeGroups } from './bits';

/** Exact redirect URI match before leaving the app (never follow anything else). */
export function safeRedirect(redirectTo: string, registered: string): boolean {
  try {
    const a = new URL(redirectTo);
    const b = new URL(registered);
    return a.origin === b.origin && a.pathname === b.pathname;
  } catch {
    return false;
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * OAuth consent for an MCP client (authorization code + PKCE). GET /oauth/authorize validated the
 * request and redirected here with `?request=<id>`. Requires the logged-in client owner,
 * a fresh 2FA code for deploy:* write scopes, and posts the decision to the Center. Tokens are
 * never displayed: the client receives the code on its registered redirect URI.
 */
export function ConsentView() {
  const { t } = useI18n();
  const { status, me } = useAuth();
  const router = useRouter();
  const pathname = usePathname() ?? '/oauth/consent';
  const sp = useSearchParams();
  const requestId = sp.get('request') ?? '';
  // the Center keeps the client's OAuth state and echoes it on the redirect; forwarded only if present
  const state = sp.get('state') || undefined;
  const valid = UUID_RE.test(requestId);
  const [otp, setOtp] = useState('');
  const [leaving, setLeaving] = useState<null | { host: string; denied: boolean }>(null);

  useEffect(() => {
    if (status === 'anonymous') {
      const here = `${pathname}?${sp.toString()}`;
      router.replace(`/login?next=${encodeURIComponent(here)}`);
    }
  }, [status, router, pathname, sp]);

  const details = useQuery({
    queryKey: ['oauth-consent', requestId],
    queryFn: () => oauthConsentApi.request(requestId),
    enabled: status === 'authenticated' && valid,
    retry: false,
    staleTime: Infinity,
  });

  const decide = useMutation<void, ApiError, boolean>({
    mutationFn: (approve) =>
      wrap(async () => {
        const d = details.data!;
        const needs = approve && (d.stepUpRequired || consentNeedsStepUp(d.scopes));
        const token = needs ? (await authApi.stepUp(otp)).stepUpToken : undefined;
        const r = await oauthConsentApi.decide(
          { requestId: d.id, ...(state ? { state } : {}), approve },
          token,
        );
        if (!safeRedirect(r.redirectTo, d.redirectUri))
          throw new Error(t('p13.consent.badRedirect'));
        setOtp('');
        setLeaving({ host: new URL(d.redirectUri).host, denied: !approve });
        window.location.assign(r.redirectTo);
      })(),
  });

  if (status !== 'authenticated')
    return (
      <Card className="flex w-full max-w-[560px] flex-col gap-3 p-6" aria-busy="true">
        <Skeleton className="h-6 w-60" />
        <Skeleton className="h-32 w-full" />
      </Card>
    );

  const d = details.data;
  const needsStepUp = !!d && (d.stepUpRequired || consentNeedsStepUp(d.scopes));
  const prod = !!d && d.scopes.some(isProductionScope);
  const otpOk = !needsStepUp || (!!me?.mfaEnabled && /^\d{6}$/.test(otp));
  const notFound =
    details.isError && isApiError(details.error) && [400, 404].includes(details.error.status);
  return (
    <Card className="flex w-full max-w-[620px] flex-col gap-4 p-6" data-testid="oauth-consent">
      <div className="flex flex-col gap-1">
        <span className="font-mono text-[12px] text-fg-muted">pPanel · OAuth 2.1</span>
        <h1 className="m-0 text-[20px] font-semibold">{t('p13.consent.title')}</h1>
        <p className="m-0 text-[13.5px] text-fg-2">{t('p13.consent.subtitle')}</p>
      </div>
      {!valid || notFound ? (
        <Notice tone="crit" glyph="✕" role="alert" title={t('p13.consent.invalid')}>
          <span data-testid="consent-invalid">
            {!valid ? t('p13.consent.missing') : t('p13.consent.notFound')}{' '}
            {t('p13.consent.invalidBody')}
          </span>
        </Notice>
      ) : details.isError ? (
        <ErrorState error={details.error} onRetry={() => void details.refetch()} />
      ) : !d ? (
        <Skeleton className="h-40 w-full" />
      ) : leaving ? (
        <Notice tone={leaving.denied ? 'neutral' : 'ok'} glyph="●" role="status">
          <span data-testid="consent-done">
            {t(leaving.denied ? 'p13.consent.denied' : 'p13.consent.done', { host: leaving.host })}
          </span>
        </Notice>
      ) : (
        <>
          <KVList keyWidth={140}>
            <KV k={t('p13.consent.client')}>
              <b data-testid="consent-client">{d.client.name}</b>
            </KV>
            <KV k={t('p13.agents.kind')}>{t(`p13.kind.${d.client.kind}` as MessageKey)}</KV>
            <KV k={t('p13.agents.owner')}>{d.owner.displayName}</KV>
            <KV k={t('p13.consent.redirect')}>
              <span className="flex flex-col">
                <b data-testid="consent-redirect-host">{new URL(d.redirectUri).host}</b>
                <code className="font-mono text-[12px] break-all text-fg-muted">
                  {d.redirectUri}
                </code>
              </span>
            </KV>
            <KV k={t('p13.agents.environments')}>
              <span className="flex flex-wrap gap-1">
                {d.environments.map((e) => (
                  <Env key={e} env={e} />
                ))}
              </span>
            </KV>
            <KV k={t('p13.consent.expiry')}>
              {t('p13.consent.expiryValue', {
                min: Math.round(d.accessTokenTtlSec / 60),
                days: Math.round(d.refreshTokenTtlSec / 86400),
              })}
            </KV>
          </KVList>
          <section className="flex flex-col gap-2">
            <h2 className="m-0 text-[14px] font-semibold">{t('p13.consent.scopes')}</h2>
            <ScopeGroups scopes={d.scopes} />
          </section>
          {prod && (
            <Notice tone="crit" glyph="▲" role="alert" title={t('p13.consent.prodTitle')}>
              <span data-testid="consent-prod-warning">{t('p13.consent.prodWarning')}</span>
            </Notice>
          )}
          <Notice tone="neutral" role="note">
            {t('p13.consent.noTokens')}
          </Notice>
          {needsStepUp && (
            <StepUpField value={otp} onChange={setOtp} hint={t('p13.consent.stepUp')} />
          )}
          {decide.error && <ErrorState error={decide.error} />}
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              onClick={() => decide.mutate(false)}
              disabled={decide.isPending}
              data-testid="consent-deny"
            >
              {t('p13.consent.deny')}
            </Button>
            <Button
              variant={prod ? 'danger' : 'primary'}
              onClick={() => decide.mutate(true)}
              disabled={decide.isPending || !otpOk}
              data-testid="consent-approve"
            >
              {decide.isPending ? t('common.saving') : t('p13.consent.approve')}
            </Button>
          </div>
        </>
      )}
    </Card>
  );
}
