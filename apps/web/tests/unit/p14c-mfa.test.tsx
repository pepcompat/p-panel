import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { en } from '@/i18n/en';
import { th } from '@/i18n/th';
import { p14cMfaEn } from '@/i18n/p14c-mfa';
import { AppShell } from '@/components/shell/app-shell';
import { TotpSetupFlow } from '@/components/auth/totp-setup';
import { mockFetch, resetMockState, setMockRequireMfa } from '@/mocks/adapter';
import { meWithRole, renderWith } from './test-utils';

const replace = vi.fn();
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace }),
  useSearchParams: () => new URLSearchParams(''),
  usePathname: () => '/servers',
}));

const enrolMe = () => ({ ...meWithRole('platform_owner'), mfaEnrollmentRequired: true });

beforeEach(() => {
  replace.mockClear();
  resetMockState();
});

describe('0.9.0-rc.4 enforced MFA enrolment (web)', () => {
  it('routes every app page to /setup/2fa and hides the page when enrolment is required', () => {
    renderWith(
      <AppShell>
        <p>servers page</p>
      </AppShell>,
      { me: enrolMe() },
    );
    expect(replace).toHaveBeenCalledWith('/setup/2fa');
    expect(screen.queryByText('servers page')).toBeNull();
    expect(screen.getByRole('status', { name: en['p14cMfa.redirecting'] })).toBeTruthy();
  });

  it('renders app pages normally when enrolment is not required', () => {
    renderWith(
      <AppShell>
        <p>servers page</p>
      </AppShell>,
      { me: meWithRole('platform_owner') },
    );
    expect(replace).not.toHaveBeenCalledWith('/setup/2fa');
    expect(screen.getByText('servers page')).toBeTruthy();
  });

  it('hides "Not now" on the setup page when required (sign out instead) and keeps it otherwise', () => {
    const { unmount } = renderWith(<TotpSetupFlow />, { me: enrolMe() });
    expect(screen.queryByRole('button', { name: en['setup2fa.skip'] })).toBeNull();
    expect(screen.getByRole('button', { name: en['account.signOut'] })).toBeTruthy();
    expect(screen.getByText(en['p14cMfa.required'])).toBeTruthy();
    unmount();

    renderWith(<TotpSetupFlow />, { me: meWithRole('platform_owner') });
    expect(screen.getByRole('button', { name: en['setup2fa.skip'] })).toBeTruthy();
    expect(screen.queryByText(en['p14cMfa.required'])).toBeNull();
  });

  it('TH strings are complete', () => {
    for (const k of Object.keys(p14cMfaEn) as Array<keyof typeof p14cMfaEn>) {
      expect(th[k]).toBeTruthy();
      expect(th[k]).not.toBe(en[k]);
    }
  });
});

describe('mock adapter: PPANEL_REQUIRE_MFA hook', () => {
  const call = async (path: string, token?: string, init: RequestInit = {}) => {
    const res = await mockFetch(`http://mock/api/v1${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    });
    return { status: res.status, body: await res.json() };
  };
  const loginAs = async (email: string) =>
    (
      await call('/auth/login', undefined, {
        method: 'POST',
        body: JSON.stringify({ email, password: 'password' }),
      })
    ).body;

  it('defaults to not required', async () => {
    const r = await loginAs('dev');
    const token = r.data.accessToken as string;
    expect((await call('/auth/me', token)).body.data.mfaEnrollmentRequired).toBe(false);
    expect((await call('/servers', token)).status).toBe(200);
  });

  it('when on: enrollment-only until TOTP is confirmed', async () => {
    setMockRequireMfa(true);
    const r = await loginAs('dev');
    const token = r.data.accessToken as string;
    expect((await call('/auth/me', token)).body.data.mfaEnrollmentRequired).toBe(true);
    const denied = await call('/servers', token);
    expect(denied.status).toBe(403);
    expect(denied.body.error.code).toBe('MFA_ENROLLMENT_REQUIRED');
    expect((await call('/auth/mfa/totp/setup', token, { method: 'POST' })).status).toBe(200);
    const conf = await call('/auth/mfa/totp/confirm', token, {
      method: 'POST',
      body: JSON.stringify({ code: '123456' }),
    });
    expect(conf.status).toBe(200);
    expect((await call('/auth/me', token)).body.data.mfaEnrollmentRequired).toBe(false);
    expect((await call('/servers', token)).status).toBe(200);
    setMockRequireMfa(false);
  });
});
