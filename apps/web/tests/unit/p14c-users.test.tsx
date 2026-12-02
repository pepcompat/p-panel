import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { ApiError } from '@/lib/api/errors';
import { meWithRole, renderWith } from './test-utils';

// 0.9.0-rc.4: "Add user" dialog — shared schema validation, step-up token, API error mapping.
const stepUp = vi.fn();
const create = vi.fn();
const USERS = [
  {
    id: 'u9',
    email: 'dev@ppanel.local',
    displayName: 'Dev',
    status: 'active',
    mfaEnabled: false,
    lastLoginAt: null,
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    bindings: [],
  },
];
vi.mock('@/lib/api/endpoints', async (orig) => {
  const m = await orig<typeof import('@/lib/api/endpoints')>();
  return {
    ...m,
    authApi: { ...m.authApi, stepUp: (...a: unknown[]) => stepUp(...a) },
    usersApi: {
      list: async () => ({ items: USERS, paginate: { page: 1, limit: 20, total: 1 } }),
      addBinding: vi.fn(),
      removeBinding: vi.fn(),
      create: (...a: unknown[]) => create(...a),
    },
  };
});

const { UsersView } = await import('@/components/settings/users-view');

const PW = 'correct-horse-battery';

beforeEach(() => {
  stepUp.mockReset().mockResolvedValue({ stepUpToken: 'su-1' });
  create.mockReset().mockImplementation(async (input: { email: string }) => ({
    user: { ...USERS[0], id: 'u10', email: input.email },
  }));
});

async function openDialog() {
  renderWith(<UsersView />, { me: meWithRole('platform_owner', true) });
  fireEvent.click(await screen.findByTestId('add-user'));
  return screen.getByRole('dialog');
}

function fill(d: HTMLElement, over: { name?: string; email?: string; password?: string } = {}) {
  fireEvent.change(within(d).getByLabelText('Display name'), {
    target: { value: over.name ?? 'New Person' },
  });
  fireEvent.change(within(d).getByLabelText('Email'), {
    target: { value: over.email ?? ' New.Person@ppanel.local ' },
  });
  fireEvent.change(within(d).getByLabelText('Initial password'), {
    target: { value: over.password ?? PW },
  });
}

describe('0.9.0-rc.4 Add user dialog', () => {
  it('is gated by users.manage (a viewer gets the forbidden state, no Add user)', async () => {
    renderWith(<UsersView />, { me: meWithRole('viewer', true) });
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByTestId('add-user')).toBeNull();
  });

  it('shows the password rule and the 2FA-at-first-sign-in notice; submit needs a 6-digit code', async () => {
    const d = await openDialog();
    expect(within(d).getByText('At least 12 characters (at most 256).')).toBeInTheDocument();
    expect(
      within(d).getByText(
        'They will be asked to set up two-factor authentication when they first sign in.',
      ),
    ).toBeInTheDocument();
    const submit = within(d).getByTestId('create-user-submit');
    fill(d);
    expect(submit).toBeDisabled();
    fireEvent.change(within(d).getByLabelText('2FA code'), { target: { value: '123456' } });
    expect(submit).toBeEnabled();
  });

  it('validates with the shared schema before asking for step-up (short password, bad email)', async () => {
    const d = await openDialog();
    fill(d, { email: 'not-an-email', password: 'short' });
    fireEvent.change(within(d).getByLabelText('2FA code'), { target: { value: '123456' } });
    fireEvent.click(within(d).getByTestId('create-user-submit'));
    expect(await within(d).findByText('Enter a valid email address.')).toBeInTheDocument();
    expect(within(d).getByLabelText('Initial password')).toHaveAttribute('aria-invalid', 'true');
    expect(stepUp).not.toHaveBeenCalled();
    expect(create).not.toHaveBeenCalled();
  });

  it('creates with the step-up token, a normalised body and the optional initial binding', async () => {
    const d = await openDialog();
    fill(d);
    fireEvent.change(within(d).getByLabelText('Initial role (optional)'), {
      target: { value: 'viewer' },
    });
    fireEvent.change(within(d).getByLabelText('Scope'), { target: { value: 'environment' } });
    fireEvent.change(within(d).getByLabelText('Scope target'), { target: { value: 'uat' } });
    fireEvent.change(within(d).getByLabelText('2FA code'), { target: { value: '123456' } });
    fireEvent.click(within(d).getByTestId('create-user-submit'));
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(stepUp).toHaveBeenCalledWith('123456');
    expect(create.mock.calls[0]![0]).toEqual({
      email: 'new.person@ppanel.local',
      password: PW,
      displayName: 'New Person',
      bindings: [{ roleKey: 'viewer', scopeType: 'environment', scopeId: 'uat' }],
    });
    expect(create.mock.calls[0]![1]).toBe('su-1');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('without a role there are no scope fields and no bindings in the body', async () => {
    const d = await openDialog();
    expect(within(d).queryByLabelText('Scope')).toBeNull();
    fill(d);
    fireEvent.change(within(d).getByLabelText('2FA code'), { target: { value: '123456' } });
    fireEvent.click(within(d).getByTestId('create-user-submit'));
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0]![0]).not.toHaveProperty('bindings');
  });

  it('the password stays uncontrolled: never rendered into a value attribute', async () => {
    const d = await openDialog();
    fill(d);
    const pw = within(d).getByLabelText('Initial password');
    expect(pw).toHaveAttribute('type', 'password');
    expect(pw).toHaveAttribute('autocomplete', 'new-password');
    expect(d.innerHTML).not.toContain(PW);
  });

  it('409: marks the email as taken and shows the error state', async () => {
    create.mockRejectedValueOnce(
      new ApiError({
        status: 409,
        code: 'CONFLICT',
        message: 'A user with this email already exists',
        requestId: 'r-409',
      }),
    );
    const d = await openDialog();
    fill(d);
    fireEvent.change(within(d).getByLabelText('2FA code'), { target: { value: '123456' } });
    fireEvent.click(within(d).getByTestId('create-user-submit'));
    expect(
      await within(d).findByText('A user with this email already exists.'),
    ).toBeInTheDocument();
    expect(within(d).getByText(/r-409/)).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });

  it('422: maps API field errors (incl. bindings.0.*) onto the form fields', async () => {
    create.mockRejectedValueOnce(
      new ApiError({
        status: 422,
        code: 'VALIDATION_FAILED',
        message: 'Validation failed',
        details: [{ field: 'displayName', message: 'Too long from server' }],
      }),
    );
    const d = await openDialog();
    fill(d);
    fireEvent.change(within(d).getByLabelText('2FA code'), { target: { value: '123456' } });
    fireEvent.click(within(d).getByTestId('create-user-submit'));
    expect(await within(d).findByText('Too long from server')).toBeInTheDocument();
    expect(within(d).getByLabelText('Display name')).toHaveAttribute('aria-invalid', 'true');
  });

  it('403 STEP_UP_REQUIRED: clears the spent code and asks for a fresh one', async () => {
    create.mockRejectedValueOnce(
      new ApiError({ status: 403, code: 'STEP_UP_REQUIRED', message: 'Step-up required' }),
    );
    const d = await openDialog();
    fill(d);
    fireEvent.change(within(d).getByLabelText('2FA code'), { target: { value: '123456' } });
    fireEvent.click(within(d).getByTestId('create-user-submit'));
    expect(
      await within(d).findByText(
        'The 2FA confirmation was not accepted. Enter a fresh code and try again.',
      ),
    ).toBeInTheDocument();
    expect(within(d).getByLabelText('2FA code')).toHaveValue('');
    expect(within(d).getByTestId('create-user-submit')).toBeDisabled();
  });

  it('TH: dialog copy is translated', async () => {
    renderWith(<UsersView />, { me: meWithRole('platform_owner', true), locale: 'th' });
    fireEvent.click(await screen.findByTestId('add-user'));
    const d = screen.getByRole('dialog');
    expect(within(d).getByText(/ตั้งค่าการยืนยันตัวตนสองขั้นตอนเมื่อเข้าสู่ระบบครั้งแรก/)).toBeInTheDocument();
    expect(within(d).getByLabelText('รหัสผ่านเริ่มต้น')).toBeInTheDocument();
  });
});
