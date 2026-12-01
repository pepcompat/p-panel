import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { meWithRole, renderWith } from './test-utils';

// P14 (SEC-P14-01): role binding changes send a fresh step-up token.
const stepUp = vi.fn();
const addBinding = vi.fn();
const removeBinding = vi.fn();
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
    bindings: [{ id: 'b9', userId: 'u9', roleKey: 'deployer', scopeType: 'global' }],
  },
];
vi.mock('@/lib/api/endpoints', async (orig) => {
  const m = await orig<typeof import('@/lib/api/endpoints')>();
  return {
    ...m,
    authApi: { ...m.authApi, stepUp: (...a: unknown[]) => stepUp(...a) },
    usersApi: {
      list: async () => ({ items: USERS, paginate: { page: 1, limit: 20, total: 1 } }),
      addBinding: (...a: unknown[]) => addBinding(...a),
      removeBinding: (...a: unknown[]) => removeBinding(...a),
    },
  };
});

const { UsersView } = await import('@/components/settings/users-view');

beforeEach(() => {
  stepUp.mockReset().mockResolvedValue({ stepUpToken: 'su-1' });
  addBinding.mockReset().mockResolvedValue({});
  removeBinding.mockReset().mockResolvedValue(undefined);
});

describe('P14 users admin step-up', () => {
  it('add binding: disabled without a 6-digit code, then sends the step-up token', async () => {
    renderWith(<UsersView />, { me: meWithRole('platform_owner', true) });
    fireEvent.click(await screen.findByRole('button', { name: '+ Role binding' }));
    const submit = screen.getByRole('button', { name: 'Add binding' });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText('2FA code'), { target: { value: '123456' } });
    expect(submit).toBeEnabled();
    fireEvent.click(submit);
    await waitFor(() => expect(addBinding).toHaveBeenCalled());
    expect(stepUp).toHaveBeenCalledWith('123456');
    expect(addBinding.mock.calls[0]![2]).toBe('su-1');
  });

  it('remove binding sends the step-up token', async () => {
    renderWith(<UsersView />, { me: meWithRole('platform_owner', true) });
    fireEvent.click(await screen.findByRole('button', { name: /Remove binding Deployer/ }));
    const confirm = screen.getByRole('button', { name: 'Confirm' });
    expect(confirm).toBeDisabled();
    fireEvent.change(screen.getByLabelText('2FA code'), { target: { value: '654321' } });
    fireEvent.click(confirm);
    await waitFor(() => expect(removeBinding).toHaveBeenCalledWith('b9', 'su-1'));
  });

  it('without 2FA enrolled the dialog points to the 2FA setup and cannot submit', async () => {
    renderWith(<UsersView />, { me: meWithRole('platform_owner', false) });
    fireEvent.click(await screen.findByRole('button', { name: '+ Role binding' }));
    expect(screen.getByRole('alert')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add binding' })).toBeDisabled();
  });
});
