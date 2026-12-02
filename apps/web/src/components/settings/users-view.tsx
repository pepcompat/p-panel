'use client';

import { useId, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ENVIRONMENTS,
  ROLE_KEYS,
  createUserSchema,
  passwordSchema,
  type CreateUserInput,
  type RoleBinding,
  type RoleKey,
  type ScopeType,
} from '@ppanel/shared-contracts';
import { useI18n } from '@/i18n/provider';
import { useAuth } from '@/lib/auth/auth-provider';
import { authApi, usersApi } from '@/lib/api/endpoints';
import { isApiError, toApiError, type ApiError } from '@/lib/api/errors';
import type { UserRecord } from '@/lib/api/types';
import { qk } from '@/lib/queries';
import { relativeTime } from '@/lib/time';
import { envLabelKey } from '@/lib/servers';
import { useToast } from '@/components/providers/toast';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { Field, Input, Select } from '@/components/ui/form';
import { GatedButton } from '@/components/ui/gated-button';
import { TableSkeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, ForbiddenState, Notice } from '@/components/ui/states';
import { StepUpField } from '@/components/p3/bits';

const SCOPES: ScopeType[] = ['global', 'environment', 'project', 'server'];

function scopeText(b: RoleBinding, t: ReturnType<typeof useI18n>['t']) {
  return b.scopeType === 'global'
    ? t('scope.global')
    : `${t(`scope.${b.scopeType}`)}: ${b.scopeId ?? '—'}`;
}

function AddBindingDialog({ user, onClose }: { user: UserRecord; onClose: () => void }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const toast = useToast();
  const [roleKey, setRoleKey] = useState<RoleKey>('viewer');
  const [scopeType, setScopeType] = useState<ScopeType>('environment');
  const [scopeId, setScopeId] = useState<string>('development');
  const [otp, setOtp] = useState('');
  const { me } = useAuth();
  const otpReady = !!me?.mfaEnabled && /^\d{6}$/.test(otp);
  const m = useMutation<unknown, ApiError>({
    mutationFn: async () => {
      try {
        const { stepUpToken } = await authApi.stepUp(otp);
        return await usersApi.addBinding(
          user.id,
          { roleKey, scopeType, scopeId: scopeType === 'global' ? undefined : scopeId.trim() },
          stepUpToken,
        );
      } catch (e) {
        throw toApiError(e);
      }
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.users });
      toast(t('binding.added'), 'ok');
      onClose();
    },
  });
  const fe = m.error?.fieldErrors ?? {};
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      closeLabel={t('common.close')}
      title={t('binding.title', { user: user.displayName })}
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button
            variant="primary"
            disabled={m.isPending || !otpReady || (scopeType !== 'global' && !scopeId.trim())}
            onClick={() => m.mutate()}
          >
            {m.isPending ? t('common.saving') : t('binding.add')}
          </Button>
        </>
      }
    >
      <BindingFields
        roleKey={roleKey}
        scopeType={scopeType}
        scopeId={scopeId}
        onRoleKey={setRoleKey}
        onScope={(st, sid) => {
          setScopeType(st);
          setScopeId(sid);
        }}
        onScopeId={setScopeId}
        errors={fe}
      />
      <StepUpField value={otp} onChange={setOtp} hint={t('p14.users.stepUpHint')} />
      {m.error && Object.keys(fe).length === 0 && <ErrorState error={m.error} />}
    </Dialog>
  );
}

/**
 * Role + scope picker shared by "Add role binding" and "Add user" (initial binding). `allowNone`
 * adds a "no role yet" choice (create user only); scope fields are hidden while it is selected.
 */
function BindingFields({
  roleKey,
  scopeType,
  scopeId,
  onRoleKey,
  onScope,
  onScopeId,
  errors,
  allowNone,
  roleLabel,
}: {
  roleKey: RoleKey | '';
  scopeType: ScopeType;
  scopeId: string;
  onRoleKey: (r: RoleKey) => void;
  onScope: (scopeType: ScopeType, scopeId: string) => void;
  onScopeId: (v: string) => void;
  errors: Record<string, string | undefined>;
  allowNone?: { onNone: () => void };
  roleLabel?: string;
}) {
  const { t } = useI18n();
  return (
    <>
      <Field
        label={roleLabel ?? t('binding.role')}
        hint={allowNone && roleKey === '' ? t('p14c.users.noRoleHint') : undefined}
        error={errors.roleKey}
      >
        {(p) => (
          <Select
            {...p}
            value={roleKey}
            onChange={(e) =>
              e.target.value === '' ? allowNone?.onNone() : onRoleKey(e.target.value as RoleKey)
            }
          >
            {allowNone && <option value="">{t('p14c.users.noRole')}</option>}
            {ROLE_KEYS.map((r) => (
              <option key={r} value={r}>
                {t(`role.${r}`)}
              </option>
            ))}
          </Select>
        )}
      </Field>
      {roleKey !== '' && (
        <Field label={t('binding.scope')} error={errors.scopeType}>
          {(p) => (
            <Select
              {...p}
              value={scopeType}
              onChange={(e) => {
                const v = e.target.value as ScopeType;
                onScope(v, v === 'environment' ? 'development' : '');
              }}
            >
              {SCOPES.map((s) => (
                <option key={s} value={s}>
                  {t(`scope.${s}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
      )}
      {roleKey !== '' && scopeType === 'environment' && (
        <Field label={t('binding.scopeId')} error={errors.scopeId}>
          {(p) => (
            <Select {...p} value={scopeId} onChange={(e) => onScopeId(e.target.value)}>
              {ENVIRONMENTS.map((e) => (
                <option key={e} value={e}>
                  {t(envLabelKey(e))}
                </option>
              ))}
            </Select>
          )}
        </Field>
      )}
      {roleKey !== '' && (scopeType === 'project' || scopeType === 'server') && (
        <Field label={t('binding.scopeId')} hint={t('binding.scopeIdHint')} error={errors.scopeId}>
          {(p) => (
            <Input
              {...p}
              value={scopeId}
              onChange={(e) => onScopeId(e.target.value)}
              className="font-mono"
            />
          )}
        </Field>
      )}
    </>
  );
}

const PASSWORD_MIN = passwordSchema.minLength ?? 12;
const PASSWORD_MAX = passwordSchema.maxLength ?? 256;

/** Maps API field paths (`bindings.0.scopeId`) onto this form's fields. */
function createFieldErrors(fe: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(fe)) out[k.replace(/^bindings\.\d+\./, '')] = v;
  return out;
}

/**
 * 0.9.0-rc.4: create a user (POST /users). Like the binding dialogs it asks for a fresh 2FA code and
 * exchanges it for a step-up token right before the call (SEC-P14-01, every environment). The
 * password input is uncontrolled: its value is read once on submit, never kept in React state or
 * mutation variables, and is gone when the dialog unmounts.
 */
function CreateUserDialog({ onClose }: { onClose: () => void }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const toast = useToast();
  const { me } = useAuth();
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const passwordRef = useRef<HTMLInputElement>(null);
  const [roleKey, setRoleKey] = useState<RoleKey | ''>('');
  const [scopeType, setScopeType] = useState<ScopeType>('global');
  const [scopeId, setScopeId] = useState('');
  const [otp, setOtp] = useState('');
  const [local, setLocal] = useState<Record<string, string>>({});
  const pending = useRef<CreateUserInput | null>(null);
  const formId = useId();
  const otpReady = !!me?.mfaEnabled && /^\d{6}$/.test(otp);

  const close = () => {
    if (passwordRef.current) passwordRef.current.value = '';
    pending.current = null;
    onClose();
  };

  const m = useMutation<{ user: UserRecord }, ApiError>({
    mutationFn: async () => {
      const input = pending.current;
      pending.current = null;
      if (!input) throw toApiError(new Error('no input'));
      try {
        const { stepUpToken } = await authApi.stepUp(otp);
        return await usersApi.create(input, stepUpToken);
      } catch (e) {
        throw toApiError(e);
      }
    },
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: qk.users });
      toast(t('p14c.users.created', { email: res.user.email }), 'ok');
      close();
    },
    onError: (e) => {
      // a refused / stale step-up: the code is spent, ask for a fresh one
      if (e.code === 'STEP_UP_REQUIRED' || e.code === 'MFA_INVALID') setOtp('');
    },
  });

  const submit = () => {
    const parsed = createUserSchema.safeParse({
      email,
      password: passwordRef.current?.value ?? '',
      displayName,
      ...(roleKey
        ? {
            bindings: [
              {
                roleKey,
                scopeType,
                ...(scopeType === 'global' ? {} : { scopeId: scopeId.trim() }),
              },
            ],
          }
        : {}),
    });
    if (!parsed.success) {
      const errs: Record<string, string> = {};
      for (const issue of parsed.error.issues) {
        const f = String(issue.path[issue.path.length - 1] ?? '');
        if (errs[f]) continue;
        if (f === 'email') errs.email = t('p14c.users.err.email');
        else if (f === 'displayName') errs.displayName = t('p14c.users.err.displayName');
        else if (f === 'password')
          errs.password = t('p14c.users.passwordRule', { min: PASSWORD_MIN, max: PASSWORD_MAX });
        else if (f === 'scopeId') errs.scopeId = t('p14c.users.err.scopeId');
        else errs[f] = issue.message;
      }
      setLocal(errs);
      return;
    }
    setLocal({});
    pending.current = parsed.data;
    m.mutate();
  };

  const err = m.error;
  const server = err?.status === 422 ? createFieldErrors(err.fieldErrors) : {};
  const fe: Record<string, string | undefined> = {
    ...server,
    ...(err?.status === 409 ? { email: t('p14c.users.err.emailTaken') } : {}),
    ...local,
  };
  const stepUpRefused = err?.code === 'STEP_UP_REQUIRED' || err?.code === 'MFA_INVALID';

  return (
    <Dialog
      open
      onOpenChange={(o) => !o && close()}
      closeLabel={t('common.close')}
      title={t('p14c.users.createTitle')}
      description={t('p14c.users.createBody')}
      footer={
        <>
          <Button onClick={close}>{t('common.cancel')}</Button>
          <Button
            variant="primary"
            type="submit"
            form={formId}
            data-testid="create-user-submit"
            disabled={m.isPending || !otpReady}
          >
            {m.isPending ? t('common.saving') : t('p14c.users.create')}
          </Button>
        </>
      }
    >
      <form
        id={formId}
        className="flex flex-col gap-3"
        data-testid="create-user-form"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          if (otpReady && !m.isPending) submit();
        }}
      >
        <Field label={t('p14c.users.displayName')} error={fe.displayName}>
          {(p) => (
            <Input
              {...p}
              name="displayName"
              autoComplete="off"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
            />
          )}
        </Field>
        <Field label={t('p14c.users.email')} error={fe.email}>
          {(p) => (
            <Input
              {...p}
              name="email"
              type="email"
              autoComplete="off"
              spellCheck={false}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="font-mono"
            />
          )}
        </Field>
        <Field
          label={t('p14c.users.password')}
          hint={t('p14c.users.passwordRule', { min: PASSWORD_MIN, max: PASSWORD_MAX })}
          error={fe.password}
        >
          {(p) => (
            <Input
              {...p}
              ref={passwordRef}
              name="new-user-password"
              type="password"
              autoComplete="new-password"
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              data-1p-ignore
              data-lpignore="true"
              defaultValue=""
            />
          )}
        </Field>
        <BindingFields
          roleLabel={t('p14c.users.initialRole')}
          roleKey={roleKey}
          scopeType={scopeType}
          scopeId={scopeId}
          onRoleKey={setRoleKey}
          onScope={(st, sid) => {
            setScopeType(st);
            setScopeId(sid);
          }}
          onScopeId={setScopeId}
          errors={fe}
          allowNone={{
            onNone: () => {
              setRoleKey('');
              setScopeType('global');
              setScopeId('');
            },
          }}
        />
        <Notice tone="neutral" role="note">
          {t('p14c.users.mfaNotice')}
        </Notice>
        <StepUpField value={otp} onChange={setOtp} hint={t('p14.users.stepUpHint')} />
      </form>
      {stepUpRefused && (
        <Notice tone="warn" role="alert">
          {t('p14c.users.err.stepUp')}
        </Notice>
      )}
      {err && Object.keys(server).length === 0 && <ErrorState error={err} />}
    </Dialog>
  );
}

function RemoveBindingDialog({
  user,
  binding,
  onClose,
}: {
  user: UserRecord;
  binding: RoleBinding;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const toast = useToast();
  const [otp, setOtp] = useState('');
  const { me } = useAuth();
  const otpReady = !!me?.mfaEnabled && /^\d{6}$/.test(otp);
  const m = useMutation<unknown, ApiError>({
    mutationFn: async () => {
      try {
        const { stepUpToken } = await authApi.stepUp(otp);
        return await usersApi.removeBinding(binding.id, stepUpToken);
      } catch (e) {
        throw toApiError(e);
      }
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.users });
      toast(t('binding.removed'), 'ok');
      onClose();
    },
  });
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      closeLabel={t('common.close')}
      title={t('binding.removeTitle')}
      description={t('binding.removeBody', {
        user: user.displayName,
        role: t(`role.${binding.roleKey}`),
        scope: scopeText(binding, t),
      })}
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="danger" disabled={m.isPending || !otpReady} onClick={() => m.mutate()}>
            {m.isPending ? t('common.saving') : t('common.confirm')}
          </Button>
        </>
      }
    >
      <StepUpField value={otp} onChange={setOtp} hint={t('p14.users.stepUpHint')} />
      {m.error && <ErrorState error={m.error} />}
    </Dialog>
  );
}

export function UsersView() {
  const { t } = useI18n();
  const { can } = useAuth();
  const allowed = can('users.manage');
  const q = useQuery({
    queryKey: qk.users,
    queryFn: () => usersApi.list({ limit: 100 }),
    enabled: allowed,
  });
  const [adding, setAdding] = useState<UserRecord | null>(null);
  const [creating, setCreating] = useState(false);
  const [removing, setRemoving] = useState<{ user: UserRecord; binding: RoleBinding } | null>(null);
  const now = Date.now();

  if (!allowed || (isApiError(q.error) && q.error.status === 403)) {
    return (
      <ForbiddenState
        perm="users.manage"
        requestId={isApiError(q.error) ? q.error.requestId : null}
      />
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start gap-3">
        <p className="m-0 min-w-0 flex-1 text-[13px] text-fg-muted">{t('p14c.users.subtitle')}</p>
        <GatedButton
          size="sm"
          variant="primary"
          perm="users.manage"
          data-testid="add-user"
          onClick={() => setCreating(true)}
        >
          {t('p14c.users.add')}
        </GatedButton>
      </div>
      <Card className="overflow-x-auto">
        {q.isPending ? (
          <TableSkeleton label={t('common.loading')} />
        ) : q.isError ? (
          <div className="p-4">
            <ErrorState error={q.error} onRetry={() => void q.refetch()} />
          </div>
        ) : q.data.items.length === 0 ? (
          <div className="p-4">
            <EmptyState title={t('users.empty')} />
          </div>
        ) : (
          <table className="w-full min-w-[760px] border-collapse text-[13px]">
            <thead>
              <tr className="bg-surface-2 text-left text-[12px] text-fg-muted">
                <th scope="col" className="px-4 py-[9px] font-medium">
                  {t('users.col.user')}
                </th>
                <th scope="col" className="px-2 py-[9px] font-medium">
                  {t('users.col.bindings')}
                </th>
                <th scope="col" className="px-2 py-[9px] font-medium">
                  {t('users.col.mfa')}
                </th>
                <th scope="col" className="px-2 py-[9px] font-medium">
                  {t('users.col.lastLogin')}
                </th>
                <th scope="col" className="px-4 py-[9px] font-medium">
                  <span className="sr-only">{t('users.addBinding')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {q.data.items.map((u) => (
                <tr
                  key={u.id}
                  className="border-t border-line-subtle align-top"
                  data-testid="user-row"
                  data-email={u.email}
                >
                  <td className="px-4 py-2.5">
                    <div className="font-medium">{u.displayName}</div>
                    <div className="font-mono text-[12px] text-fg-muted">{u.email}</div>
                  </td>
                  <td className="px-2 py-2.5">
                    {u.bindings === undefined ? (
                      <span className="text-[12px] text-fg-muted">
                        {t('users.bindingsUnknown')}
                      </span>
                    ) : (
                      <ul className="m-0 flex list-none flex-wrap gap-1.5 p-0">
                        {u.bindings.map((b) => (
                          <li
                            key={b.id}
                            className="inline-flex items-center gap-1 rounded border border-line-strong bg-surface py-px pr-0.5 pl-2 text-[12px]"
                          >
                            <b className="font-medium">{t(`role.${b.roleKey}`)}</b>
                            <span className="text-fg-muted">· {scopeText(b, t)}</span>
                            <GatedButton
                              variant="ghost"
                              size="xs"
                              perm="users.manage"
                              aria-label={t('binding.remove', {
                                role: t(`role.${b.roleKey}`),
                                scope: scopeText(b, t),
                              })}
                              onClick={() => setRemoving({ user: u, binding: b })}
                            >
                              ✕
                            </GatedButton>
                          </li>
                        ))}
                      </ul>
                    )}
                  </td>
                  <td
                    className={`px-2 py-2.5 text-[12.5px] ${u.mfaEnabled ? 'text-ok' : 'text-warn'}`}
                  >
                    {u.mfaEnabled ? t('users.mfaOn') : t('users.mfaOff')}
                  </td>
                  <td className="px-2 py-2.5 text-[12.5px]">
                    {relativeTime(u.lastLoginAt, t, now)}
                  </td>
                  <td className="px-4 py-2 text-right">
                    <GatedButton size="sm" perm="users.manage" onClick={() => setAdding(u)}>
                      {t('users.addBinding')}
                    </GatedButton>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Notice tone="neutral" role="note">
        {t('users.policyNote')}
      </Notice>
      {creating && <CreateUserDialog onClose={() => setCreating(false)} />}
      {adding && <AddBindingDialog user={adding} onClose={() => setAdding(null)} />}
      {removing && (
        <RemoveBindingDialog
          user={removing.user}
          binding={removing.binding}
          onClose={() => setRemoving(null)}
        />
      )}
    </div>
  );
}
