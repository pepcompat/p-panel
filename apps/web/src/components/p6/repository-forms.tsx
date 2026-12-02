'use client';

import { useRef, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  createBackupRepositorySchema,
  putBackupRepoAccessSchema,
  type CreateBackupRepositoryInput,
} from '@ppanel/shared-contracts';
import type { ZodError } from 'zod';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import { repositoriesApi } from '@/lib/api/p6-endpoints';
import { toApiError, type ApiError } from '@/lib/api/errors';
import type { BackupRepository } from '@/lib/api/p6-types';
import { p6k } from '@/lib/p6-queries';
import { useServers } from '@/lib/queries';
import { useToast } from '@/components/providers/toast';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { Field, Input, Select } from '@/components/ui/form';
import { ErrorState, Notice } from '@/components/ui/states';

type Errors = Record<string, string>;

/** Zod issues → translated field messages (the schema's own messages are English-only). */
function zodErrors(e: ZodError, keys: Record<string, MessageKey>, t: (k: MessageKey) => string) {
  const out: Errors = {};
  for (const i of e.issues) {
    const path = i.path.join('.');
    const key = keys[path] ?? keys[String(i.path[0])];
    if (key && !out[path]) out[path] = t(key);
  }
  return out;
}

const REPO_ERR: Record<string, MessageKey> = {
  name: 'p14b.repo.err.name',
  baseUrl: 'p14b.repo.err.baseUrl',
  'offsite.endpoint': 'p14b.repo.err.endpoint',
  'offsite.bucket': 'p14b.repo.err.bucket',
};

/** Pure: form values → validated create body, or field errors. */
export function buildRepositoryInput(
  f: { name: string; baseUrl: string; offsite: boolean; endpoint: string; bucket: string },
  t: (k: MessageKey) => string,
): { ok: true; input: CreateBackupRepositoryInput } | { ok: false; errors: Errors } {
  const r = createBackupRepositorySchema.safeParse({
    name: f.name,
    kind: 'rest',
    baseUrl: f.baseUrl,
    offsite: f.offsite
      ? { kind: 's3', endpoint: f.endpoint.trim(), bucket: f.bucket.trim() }
      : null,
  });
  return r.success
    ? { ok: true, input: r.data }
    : { ok: false, errors: zodErrors(r.error, REPO_ERR, t) };
}

/** "New repository" (POST /backup-repositories, `policies.manage`). */
export function CreateRepositoryDialog({ onClose }: { onClose: () => void }) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const toast = useToast();
  const [f, setF] = useState({ name: '', baseUrl: '', offsite: false, endpoint: '', bucket: '' });
  const [errors, setErrors] = useState<Errors>({});
  const m = useMutation<BackupRepository, ApiError, CreateBackupRepositoryInput>({
    mutationFn: async (input) => {
      try {
        return await repositoriesApi.create(input);
      } catch (e) {
        throw toApiError(e);
      }
    },
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: p6k.repos });
      toast(t('p14b.repo.created', { name: r.name }), 'ok');
      onClose();
    },
  });
  const fe = { ...(m.error?.fieldErrors ?? {}), ...errors };
  const set =
    (k: 'name' | 'baseUrl' | 'endpoint' | 'bucket') => (e: React.ChangeEvent<HTMLInputElement>) =>
      setF((x) => ({ ...x, [k]: e.target.value }));
  const submit = () => {
    const r = buildRepositoryInput(f, t);
    if (!r.ok) {
      setErrors(r.errors);
      return;
    }
    setErrors({});
    m.mutate(r.input);
  };
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      closeLabel={t('common.close')}
      title={t('p14b.repo.new')}
      description={t('p14b.repo.newBody')}
      className="max-w-[540px]"
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button
            variant="primary"
            disabled={m.isPending}
            onClick={submit}
            data-testid="repo-create-submit"
          >
            {m.isPending ? t('common.saving') : t('p14b.repo.create')}
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-3"
        data-testid="repo-create-form"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Field label={t('p14b.repo.name')} error={fe.name}>
          {(p) => <Input {...p} value={f.name} onChange={set('name')} data-testid="repo-name" />}
        </Field>
        <Field label={t('p14b.repo.kind')}>
          {(p) => (
            <Select {...p} value="rest" disabled>
              <option value="rest">{t('p14b.repo.kindRest')}</option>
            </Select>
          )}
        </Field>
        <Field label={t('bk.repo.baseUrl')} hint={t('p14b.repo.baseUrlHint')} error={fe.baseUrl}>
          {(p) => (
            <Input
              {...p}
              value={f.baseUrl}
              onChange={set('baseUrl')}
              placeholder="https://backup.example.internal:8000/"
              className="font-mono text-[13px]"
              data-testid="repo-base-url"
            />
          )}
        </Field>
        <label className="flex items-center gap-2 text-[13px]">
          <input
            type="checkbox"
            checked={f.offsite}
            onChange={(e) => setF((x) => ({ ...x, offsite: e.target.checked }))}
            data-testid="repo-offsite"
          />
          {t('p14b.repo.offsiteToggle')}
        </label>
        {f.offsite && (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label={t('p14b.repo.endpoint')} error={fe['offsite.endpoint']}>
              {(p) => (
                <Input
                  {...p}
                  value={f.endpoint}
                  onChange={set('endpoint')}
                  placeholder="https://s3.example.com"
                  className="font-mono text-[13px]"
                  data-testid="repo-endpoint"
                />
              )}
            </Field>
            <Field label={t('p14b.repo.bucket')} error={fe['offsite.bucket']}>
              {(p) => (
                <Input
                  {...p}
                  value={f.bucket}
                  onChange={set('bucket')}
                  className="font-mono text-[13px]"
                  data-testid="repo-bucket"
                />
              )}
            </Field>
          </div>
        )}
        <Notice tone="info" glyph="◆" role="note">
          {t('p14b.repo.accessNext')}
        </Notice>
        {/* submit on Enter */}
        <button type="submit" hidden aria-hidden="true" tabIndex={-1} />
      </form>
      {m.error && Object.keys(m.error.fieldErrors).length === 0 && <ErrorState error={m.error} />}
    </Dialog>
  );
}

const ACCESS_ERR: Record<string, MessageKey> = {
  restUser: 'p14b.access.err.restUser',
  restPassword: 'p14b.access.err.restPassword',
  repoPassword: 'p14b.access.err.repoPassword',
};

/** A server name → a valid rest-server user suggestion (`^[a-z0-9][a-z0-9_-]{0,62}$`). */
export function suggestRestUser(name: string): string {
  const s = name
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^[^a-z0-9]+/, '')
    .slice(0, 63);
  return s;
}

/**
 * Per-server access (PUT /backup-repositories/:id/servers/:serverId): create or rotate one server's
 * rest-server credentials. Passwords stay in uncontrolled password inputs (never React state) and are
 * cleared once sent.
 */
export function ServerAccessDialog({
  repo,
  serverId: fixedServer,
  onClose,
}: {
  repo: BackupRepository;
  /** rotate an existing row; omitted → choose a server without access yet */
  serverId?: string;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const toast = useToast();
  const servers = useServers();
  const existing = fixedServer ? repo.servers.find((a) => a.serverId === fixedServer) : undefined;
  const candidates = (servers.data?.items ?? []).filter(
    (s) => s.status !== 'revoked' && !repo.servers.some((a) => a.serverId === s.id),
  );
  const [serverId, setServerId] = useState(fixedServer ?? '');
  const [restUser, setRestUser] = useState(existing?.restUser ?? '');
  const [errors, setErrors] = useState<Errors>({});
  const restRef = useRef<HTMLInputElement>(null);
  const repoRef = useRef<HTMLInputElement>(null);
  const m = useMutation<
    BackupRepository,
    ApiError,
    { serverId: string; body: Parameters<typeof repositoriesApi.putAccess>[2] }
  >({
    mutationFn: async ({ serverId: sid, body }) => {
      try {
        return await repositoriesApi.putAccess(repo.id, sid, body);
      } catch (e) {
        throw toApiError(e);
      }
    },
    onSuccess: () => {
      if (restRef.current) restRef.current.value = '';
      if (repoRef.current) repoRef.current.value = '';
      void qc.invalidateQueries({ queryKey: p6k.repos });
      toast(t('p14b.access.saved'), 'ok');
      onClose();
    },
  });
  const fe = { ...(m.error?.fieldErrors ?? {}), ...errors };
  const submit = () => {
    if (!serverId) {
      setErrors({ serverId: t('p14b.access.err.server') });
      return;
    }
    const repoPassword = repoRef.current?.value || undefined;
    const r = putBackupRepoAccessSchema.safeParse({
      restUser: restUser.trim(),
      restPassword: restRef.current?.value ?? '',
      repoPassword,
    });
    if (!r.success) {
      setErrors(zodErrors(r.error, ACCESS_ERR, t));
      return;
    }
    setErrors({});
    m.mutate({ serverId, body: r.data });
  };
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      closeLabel={t('common.close')}
      title={
        existing
          ? t('p14b.access.rotateTitle', { server: existing.serverName ?? existing.serverId })
          : t('p14b.access.addTitle', { repo: repo.name })
      }
      description={t('p14b.access.body')}
      className="max-w-[520px]"
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button
            variant="primary"
            disabled={m.isPending}
            onClick={submit}
            data-testid="access-submit"
          >
            {m.isPending ? t('common.saving') : t('p14b.access.save')}
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-3"
        data-testid="access-form"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        {!existing && (
          <Field label={t('bk.repo.col.server')} error={fe.serverId}>
            {(p) => (
              <Select
                {...p}
                value={serverId}
                onChange={(e) => {
                  const id = e.target.value;
                  setServerId(id);
                  const s = candidates.find((x) => x.id === id);
                  if (s && !restUser) setRestUser(suggestRestUser(s.name));
                }}
                data-testid="access-server"
              >
                <option value="">{t('p14b.access.pickServer')}</option>
                {candidates.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        )}
        <Field
          label={t('bk.repo.col.user')}
          hint={t('p14b.access.restUserHint')}
          error={fe.restUser}
        >
          {(p) => (
            <Input
              {...p}
              value={restUser}
              onChange={(e) => setRestUser(e.target.value)}
              className="font-mono text-[13px]"
              autoComplete="off"
              data-testid="access-rest-user"
            />
          )}
        </Field>
        <Field
          label={t('p14b.access.restPassword')}
          hint={t('p14b.access.restPasswordHint')}
          error={fe.restPassword}
        >
          {(p) => (
            <Input
              {...p}
              ref={restRef}
              type="password"
              autoComplete="new-password"
              data-testid="access-rest-password"
            />
          )}
        </Field>
        <Field
          label={t('p14b.access.repoPassword')}
          hint={existing ? t('p14b.access.repoPasswordKeep') : t('p14b.access.repoPasswordGen')}
          error={fe.repoPassword}
        >
          {(p) => (
            <Input
              {...p}
              ref={repoRef}
              type="password"
              autoComplete="new-password"
              data-testid="access-repo-password"
            />
          )}
        </Field>
        {existing && existing.restUser !== restUser.trim() && restUser.trim() && (
          <Notice tone="warn" glyph="▲" role="note">
            {t('p14b.access.userChange')}
          </Notice>
        )}
        <button type="submit" hidden aria-hidden="true" tabIndex={-1} />
      </form>
      {m.error && Object.keys(m.error.fieldErrors).length === 0 && <ErrorState error={m.error} />}
    </Dialog>
  );
}
