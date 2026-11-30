'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useI18n } from '@/i18n/provider';
import { type ApiError } from '@/lib/api/errors';
import { firewallPoliciesApi } from '@/lib/api/p11-endpoints';
import type { FirewallPolicy, PolicyTargetKind } from '@/lib/api/p11-types';
import { p11k, useFirewallPolicies } from '@/lib/p11-queries';
import { relativeTime } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { wrap } from '@/components/p3/action-dialog';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Dialog } from '@/components/ui/dialog';
import { OutlineTag, ToneBadge } from '@/components/ui/badge';
import { Field, Input, Select } from '@/components/ui/form';
import { GatedButton } from '@/components/ui/gated-button';
import { TableSkeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/states';
import type { MessageKey } from '@/i18n/en';

function CreatePolicyDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const router = useRouter();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [kind, setKind] = useState<PolicyTargetKind>('host');
  const m = useMutation<FirewallPolicy, ApiError>({
    mutationFn: wrap(() =>
      firewallPoliciesApi.create({
        name: name.trim(),
        targetKind: kind,
        ...(description.trim() ? { description: description.trim() } : {}),
      }),
    ),
    onSuccess: async (p) => {
      await qc.invalidateQueries({ queryKey: p11k.policies });
      onOpenChange(false);
      router.push(`/firewall/policies/${p.id}`);
    },
  });
  const fe = m.error?.fieldErrors ?? {};
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) m.reset();
        onOpenChange(o);
      }}
      closeLabel={t('common.close')}
      title={t('p11.policy.create')}
      description={t('p11.policy.createIntro')}
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>{t('common.cancel')}</Button>
          <Button
            variant="primary"
            disabled={!name.trim() || m.isPending}
            onClick={() => m.mutate()}
          >
            {m.isPending ? t('common.saving') : t('p11.policy.createSubmit')}
          </Button>
        </>
      }
    >
      <Field label={t('p11.policy.name')} hint={t('p11.policy.nameHint')} error={fe.name}>
        {(p) => (
          <Input
            {...p}
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="font-mono"
          />
        )}
      </Field>
      <Field label={t('p11.policy.description')} error={fe.description}>
        {(p) => (
          <Input
            {...p}
            value={description}
            maxLength={200}
            onChange={(e) => setDescription(e.target.value)}
          />
        )}
      </Field>
      <Field
        label={t('p11.policy.kind')}
        hint={t(`p11.policy.kindHint.${kind}` as MessageKey)}
        error={fe.targetKind}
      >
        {(p) => (
          <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as PolicyTargetKind)}>
            <option value="host">{t('p11.policy.kind.host')}</option>
            <option value="cloud">{t('p11.policy.kind.cloud')}</option>
          </Select>
        )}
      </Field>
      {m.error && !Object.keys(fe).length && <ErrorState error={m.error} />}
    </Dialog>
  );
}

export function PoliciesTab() {
  const { t } = useI18n();
  const now = useNow(30_000);
  const q = useFirewallPolicies();
  const [open, setOpen] = useState(false);
  return (
    <Card aria-labelledby="fw-policies-h" data-testid="policy-list">
      <div className="flex flex-wrap items-center gap-2 border-b border-line-soft px-4 py-3">
        <h2 id="fw-policies-h" className="m-0 flex-1 text-[15px] font-semibold">
          {t('p11.policies.title')}
        </h2>
        <GatedButton
          size="sm"
          variant="primary"
          perm="policies.manage"
          onClick={() => setOpen(true)}
        >
          {t('p11.policy.create')}
        </GatedButton>
      </div>
      <p className="m-0 border-b border-line-subtle px-4 py-2 text-[12.5px] text-fg-muted">
        {t('p11.precedence')}
      </p>
      {q.isPending ? (
        <TableSkeleton label={t('common.loading')} />
      ) : q.isError ? (
        <div className="p-4">
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        </div>
      ) : !q.data.length ? (
        <EmptyState title={t('p11.policies.empty')} body={t('p11.policies.emptyBody')} />
      ) : (
        <ul className="m-0 list-none p-0">
          {q.data.map((p) => (
            <li
              key={p.id}
              className="flex flex-wrap items-center gap-2 border-t border-line-subtle px-4 py-3 first:border-0"
              data-testid="policy-row"
            >
              <div className="min-w-[220px] flex-1">
                <Link
                  href={`/firewall/policies/${p.id}`}
                  className="font-mono text-[13.5px] font-medium"
                >
                  {p.name}
                </Link>
                <div className="text-[12px] text-fg-muted">{p.description ?? t('common.dash')}</div>
              </div>
              <OutlineTag className="text-[11px]">
                {t(`p11.policy.kind.${p.targetKind}` as MessageKey)}
              </OutlineTag>
              <ToneBadge tone={p.latestVersion ? 'info' : 'warn'} size="sm" glyph={false}>
                {p.latestVersion
                  ? t('p11.policy.version', { n: p.latestVersion })
                  : t('p11.policy.noVersion')}
              </ToneBadge>
              <span className="text-[12px] text-fg-muted">
                {t('p11.policy.assignments', { n: p.assignmentCount ?? 0 })}
              </span>
              <span className="text-[12px] text-fg-subtle">
                {relativeTime(p.createdAt, t, now)}
              </span>
            </li>
          ))}
        </ul>
      )}
      <CreatePolicyDialog open={open} onOpenChange={setOpen} />
    </Card>
  );
}
