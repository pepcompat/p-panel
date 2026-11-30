'use client';

import { useMemo, useState } from 'react';
import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import type {
  DefaultVerdict,
  FirewallAddressKind,
  FirewallRule,
  PolicyDefaults,
} from '@/lib/api/p11-types';
import { MAX_RULES } from '@/lib/api/p11-types';
import {
  draftToRule,
  emptyDraft,
  nextRuleId,
  ruleToDraft,
  type AddressDraft,
  type RuleDraft,
  type RuleErrors,
} from '@/lib/firewall/rule-schema';
import { Button } from '@/components/ui/button';
import { Field, Input, Select } from '@/components/ui/form';
import { Notice } from '@/components/ui/states';

export interface RefOption {
  id: string;
  label: string;
}

/** Validate every draft; returns the schema rules only when all are valid. */
export function compileDrafts(
  drafts: readonly RuleDraft[],
  cloud: boolean,
): { rules: FirewallRule[] | null; errors: RuleErrors[] } {
  const errors: RuleErrors[] = [];
  const rules: FirewallRule[] = [];
  drafts.forEach((d, i) => {
    const taken = drafts.slice(0, i).map((x) => x.id.trim());
    const r = draftToRule(d, taken, { cloud });
    errors.push(r.errors ?? {});
    if (r.rule) rules.push(r.rule);
  });
  const ok = errors.every((e) => Object.keys(e).length === 0) && drafts.length <= MAX_RULES;
  return { rules: ok ? rules : null, errors };
}

const ADDRESS_KINDS: FirewallAddressKind[] = ['any', 'center', 'cidr', 'server', 'group'];

function AddressRow({
  a,
  onChange,
  onRemove,
  servers,
  groups,
  label,
  cloud,
}: {
  a: AddressDraft;
  onChange: (a: AddressDraft) => void;
  onRemove?: () => void;
  servers: RefOption[];
  groups: RefOption[];
  label: string;
  cloud: boolean;
}) {
  const { t } = useI18n();
  return (
    <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={label}>
      <Select
        aria-label={t('p11.rule.addrKind')}
        value={a.kind}
        onChange={(e) => onChange({ kind: e.target.value as FirewallAddressKind, value: '' })}
        className="w-auto"
      >
        {ADDRESS_KINDS.filter((k) => !cloud || k !== 'group').map((k) => (
          <option key={k} value={k}>
            {t(`p11.addr.${k}` as MessageKey)}
          </option>
        ))}
      </Select>
      {a.kind === 'cidr' && (
        <Input
          aria-label={t('p11.rule.cidr')}
          value={a.value}
          placeholder="10.0.0.0/8"
          onChange={(e) => onChange({ ...a, value: e.target.value })}
          className="w-44 font-mono"
        />
      )}
      {(a.kind === 'server' || a.kind === 'group') && (
        <Select
          aria-label={a.kind === 'server' ? t('p11.addr.server') : t('p11.addr.group')}
          value={a.value}
          onChange={(e) => onChange({ ...a, value: e.target.value })}
          className="w-auto"
        >
          <option value="">{t('p11.rule.pick')}</option>
          {(a.kind === 'server' ? servers : groups).map((o) => (
            <option key={o.id} value={o.id}>
              {o.label}
            </option>
          ))}
        </Select>
      )}
      {onRemove && (
        <Button size="xs" variant="ghost" onClick={onRemove} aria-label={t('p11.rule.removeAddr')}>
          ✕
        </Button>
      )}
    </div>
  );
}

function RuleRow({
  d,
  i,
  count,
  errors,
  onChange,
  onMove,
  onRemove,
  servers,
  groups,
  cloud,
}: {
  d: RuleDraft;
  i: number;
  count: number;
  errors: RuleErrors;
  onChange: (d: RuleDraft) => void;
  onMove: (delta: -1 | 1) => void;
  onRemove: () => void;
  servers: RefOption[];
  groups: RefOption[];
  cloud: boolean;
}) {
  const { t } = useI18n();
  const portful = d.protocol === 'tcp' || d.protocol === 'udp';
  const set = <K extends keyof RuleDraft>(k: K, v: RuleDraft[K]) => onChange({ ...d, [k]: v });
  const peerLabel = d.direction === 'in' ? t('p11.rule.sources') : t('p11.rule.destinations');
  return (
    <fieldset
      className="m-0 flex flex-col gap-2 rounded-md border border-line px-3 pt-1 pb-3"
      data-testid="rule-editor-row"
    >
      <legend className="px-1 text-[12.5px] font-medium">
        {t('p11.rule.n', { n: i + 1 })}
        {d.id ? ` · ${d.id}` : ''}
      </legend>
      <div className="grid gap-2 sm:grid-cols-4">
        <Field label={t('p11.rule.id')} error={errors.id ? t(errors.id) : undefined}>
          {(p) => (
            <Input
              {...p}
              value={d.id}
              onChange={(e) => set('id', e.target.value)}
              className="font-mono"
            />
          )}
        </Field>
        <Field label={t('p11.col.direction')}>
          {(p) => (
            <Select
              {...p}
              value={d.direction}
              onChange={(e) => set('direction', e.target.value as RuleDraft['direction'])}
            >
              <option value="in">{t('p11.dir.in')}</option>
              <option value="out">{t('p11.dir.out')}</option>
            </Select>
          )}
        </Field>
        <Field label={t('p11.col.action')}>
          {(p) => (
            <Select
              {...p}
              value={d.action}
              onChange={(e) => set('action', e.target.value as RuleDraft['action'])}
            >
              <option value="allow">{t('p11.action.allow')}</option>
              <option value="deny" disabled={cloud}>
                {t('p11.action.deny')}
                {cloud ? ` (${t('p11.rule.noDenyCloud')})` : ''}
              </option>
            </Select>
          )}
        </Field>
        <Field label={t('p11.rule.protocol')}>
          {(p) => (
            <Select
              {...p}
              value={d.protocol}
              onChange={(e) => {
                const protocol = e.target.value as RuleDraft['protocol'];
                onChange({
                  ...d,
                  protocol,
                  ports: protocol === 'tcp' || protocol === 'udp' ? d.ports : '',
                });
              }}
            >
              {(['tcp', 'udp', 'icmp', 'any'] as const).map((x) => (
                <option key={x} value={x}>
                  {x}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field
          label={t('p11.rule.ports')}
          hint={portful ? t('p11.rule.portsHint') : t('p11.rule.portsNone')}
          error={errors.ports ? t(errors.ports) : undefined}
        >
          {(p) => (
            <Input
              {...p}
              value={d.ports}
              disabled={!portful}
              placeholder={portful ? '22 | 8000-8100 | 80,443' : ''}
              onChange={(e) => set('ports', e.target.value)}
              className="font-mono"
            />
          )}
        </Field>
        {!cloud && (
          <Field
            label={t('p11.rule.iface')}
            hint={t('p11.rule.ifaceHint')}
            error={errors.interface ? t(errors.interface) : undefined}
          >
            {(p) => (
              <Input
                {...p}
                value={d.interface}
                onChange={(e) => set('interface', e.target.value)}
                className="font-mono"
              />
            )}
          </Field>
        )}
        <Field
          label={t('p11.rule.comment')}
          error={errors.comment ? t(errors.comment) : undefined}
          className={cloud ? 'sm:col-span-3' : 'sm:col-span-2'}
        >
          {(p) => (
            <Input
              {...p}
              value={d.comment}
              maxLength={64}
              onChange={(e) => set('comment', e.target.value)}
            />
          )}
        </Field>
      </div>
      <div className="flex flex-col gap-1.5">
        <span className="text-[12.5px] text-fg-3">{peerLabel}</span>
        {d.addresses.map((a, j) => (
          <AddressRow
            key={j}
            a={a}
            cloud={cloud}
            label={`${peerLabel} ${j + 1}`}
            servers={servers}
            groups={groups}
            onChange={(x) =>
              set(
                'addresses',
                d.addresses.map((y, k) => (k === j ? x : y)),
              )
            }
            onRemove={
              d.addresses.length > 1
                ? () =>
                    set(
                      'addresses',
                      d.addresses.filter((_, k) => k !== j),
                    )
                : undefined
            }
          />
        ))}
        {errors.addresses && (
          <span role="alert" className="text-[12px] text-crit">
            {t(errors.addresses)}
          </span>
        )}
        <div>
          <Button
            size="xs"
            onClick={() => set('addresses', [...d.addresses, { kind: 'cidr', value: '' }])}
          >
            {t('p11.rule.addAddr')}
          </Button>
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        <Button
          size="xs"
          disabled={i === 0}
          onClick={() => onMove(-1)}
          aria-label={t('p11.rule.up', { n: i + 1 })}
        >
          ↑
        </Button>
        <Button
          size="xs"
          disabled={i === count - 1}
          onClick={() => onMove(1)}
          aria-label={t('p11.rule.down', { n: i + 1 })}
        >
          ↓
        </Button>
        <Button size="xs" variant="ghost" onClick={onRemove}>
          {t('p11.rule.remove')}
        </Button>
      </div>
    </fieldset>
  );
}

/**
 * Structured rule editor: typed controls only (no free-text rule field). Submits schema rules,
 * defaults and a note for a new immutable version.
 */
export function RuleEditor({
  initialRules,
  initialDefaults,
  cloud,
  servers,
  groups,
  pending,
  onSubmit,
  onCancel,
}: {
  initialRules: FirewallRule[];
  initialDefaults: PolicyDefaults;
  cloud: boolean;
  servers: RefOption[];
  groups: RefOption[];
  pending?: boolean;
  onSubmit: (v: { rules: FirewallRule[]; defaults: PolicyDefaults; note: string }) => void;
  onCancel: () => void;
}) {
  const { t } = useI18n();
  const [drafts, setDrafts] = useState<RuleDraft[]>(() => initialRules.map(ruleToDraft));
  const [defaults, setDefaults] = useState<PolicyDefaults>(
    cloud ? { inbound: 'accept', outbound: 'accept' } : initialDefaults,
  );
  const [note, setNote] = useState('');
  const compiled = useMemo(() => compileDrafts(drafts, cloud), [drafts, cloud]);
  const move = (i: number, delta: -1 | 1) =>
    setDrafts((ds) => {
      const out = [...ds];
      const [x] = out.splice(i, 1);
      out.splice(i + delta, 0, x!);
      return out;
    });
  return (
    <form
      noValidate
      className="flex flex-col gap-3"
      data-testid="rule-editor"
      onSubmit={(e) => {
        e.preventDefault();
        if (compiled.rules) onSubmit({ rules: compiled.rules, defaults, note: note.trim() });
      }}
    >
      <p className="m-0 text-[12.5px] text-fg-muted">{t('p11.editor.intro')}</p>
      {drafts.map((d, i) => (
        <RuleRow
          key={i}
          d={d}
          i={i}
          count={drafts.length}
          errors={compiled.errors[i] ?? {}}
          cloud={cloud}
          servers={servers}
          groups={groups}
          onChange={(x) => setDrafts((ds) => ds.map((y, k) => (k === i ? x : y)))}
          onMove={(delta) => move(i, delta)}
          onRemove={() => setDrafts((ds) => ds.filter((_, k) => k !== i))}
        />
      ))}
      <div>
        <Button
          size="sm"
          disabled={drafts.length >= MAX_RULES}
          onClick={() => setDrafts((ds) => [...ds, emptyDraft(nextRuleId(ds.map((x) => x.id)))])}
        >
          {t('p11.rule.add')}
        </Button>
      </div>
      {cloud ? (
        <Notice tone="info" glyph="◆" role="note">
          {t('p11.editor.cloudDefaults')}
        </Notice>
      ) : (
        <div className="grid gap-2 sm:grid-cols-2">
          {(['inbound', 'outbound'] as const).map((k) => (
            <Field
              key={k}
              label={t(`p11.defaults.${k}` as MessageKey)}
              hint={t('p11.defaults.hint')}
            >
              {(p) => (
                <Select
                  {...p}
                  value={defaults[k]}
                  onChange={(e) =>
                    setDefaults({ ...defaults, [k]: e.target.value as DefaultVerdict })
                  }
                >
                  <option value="accept">{t('p11.defaults.accept')}</option>
                  <option value="drop">{t('p11.defaults.drop')}</option>
                </Select>
              )}
            </Field>
          ))}
        </div>
      )}
      <Field label={t('p11.version.note')}>
        {(p) => (
          <Input {...p} value={note} maxLength={200} onChange={(e) => setNote(e.target.value)} />
        )}
      </Field>
      {!compiled.rules && drafts.length > 0 && (
        <span role="status" className="text-[12.5px] text-crit" data-testid="editor-invalid">
          {t('p11.editor.invalid')}
        </span>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" disabled={!compiled.rules || pending}>
          {pending ? t('common.saving') : t('p11.version.save')}
        </Button>
        <Button onClick={onCancel}>{t('common.cancel')}</Button>
      </div>
    </form>
  );
}
