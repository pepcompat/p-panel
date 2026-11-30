'use client';

import { useI18n } from '@/i18n/provider';
import type { MessageKey } from '@/i18n/en';
import type { PluginOption } from '@/lib/api/p12-types';
import type { OptionError } from '@/lib/p12-gates';
import { Field, Input, Select } from '@/components/ui/form';

/**
 * One manifest option as a typed control: enum → select of the manifest values, boolean →
 * checkbox, port → numeric field (manifest min..max), string → field constrained by the manifest
 * pattern. There is no free-text command field anywhere.
 */
export function OptionControl({
  option,
  value,
  error,
  onChange,
}: {
  option: PluginOption;
  value: unknown;
  error?: OptionError;
  onChange: (v: string | number | boolean) => void;
}) {
  const { t } = useI18n();
  const label = option.label ?? t('p12.opt.label', { key: option.key });
  const pattern = option.type === 'string' ? option.pattern : '';
  const err = error ? t(`p12.opt.err.${error}` as MessageKey, { p: pattern }) : undefined;
  switch (option.type) {
    case 'boolean':
      return (
        <label className="flex items-center gap-2 self-end text-[13px]">
          <input
            type="checkbox"
            checked={value === true}
            onChange={(e) => onChange(e.target.checked)}
            data-testid={`opt-${option.key}`}
          />
          <span>{option.label ?? <span className="font-mono">{option.key}</span>}</span>
        </label>
      );
    case 'enum':
      return (
        <Field label={label} hint={option.description} error={err}>
          {(p) => (
            <Select
              {...p}
              value={typeof value === 'string' ? value : ''}
              onChange={(e) => onChange(e.target.value)}
              data-testid={`opt-${option.key}`}
            >
              {option.values.map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </Select>
          )}
        </Field>
      );
    case 'port': {
      const min = option.min ?? 1;
      const max = option.max ?? 65535;
      return (
        <Field label={label} hint={t('p12.opt.portRange', { min, max })} error={err}>
          {(p) => (
            <Input
              {...p}
              type="number"
              inputMode="numeric"
              min={min}
              max={max}
              className="font-mono"
              value={value === undefined ? '' : String(value)}
              onChange={(e) => onChange(e.target.value)}
              data-testid={`opt-${option.key}`}
            />
          )}
        </Field>
      );
    }
    case 'string':
      return (
        <Field label={label} hint={t('p12.opt.pattern', { p: option.pattern })} error={err}>
          {(p) => (
            <Input
              {...p}
              className="font-mono"
              maxLength={128}
              spellCheck={false}
              autoComplete="off"
              value={typeof value === 'string' ? value : ''}
              onChange={(e) => onChange(e.target.value)}
              data-testid={`opt-${option.key}`}
            />
          )}
        </Field>
      );
  }
}
