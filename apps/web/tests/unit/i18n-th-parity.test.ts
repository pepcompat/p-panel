/**
 * P14-02: TH must actually be Thai for everyday UI copy. Deliberate loanwords from the design
 * prototype (Servers, Deploy, Build, Commit, Nginx, brand names, codes) may stay identical to EN,
 * but common.* / nav.* / page titles and common button words must not silently fall back to the
 * English text. LOANWORDS is the explicit allowlist.
 */
import { describe, expect, it } from 'vitest';
import { en, type MessageKey } from '@/i18n/en';
import { th } from '@/i18n/th';
import { curatedKey, thDenylist } from '../i18n-curated';

/** keys whose TH value is intentionally the EN loanword / proper noun (design prototype) */
const LOANWORDS = new Set<MessageKey>([
  'nav.servers',
  'servers.title',
  'bn.title',
  'p9.shadow.title',
  'preview.backups.title',
  'rev.title',
  'dep.title',
]);

describe('P14-02 TH is translated for everyday UI copy', () => {
  it('no curated key (common.*, nav.*, *.title, common button words) is left in English', () => {
    const same = (Object.keys(en) as MessageKey[]).filter(
      (k) => curatedKey(k) && !LOANWORDS.has(k) && /[A-Za-z]/.test(en[k]) && th[k] === en[k],
    );
    expect(same).toEqual([]);
  });

  it('loanword allowlist has no stale entries', () => {
    expect([...LOANWORDS].filter((k) => th[k] !== en[k])).toEqual([]);
  });

  it('the Playwright TH denylist holds translated labels only, never loanwords', () => {
    const d = new Set(thDenylist());
    expect(d.has(en['common.cancel'])).toBe(true);
    expect(d.has(en['nav.overview'])).toBe(true);
    expect(d.has(en['nav.servers'])).toBe(false);
    expect([...d].some((x) => /\{\w+\}/.test(x))).toBe(false);
  });
});
