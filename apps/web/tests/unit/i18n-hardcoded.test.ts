/**
 * P14-02: no hard-coded user-visible English in `src/components/**` (and `src/app/**` pages). Every JSX text node and every
 * string-literal `aria-label` / `title` / `placeholder` / `alt` attribute must come from i18n
 * (`t('…')`). Exceptions are explicit: brand names, units, code/command fragments, symbols — see
 * ALLOW_TEXT (exact strings, any file) and ALLOW_FILE (file-scoped strings with a reason).
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const SRC = path.resolve(__dirname, '../../src');
/** components (contract scope) + app pages/layouts */
const ROOTS = ['components', 'app'].map((d) => path.join(SRC, d));
const ATTRS = new Set(['aria-label', 'title', 'placeholder', 'alt']);
/** JSX text inside these elements is code / command / key material, never translated. */
const CODE_TAGS = new Set(['code', 'kbd', 'pre', 'samp']);

/** Strings that are not UI copy: brand / product names, protocol & unit tokens, code. */
export const ALLOW_TEXT = new Set<string>([
  // brands / products / proper nouns
  'pPanel',
  'W3',
  'MCP',
  'Nginx',
  'nginx',
  'Docker',
  'Compose',
  'GitHub',
  'Telegram',
  'DigitalOcean',
  'PostgreSQL',
  'MySQL',
  'MariaDB',
  'Redis',
  'restic',
  'fail2ban',
  'Claude Code',
  'Codex',
  'Hermes',
  'OAuth',
  'OpenSSH',
  'nftables',
  'ufw',
  'TOTP',
  'SSH',
  'SSE',
  'API',
  'JSON',
  'YAML',
  'URL',
  'ID',
  'IP',
  'IPv4',
  'IPv6',
  'VPC',
  'DNS',
  'TLS',
  'HTTP',
  'HTTPS',
  'TCP',
  'UDP',
  'CPU',
  'RAM',
  'UAT',
  'PROD',
  'DEV',
  'SHA-256',
  'sha256',
  'TH',
  'EN',
  'ไทย',
  'English',
  // runtime / engine names shown next to versions
  'node',
  'Python',
  'postgresql',
  // units / symbols
  'ms',
  's',
  'm',
  'h',
  'd',
  'MB',
  'GB',
  'KB',
  '%',
  'x',
  '×',
  'vs',
  'v',
  'OK',
  'ok',
  '—',
  '–',
  '·',
  '/',
  ':',
  '…',
  '→',
  '←',
  '↻',
  '✓',
  '✕',
  '⌘K',
  'Ctrl K',
  'K',
]);

/** Text that is only digits / punctuation / symbols / identifiers (code, hashes, keys). */
function isNonCopy(s: string): boolean {
  if (!/[A-Za-z]/.test(s)) return true; // numbers, Thai-only, punctuation, symbols
  if (ALLOW_TEXT.has(s)) return true;
  // code-ish tokens: snake_case / dotted keys / paths / flags / env vars / placeholders like {n}
  if (/^[\w.:/@$<>{}()[\]=+*#-]+$/.test(s) && /[_./:@$={}<>-]/.test(s)) return true;
  if (/^[A-Z0-9_]{2,}$/.test(s)) return true; // ENV_VAR / ERROR_CODE / acronym
  // every word allowlisted (e.g. "Docker Compose", "MCP · OAuth")
  const words = s.split(/[\s·/,()+&]+/).filter(Boolean);
  if (words.length && words.every((w) => ALLOW_TEXT.has(w) || !/[A-Za-z]/.test(w))) return true;
  return false;
}

/** file (relative to src/components) → strings accepted there, with the reason. */
export const ALLOW_FILE: Record<string, { strings: string[]; reason: string }> = {
  'p10/credentials-view.tsx': {
    strings: ['-----BEGIN OPENSSH PRIVATE KEY-----', 'ops'],
    reason: 'example input: PEM armour marker and a Unix user name',
  },
  'p10/host-keys-view.tsx': { strings: ['ops, deploy'], reason: 'example Unix user names' },
  'servers/enroll-wizard.tsx': { strings: ['web'], reason: 'example tag value' },
  'p4/git-source.tsx': { strings: ['runtime'], reason: 'example Dockerfile build target' },
  'p4/integrations-view.tsx': { strings: ['w3co GitHub'], reason: 'example integration name' },
  'p4/wizard-steps.tsx': { strings: ['uploads'], reason: 'example volume name' },
  'shell/sidebar.tsx': { strings: ['p'], reason: 'logo glyph' },
};

function walk(dir: string, out: string[] = []): string[] {
  for (const n of readdirSync(dir)) {
    const p = path.join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (n.endsWith('.tsx')) out.push(p);
  }
  return out;
}

export interface Hit {
  file: string;
  line: number;
  kind: string;
  text: string;
}

export function scanSource(file: string, src: string): Hit[] {
  const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const hits: Hit[] = [];
  const at = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  const tagOf = (el: ts.JsxElement) => el.openingElement.tagName.getText(sf);
  const attr = (el: ts.JsxElement, name: string): string | undefined => {
    for (const a of el.openingElement.attributes.properties)
      if (ts.isJsxAttribute(a) && a.name.getText(sf) === name && a.initializer) {
        const i = a.initializer;
        if (ts.isStringLiteral(i)) return i.text;
        if (ts.isJsxExpression(i) && i.expression && ts.isStringLiteral(i.expression))
          return i.expression.text;
      }
    return undefined;
  };
  const insideCode = (n: ts.Node) => {
    for (let p = n.parent; p; p = p.parent)
      if (ts.isJsxElement(p) && CODE_TAGS.has(tagOf(p))) return true;
    return false;
  };
  const isEnumOption = (n: ts.JsxText, text: string) =>
    ts.isJsxElement(n.parent) && tagOf(n.parent) === 'option' && attr(n.parent, 'value') === text;
  const visit = (n: ts.Node) => {
    if (ts.isJsxText(n)) {
      const t0 = n.getText(sf).replace(/\s+/g, ' ').trim();
      if (t0 && (insideCode(n) || isEnumOption(n, t0))) return;
      const text = n.getText(sf).replace(/\s+/g, ' ').trim();
      if (text && !isNonCopy(text)) hits.push({ file, line: at(n), kind: 'text', text });
    } else if (ts.isJsxAttribute(n)) {
      const name = n.name.getText(sf);
      if (ATTRS.has(name) && n.initializer) {
        let lit: ts.Node | undefined = n.initializer;
        if (ts.isJsxExpression(lit)) lit = lit.expression;
        if (lit && (ts.isStringLiteral(lit) || ts.isNoSubstitutionTemplateLiteral(lit))) {
          const text = lit.text.trim();
          if (text && !isNonCopy(text)) hits.push({ file, line: at(n), kind: name, text });
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return hits;
}

describe('P14-02 no hard-coded user-visible strings in components', () => {
  it('scanner detects JSX text and literal attributes, ignores code/brands', () => {
    const hits = scanSource(
      'x.tsx',
      `const A = () => <div title="Open menu" aria-label={t('k')}>Save changes <code>docker ps now</code> MCP {n} ms<select><option value="http">http</option><option value="x">Other</option></select><input placeholder={'Search servers'} /></div>;`,
    );
    expect(hits.map((h) => `${h.kind}:${h.text}`)).toEqual([
      'title:Open menu',
      'text:Save changes',
      'text:Other',
      'placeholder:Search servers',
    ]);
  });

  it('every component string goes through i18n (or is explicitly allowlisted)', () => {
    const files = ROOTS.flatMap((r) => walk(r));
    expect(files.length).toBeGreaterThan(50);
    const bad: string[] = [];
    for (const f of files) {
      const rel = path.relative(path.join(SRC, 'components'), f);
      const allowed = new Set(ALLOW_FILE[rel]?.strings ?? []);
      for (const h of scanSource(rel, readFileSync(f, 'utf8')))
        if (!allowed.has(h.text)) bad.push(`${rel}:${h.line} [${h.kind}] ${h.text}`);
    }
    expect(bad).toEqual([]);
  });
});
