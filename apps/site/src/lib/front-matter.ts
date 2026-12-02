/** Docs front matter: a YAML subset (`key: value` per line) between two `---` lines. See content/docs/README.md. */

export const SECTIONS = ['Getting started', 'Installation', 'Using pPanel', 'Reference'] as const;
export type Section = (typeof SECTIONS)[number];

export interface DocMeta {
  title: string;
  description: string;
  section: Section;
  order: number;
}

export type ParseResult = { ok: true; meta: DocMeta; body: string } | { ok: false; error: string };

const FENCE = /^---[ \t]*\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/;

function unquote(value: string): string {
  const v = value.trim();
  if (v.length >= 2) {
    const first = v[0];
    const last = v[v.length - 1];
    if ((first === '"' || first === "'") && first === last) {
      const inner = v.slice(1, -1);
      return first === '"'
        ? inner.replace(/\\"/g, '"').replace(/\\\\/g, '\\')
        : inner.replace(/''/g, "'");
    }
  }
  return v;
}

/** Parses raw key/value pairs. Unknown keys are kept; comments (`#`) and blank lines are skipped. */
export function parseFrontMatterBlock(block: string): Record<string, string> | string {
  const out: Record<string, string> = {};
  const lines = block.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (line.trim() === '' || line.trimStart().startsWith('#')) continue;
    const m = /^([A-Za-z][\w-]*)[ \t]*:(.*)$/.exec(line);
    if (!m) return `line ${i + 2}: expected "key: value", got "${line.trim()}"`;
    out[m[1] as string] = unquote(m[2] ?? '');
  }
  return out;
}

export function parseFrontMatter(raw: string): ParseResult {
  const text = raw.replace(/^\uFEFF/, '');
  const m = FENCE.exec(text);
  if (!m)
    return { ok: false, error: 'missing front matter (the file must start with a --- block)' };
  const fields = parseFrontMatterBlock(m[1] ?? '');
  if (typeof fields === 'string') return { ok: false, error: fields };

  const problems: string[] = [];
  const title = fields.title?.trim() ?? '';
  const description = fields.description?.trim() ?? '';
  const section = fields.section?.trim() ?? '';
  const orderRaw = fields.order?.trim() ?? '';
  if (!title) problems.push('"title" is required');
  if (!description) problems.push('"description" is required');
  if (!(SECTIONS as readonly string[]).includes(section)) {
    problems.push(
      `"section" must be one of ${SECTIONS.map((s) => `"${s}"`).join(', ')} (got "${section}")`,
    );
  }
  const order = Number(orderRaw);
  if (orderRaw === '' || !Number.isFinite(order))
    problems.push(`"order" must be a number (got "${orderRaw}")`);
  if (problems.length > 0) return { ok: false, error: problems.join('; ') };

  return {
    ok: true,
    meta: { title, description, section: section as Section, order },
    body: text.slice(m[0].length),
  };
}
