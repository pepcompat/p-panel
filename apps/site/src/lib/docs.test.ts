import { describe, expect, it } from 'vitest';
import { brokenDocLinks, buildDocs, extractHeadings, neighbours } from './docs';
import { parseFrontMatter } from './front-matter';
import { calloutKind } from './rehype-callouts';
import { searchDocs } from './search';

const page = (fm: Record<string, string | number>, body = 'Body.') =>
  `---\n${Object.entries(fm)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n')}\n---\n${body}`;

describe('parseFrontMatter', () => {
  it('parses a valid block, with quoted and unquoted values', () => {
    const r = parseFrontMatter(
      "---\ntitle: \"Install: the Center\"\ndescription: 'It''s one line.'\nsection: Installation\norder: 20\n---\n\nHello",
    );
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.meta).toEqual({
      title: 'Install: the Center',
      description: "It's one line.",
      section: 'Installation',
      order: 20,
    });
    expect(r.body.trim()).toBe('Hello');
  });

  it('handles CRLF line endings and a BOM', () => {
    const r = parseFrontMatter(
      '\uFEFF---\r\ntitle: T\r\ndescription: D\r\nsection: Reference\r\norder: 1\r\n---\r\nx',
    );
    expect(r.ok).toBe(true);
  });

  it('rejects a missing block', () => {
    const r = parseFrontMatter('# Title\n\ntext');
    expect(r).toEqual({ ok: false, error: expect.stringContaining('missing front matter') });
  });

  it('reports every invalid field', () => {
    const r = parseFrontMatter('---\ntitle: T\nsection: Elsewhere\norder: soon\n---\n');
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.error).toContain('"description" is required');
    expect(r.error).toContain('"section" must be one of');
    expect(r.error).toContain('"order" must be a number');
  });

  it('rejects lines that are not key: value', () => {
    const r = parseFrontMatter('---\ntitle T\n---\n');
    expect(r.ok).toBe(false);
  });
});

describe('extractHeadings', () => {
  it('takes h2/h3 outside code fences with github-slugger ids', () => {
    const body = [
      '## Install the `agent`',
      '```bash',
      '## not a heading',
      '```',
      '### Ports and [firewall](/docs/firewall)',
      '#### too deep',
      '## Install the agent',
    ].join('\n');
    expect(extractHeadings(body)).toEqual([
      { depth: 2, text: 'Install the agent', id: 'install-the-agent' },
      { depth: 3, text: 'Ports and firewall', id: 'ports-and-firewall' },
      { depth: 2, text: 'Install the agent', id: 'install-the-agent-1' },
    ]);
  });
});

describe('buildDocs', () => {
  const files = {
    './content/docs/README.md': '# contract',
    './content/docs/requirements.md': page({
      title: 'Requirements',
      description: 'd',
      section: 'Installation',
      order: 10,
    }),
    './content/docs/introduction.md': page({
      title: 'Introduction',
      description: 'd',
      section: 'Getting started',
      order: 10,
    }),
    './content/docs/faq.md': page({
      title: 'FAQ',
      description: 'd',
      section: 'Reference',
      order: 50,
    }),
    './content/docs/quick-start.md': page({
      title: 'Quick start',
      description: 'd',
      section: 'Getting started',
      order: 20,
    }),
    './content/docs/broken.md': page({ title: 'Broken', section: 'Getting started', order: 1 }),
    './content/docs/Bad_Name.md': page({
      title: 'Bad',
      description: 'd',
      section: 'Reference',
      order: 1,
    }),
    './content/docs/_dev/sample.md': page({
      title: 'Sample',
      description: 'd',
      section: 'Using pPanel',
      order: 1,
    }),
  };

  it('orders by section then order, and skips README, _dev and invalid pages', () => {
    const index = buildDocs(files);
    expect(index.pages.map((p) => p.slug)).toEqual([
      'introduction',
      'quick-start',
      'requirements',
      'faq',
    ]);
    expect(index.sections.map((s) => s.title)).toEqual([
      'Getting started',
      'Installation',
      'Reference',
    ]);
    expect(index.errors).toHaveLength(2);
    expect(index.errors.join('\n')).toContain('broken.md');
    expect(index.errors.join('\n')).toContain('Bad_Name.md');
  });

  it('includes _dev pages only when asked', () => {
    const index = buildDocs(files, { includeDev: true });
    expect(index.bySlug.has('sample')).toBe(true);
    expect(index.sections.map((s) => s.title)).toEqual([
      'Getting started',
      'Installation',
      'Using pPanel',
      'Reference',
    ]);
  });

  it('gives prev/next in nav order', () => {
    const index = buildDocs(files);
    const n = neighbours(index, 'requirements');
    expect(n.prev?.slug).toBe('quick-start');
    expect(n.next?.slug).toBe('faq');
    expect(neighbours(index, 'introduction').prev).toBeUndefined();
  });

  it('finds links to missing pages', () => {
    expect(
      brokenDocLinks('[a](/docs/faq) [b](/docs/nope#x) [c](https://x.y/docs/z)', new Set(['faq'])),
    ).toEqual(['/docs/nope']);
  });

  it('searches titles before headings', () => {
    const index = buildDocs({
      './content/docs/backups.md': page({
        title: 'Backups',
        description: 'Restic repos.',
        section: 'Using pPanel',
        order: 90,
      }),
      './content/docs/center-backup.md': page(
        { title: 'Back up the Center', description: 'Escrow.', section: 'Installation', order: 80 },
        '## Restore a backup\n',
      ),
    });
    const hits = searchDocs(index.pages, 'restore backup');
    expect(hits.map((h) => h.doc.slug)).toEqual(['center-backup']);
    expect(hits[0]?.heading?.id).toBe('restore-a-backup');
    expect(searchDocs(index.pages, 'back')[0]?.doc.slug).toBe('backups');
  });
});

describe('calloutKind', () => {
  it('accepts Note/Warning/Tip with an optional colon', () => {
    expect(calloutKind('Note')).toBe('note');
    expect(calloutKind('Warning:')).toBe('warning');
    expect(calloutKind('tip')).toBe('tip');
    expect(calloutKind('Important')).toBeNull();
  });
});
