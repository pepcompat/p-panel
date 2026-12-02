import GithubSlugger from 'github-slugger';
import { parseFrontMatter, SECTIONS, type DocMeta, type Section } from './front-matter';

export interface Heading {
  depth: 2 | 3;
  text: string;
  id: string;
}

export interface Doc extends DocMeta {
  slug: string;
  body: string;
  headings: Heading[];
}

export interface NavSection {
  title: Section;
  pages: Doc[];
}

export interface DocsIndex {
  /** Pages in reading order (section order, then `order`, then title). */
  pages: Doc[];
  sections: NavSection[];
  bySlug: Map<string, Doc>;
  errors: string[];
}

const SLUG_RE = /^[a-z0-9][a-z0-9-]*$/;

/** `./content/docs/install-center.md` → `install-center`; `_dev/x.md` → `x`. */
export function slugFromPath(path: string): string {
  const file = path.split('/').pop() ?? '';
  return file.replace(/\.md$/i, '');
}

/** Plain text of a Markdown heading, close to what rehype-slug sees after rendering. */
export function headingText(md: string): string {
  return md
    .replace(/\s+#+\s*$/, '')
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/`([^`]*)`/g, '$1')
    .replace(/(\*\*|__)(.*?)\1/g, '$2')
    .replace(/(\*|_)(.*?)\1/g, '$2')
    .replace(/<[^>]+>/g, '')
    .trim();
}

/** `##` / `###` headings outside fenced code, with the ids rehype-slug (github-slugger) gives them. */
export function extractHeadings(body: string): Heading[] {
  const slugger = new GithubSlugger();
  const out: Heading[] = [];
  let fence: string | null = null;
  for (const line of body.split(/\r?\n/)) {
    const f = /^\s{0,3}(`{3,}|~{3,})/.exec(line);
    if (f) {
      const marker = f[1] as string;
      if (fence === null) fence = marker[0] as string;
      else if (marker[0] === fence) fence = null;
      continue;
    }
    if (fence !== null) continue;
    const m = /^\s{0,3}(#{1,6})\s+(.+)$/.exec(line);
    if (!m) continue;
    const depth = (m[1] as string).length;
    const text = headingText(m[2] as string);
    // every heading takes a slug (so duplicate numbering matches the rendered page)
    const id = slugger.slug(text);
    if (depth === 2 || depth === 3) out.push({ depth, text, id });
  }
  return out;
}

export interface BuildOptions {
  /** Include pages from `_dev/` (local placeholders). Never true in production builds. */
  includeDev?: boolean;
}

/** Builds the docs index from `{ path: rawMarkdown }`. Invalid pages are reported in `errors` and skipped. */
export function buildDocs(files: Record<string, string>, options: BuildOptions = {}): DocsIndex {
  const errors: string[] = [];
  const pages: Doc[] = [];
  const seen = new Set<string>();

  for (const [path, raw] of Object.entries(files)) {
    const file = path.split('/').pop() ?? '';
    if (file.toLowerCase() === 'readme.md') continue;
    if (path.split('/').includes('_dev') && !options.includeDev) continue;
    const slug = slugFromPath(path);
    if (!SLUG_RE.test(slug)) {
      errors.push(`${path}: file name must be kebab-case (a-z, 0-9, -)`);
      continue;
    }
    if (seen.has(slug)) {
      errors.push(`${path}: duplicate slug "${slug}"`);
      continue;
    }
    const parsed = parseFrontMatter(raw);
    if (!parsed.ok) {
      errors.push(`${path}: ${parsed.error}`);
      continue;
    }
    seen.add(slug);
    pages.push({ ...parsed.meta, slug, body: parsed.body, headings: extractHeadings(parsed.body) });
  }

  pages.sort(
    (a, b) =>
      SECTIONS.indexOf(a.section) - SECTIONS.indexOf(b.section) ||
      a.order - b.order ||
      a.title.localeCompare(b.title),
  );
  const sections: NavSection[] = SECTIONS.map((title) => ({
    title,
    pages: pages.filter((p) => p.section === title),
  })).filter((s) => s.pages.length > 0);

  return { pages, sections, bySlug: new Map(pages.map((p) => [p.slug, p])), errors };
}

export function neighbours(index: DocsIndex, slug: string): { prev?: Doc; next?: Doc } {
  const i = index.pages.findIndex((p) => p.slug === slug);
  if (i < 0) return {};
  return { prev: index.pages[i - 1], next: index.pages[i + 1] };
}

/** Internal doc links (`/docs/<slug>`) in a body that point at no page. */
export function brokenDocLinks(body: string, slugs: Set<string>): string[] {
  const out: string[] = [];
  for (const m of body.matchAll(/\]\((\/docs\/([a-z0-9-]+))(?:#[^)]*)?\)/g)) {
    if (!slugs.has(m[2] as string)) out.push(m[1] as string);
  }
  return out;
}
