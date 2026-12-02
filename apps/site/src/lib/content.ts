import { buildDocs, type DocsIndex } from './docs';

const pages = import.meta.glob<string>('../content/docs/*.md', {
  query: '?raw',
  import: 'default',
  eager: true,
});

// Local-only placeholders; the DEV guard lets the production bundle drop them.
const devPages: Record<string, string> = import.meta.env.DEV
  ? import.meta.glob<string>('../content/docs/_dev/*.md', {
      query: '?raw',
      import: 'default',
      eager: true,
    })
  : {};

export const docs: DocsIndex = buildDocs(
  { ...pages, ...devPages },
  { includeDev: import.meta.env.DEV },
);

for (const error of docs.errors) console.error(`[docs] skipped ${error}`);
