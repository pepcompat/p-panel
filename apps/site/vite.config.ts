import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';
import { brokenDocLinks, buildDocs } from './src/lib/docs';

const DOCS_DIR = fileURLToPath(new URL('./src/content/docs', import.meta.url));

/** Reports invalid front matter and broken `/docs/<slug>` links at build time. Never fails the build. */
function docsCheck(): Plugin {
  return {
    name: 'ppanel-docs-check',
    apply: 'build',
    buildStart() {
      let names: string[] = [];
      try {
        names = readdirSync(DOCS_DIR).filter((n) => n.endsWith('.md'));
      } catch {
        console.error('[docs] content folder not found:', DOCS_DIR);
        return;
      }
      const files = Object.fromEntries(
        names.map((n) => [`./content/docs/${n}`, readFileSync(join(DOCS_DIR, n), 'utf8')]),
      );
      const index = buildDocs(files);
      for (const error of index.errors) console.error(`[docs] skipped ${error}`);
      const slugs = new Set(index.pages.map((p) => p.slug));
      for (const page of index.pages) {
        for (const link of brokenDocLinks(page.body, slugs)) {
          console.warn(`[docs] ${page.slug}.md links to missing page ${link}`);
        }
      }
      console.warn(`[docs] ${index.pages.length} page(s) built, ${index.errors.length} skipped`);
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), docsCheck()],
  // the docs chunk carries every page's Markdown (eager glob), so it is allowed to be large
  build: { target: 'es2022', sourcemap: false, chunkSizeWarningLimit: 1200 },
  preview: { port: 4173 },
});
