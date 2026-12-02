import { Link } from 'react-router';
import { SiteFooter } from '../components/site-footer';
import { SiteHeader } from '../components/site-header';
import { usePageMeta } from '../lib/page-meta';

export function NotFoundPage() {
  usePageMeta('Page not found');
  return (
    <>
      <SiteHeader />
      <main id="main" tabIndex={-1} className="mx-auto max-w-3xl px-4 py-24 outline-none sm:px-6">
        <p className="font-mono text-sm text-fg-subtle">404</p>
        <h1 className="mt-2 text-4xl font-semibold tracking-tight text-fg">Page not found</h1>
        <p className="mt-4 text-lg text-fg-muted">
          Nothing lives at this address. Try the home page or the documentation.
        </p>
        <div className="mt-8 flex flex-wrap gap-3">
          <Link
            to="/"
            className="inline-flex h-10 items-center rounded-lg bg-accent-strong px-4 text-sm font-medium text-on-accent hover:bg-accent-text hover:text-on-accent"
          >
            Home
          </Link>
          <Link
            to="/docs"
            className="inline-flex h-10 items-center rounded-lg border border-line-strong bg-surface px-4 text-sm font-medium text-fg hover:text-fg"
          >
            Documentation
          </Link>
        </div>
      </main>
      <SiteFooter />
    </>
  );
}
