import { lazy, Suspense } from 'react';
import { createBrowserRouter, Navigate, Outlet, ScrollRestoration } from 'react-router';
import { SearchProvider } from './components/search';
import { SiteHeader } from './components/site-header';
import { HomePage } from './pages/home';
import { NotFoundPage } from './pages/not-found';

// Docs (all page content + the Markdown renderer) load on demand so the landing page stays small.
const DocPage = lazy(() => import('./pages/doc-page'));

function DocsFallback() {
  return (
    <>
      <SiteHeader />
      <div className="min-h-screen" aria-busy="true" />
    </>
  );
}

function Root() {
  return (
    <SearchProvider>
      <a
        href="#main"
        className="sr-only z-[60] rounded-md bg-accent-strong px-4 py-2 font-medium text-on-accent focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:text-on-accent"
      >
        Skip to content
      </a>
      <Outlet />
      <ScrollRestoration />
    </SearchProvider>
  );
}

export const router = createBrowserRouter([
  {
    element: <Root />,
    children: [
      { path: '/', element: <HomePage /> },
      { path: '/docs', element: <Navigate to="/docs/introduction" replace /> },
      {
        path: '/docs/:slug',
        element: (
          <Suspense fallback={<DocsFallback />}>
            <DocPage />
          </Suspense>
        ),
      },
      { path: '*', element: <NotFoundPage /> },
    ],
  },
]);
