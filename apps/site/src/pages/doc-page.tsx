import { useEffect, useRef, useState } from 'react';
import { Link, NavLink, useLocation, useParams } from 'react-router';
import { ArrowLeftIcon, ArrowRightIcon, CloseIcon, EditIcon } from '../components/icons';
import { Wordmark } from '../components/logo';
import { Markdown } from '../components/markdown';
import { SearchButton } from '../components/search';
import { SiteHeader } from '../components/site-header';
import { editUrl } from '../config';
import { docs } from '../lib/content';
import { neighbours, type Doc, type Heading } from '../lib/docs';
import { usePageMeta } from '../lib/page-meta';

export default function DocPage() {
  const { slug = '' } = useParams();
  const doc = docs.bySlug.get(slug);
  const [menuOpen, setMenuOpen] = useState(false);
  const location = useLocation();

  usePageMeta(doc ? doc.title : 'Page not found', doc?.description);

  // close the drawer on navigation
  useEffect(() => setMenuOpen(false), [location.pathname]);

  return (
    <>
      <SiteHeader onOpenMenu={() => setMenuOpen(true)} menuOpen={menuOpen} />
      <div className="mx-auto flex max-w-[1400px]">
        <aside
          aria-label="Documentation"
          className="sticky top-16 hidden h-[calc(100dvh-4rem)] w-[272px] shrink-0 overflow-y-auto bg-sidebar lg:block"
        >
          <DocsNav activeSlug={doc?.slug} />
        </aside>
        {menuOpen ? (
          <MobileDrawer activeSlug={doc?.slug} onClose={() => setMenuOpen(false)} />
        ) : null}

        <main id="main" tabIndex={-1} className="min-w-0 flex-1 outline-none">
          {doc ? <Article doc={doc} /> : <DocNotFound slug={slug} />}
        </main>

        {doc && doc.headings.length > 0 ? (
          <aside
            aria-label="On this page"
            className="sticky top-16 hidden h-[calc(100dvh-4rem)] w-[232px] shrink-0 overflow-y-auto py-10 pr-6 xl:block"
          >
            <Toc headings={doc.headings} />
          </aside>
        ) : null}
      </div>
    </>
  );
}

function DocsNav({ activeSlug }: { activeSlug?: string }) {
  return (
    <nav aria-label="Docs" className="px-4 py-8">
      {docs.sections.map((section) => (
        <div key={section.title} className="mb-7">
          <h2 className="px-3 text-[11px] font-semibold uppercase tracking-[0.12em] text-sidebar-muted">
            {section.title}
          </h2>
          <ul className="mt-2 space-y-px">
            {section.pages.map((p) => (
              <li key={p.slug}>
                <NavLink
                  to={`/docs/${p.slug}`}
                  aria-current={p.slug === activeSlug ? 'page' : undefined}
                  className={`block rounded-md px-3 py-1.5 text-[14px] leading-snug transition-colors focus-visible:outline-offset-0 ${
                    p.slug === activeSlug
                      ? 'bg-sidebar-active font-medium text-sidebar-fg-strong shadow-[inset_2px_0_0_var(--accent)]'
                      : 'text-sidebar-fg hover:bg-sidebar-active/60 hover:text-sidebar-fg-strong'
                  }`}
                >
                  {p.title}
                </NavLink>
              </li>
            ))}
          </ul>
        </div>
      ))}
      {docs.pages.length === 0 ? (
        <p className="px-3 text-sm text-sidebar-muted">No pages yet.</p>
      ) : null}
    </nav>
  );
}

function MobileDrawer({ activeSlug, onClose }: { activeSlug?: string; onClose: () => void }) {
  const panel = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = panel.current;
    const current = el?.querySelector<HTMLElement>('[aria-current="page"]');
    (current ?? el?.querySelector<HTMLElement>('button'))?.focus();
    current?.scrollIntoView({ block: 'center' });
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose();
      if (e.key === 'Tab' && el) {
        const items = el.querySelectorAll<HTMLElement>('a[href], button');
        const first = items[0];
        const last = items[items.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last?.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first?.focus();
        }
      }
    }
    document.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prev;
      document.removeEventListener('keydown', onKey);
    };
  }, [onClose]);

  return (
    <div className="fixed inset-0 z-50 lg:hidden">
      <div className="absolute inset-0 bg-overlay" onClick={onClose} aria-hidden="true" />
      <div
        ref={panel}
        id="docs-drawer"
        role="dialog"
        aria-modal="true"
        aria-label="Docs navigation"
        className="absolute inset-y-0 left-0 flex w-[min(320px,88vw)] flex-col bg-sidebar shadow-2xl"
      >
        <div className="flex h-16 shrink-0 items-center justify-between border-b border-sidebar-line px-4 [&_a]:text-sidebar-fg-strong">
          <Wordmark />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close docs navigation"
            className="rounded-md p-2 text-sidebar-fg hover:bg-sidebar-active hover:text-sidebar-fg-strong"
          >
            <CloseIcon size={20} />
          </button>
        </div>
        <div className="overflow-y-auto">
          <DocsNav activeSlug={activeSlug} />
        </div>
      </div>
    </div>
  );
}

function Article({ doc }: { doc: Doc }) {
  const { prev, next } = neighbours(docs, doc.slug);
  return (
    <article className="mx-auto max-w-[760px] px-4 pb-20 pt-8 sm:px-8 lg:pt-12">
      <p className="text-sm font-medium text-accent-text">{doc.section}</p>
      <h1 className="mt-2 text-[2rem] font-semibold leading-tight tracking-[-0.02em] text-fg sm:text-[2.35rem]">
        {doc.title}
      </h1>
      <p className="mt-3 text-lg leading-relaxed text-fg-muted">{doc.description}</p>
      <div className="prose mt-8">
        <Markdown source={doc.body} />
      </div>

      <div className="mt-14 border-t border-line pt-6">
        <a
          href={editUrl(doc.slug)}
          className="inline-flex items-center gap-1.5 text-sm font-medium text-fg-muted hover:text-fg"
        >
          <EditIcon size={15} /> Edit this page on GitHub
        </a>
      </div>
      {prev || next ? (
        <nav aria-label="Previous and next page" className="mt-6 grid gap-3 sm:grid-cols-2">
          {prev ? (
            <Link
              to={`/docs/${prev.slug}`}
              className="group rounded-lg border border-line bg-surface p-4 hover:border-line-strong"
            >
              <span className="flex items-center gap-1 text-xs text-fg-subtle">
                <ArrowLeftIcon size={13} /> Previous
              </span>
              <span className="mt-1 block font-medium text-fg">{prev.title}</span>
            </Link>
          ) : (
            <span className="hidden sm:block" />
          )}
          {next ? (
            <Link
              to={`/docs/${next.slug}`}
              className="group rounded-lg border border-line bg-surface p-4 text-right hover:border-line-strong"
            >
              <span className="flex items-center justify-end gap-1 text-xs text-fg-subtle">
                Next <ArrowRightIcon size={13} />
              </span>
              <span className="mt-1 block font-medium text-fg">{next.title}</span>
            </Link>
          ) : null}
        </nav>
      ) : null}
    </article>
  );
}

function Toc({ headings }: { headings: Heading[] }) {
  const [active, setActive] = useState<string | undefined>(headings[0]?.id);

  useEffect(() => {
    const els = headings
      .map((h) => document.getElementById(h.id))
      .filter((el): el is HTMLElement => el !== null);
    if (els.length === 0) return;
    const visible = new Set<string>();
    const observer = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) visible.add(e.target.id);
          else visible.delete(e.target.id);
        }
        const first = els.find((el) => visible.has(el.id));
        if (first) setActive(first.id);
      },
      { rootMargin: '-72px 0px -65% 0px' },
    );
    els.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, [headings]);

  return (
    <nav aria-labelledby="toc-title">
      <h2
        id="toc-title"
        className="text-xs font-semibold uppercase tracking-[0.12em] text-fg-subtle"
      >
        On this page
      </h2>
      <ul className="mt-3 space-y-1 border-l border-line text-[13.5px]">
        {headings.map((h) => (
          <li key={h.id}>
            <a
              href={`#${h.id}`}
              aria-current={active === h.id ? 'location' : undefined}
              className={`-ml-px block border-l py-1 leading-snug transition-colors ${h.depth === 3 ? 'pl-6' : 'pl-3'} ${
                active === h.id
                  ? 'border-accent font-medium text-fg'
                  : 'border-transparent text-fg-muted hover:text-fg'
              }`}
            >
              {h.text}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  );
}

function DocNotFound({ slug }: { slug: string }) {
  return (
    <div className="mx-auto max-w-[760px] px-4 py-16 sm:px-8">
      <p className="font-mono text-sm text-fg-subtle">404</p>
      <h1 className="mt-2 text-3xl font-semibold tracking-tight text-fg">Page not found</h1>
      <p className="mt-3 text-lg text-fg-muted">
        There is no docs page called{' '}
        <code className="rounded bg-chip px-1.5 py-0.5 font-mono text-base text-fg">{slug}</code>.
        It may have moved.
      </p>
      <div className="mt-8 flex flex-wrap items-center gap-3">
        <SearchButton />
        <Link to="/docs/introduction" className="text-[15px] font-medium">
          Go to the introduction
        </Link>
      </div>
    </div>
  );
}
