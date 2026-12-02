import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
} from 'react';
import { useNavigate } from 'react-router';
import { docs } from '../lib/content';
import { searchDocs, type SearchHit } from '../lib/search';
import { CloseIcon, SearchIcon } from './icons';
import { Kbd } from './search';

export default function SearchDialog({ onClose }: { onClose: () => void }) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const listId = useId();
  const titleId = useId();

  const results: SearchHit[] = useMemo(() => {
    if (query.trim() === '') {
      return docs.pages
        .filter((p) => p.section === 'Getting started' || p.section === 'Installation')
        .slice(0, 8)
        .map((doc) => ({ doc, score: 0 }));
    }
    return searchDocs(docs.pages, query);
  }, [query]);

  useEffect(() => {
    inputRef.current?.focus();
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = prev;
    };
  }, []);

  useEffect(() => setActive(0), [query]);

  useEffect(() => {
    document.getElementById(`${listId}-${active}`)?.scrollIntoView({ block: 'nearest' });
  }, [active, listId]);

  function go(hit: SearchHit | undefined) {
    if (!hit) return;
    onClose();
    navigate(`/docs/${hit.doc.slug}${hit.heading ? `#${hit.heading.id}` : ''}`);
  }

  function onKeyDown(e: ReactKeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActive((i) => Math.min(i + 1, results.length - 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActive((i) => Math.max(i - 1, 0));
    } else if (e.key === 'Enter' && e.target === inputRef.current) {
      e.preventDefault();
      go(results[active]);
    } else if (e.key === 'Tab') {
      // keep focus inside the dialog
      const focusables = dialogRef.current?.querySelectorAll<HTMLElement>('input, button, a[href]');
      if (!focusables || focusables.length === 0) return;
      const first = focusables[0] as HTMLElement;
      const last = focusables[focusables.length - 1] as HTMLElement;
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-overlay px-4 pt-[10vh] sm:pt-[14vh]"
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={onKeyDown}
        className="flex max-h-[75vh] w-full max-w-xl flex-col overflow-hidden rounded-xl border border-line bg-surface shadow-2xl"
      >
        <h2 id={titleId} className="sr-only">
          Search the documentation
        </h2>
        <div className="flex items-center gap-3 border-b border-line px-4">
          <SearchIcon size={18} className="shrink-0 text-fg-subtle" />
          <input
            ref={inputRef}
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search docs: install, nginx, backups…"
            aria-label="Search docs"
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-autocomplete="list"
            aria-activedescendant={results.length > 0 ? `${listId}-${active}` : undefined}
            className="h-14 w-full min-w-0 bg-transparent text-base text-fg outline-none placeholder:text-fg-subtle [&::-webkit-search-cancel-button]:hidden"
          />
          <button
            type="button"
            onClick={onClose}
            className="shrink-0 rounded-md p-1.5 text-fg-muted hover:bg-chip hover:text-fg"
            aria-label="Close search"
          >
            <CloseIcon size={18} />
          </button>
        </div>
        <div className="overflow-y-auto p-2">
          {query.trim() === '' ? (
            <p className="px-3 pb-1 pt-2 text-xs font-medium uppercase tracking-wider text-fg-subtle">
              Start here
            </p>
          ) : null}
          <ul id={listId} role="listbox" aria-label="Results">
            {results.map((hit, i) => (
              <li
                key={hit.doc.slug}
                id={`${listId}-${i}`}
                role="option"
                aria-selected={i === active}
                onMouseMove={() => setActive(i)}
                onClick={() => go(hit)}
                className={`cursor-pointer rounded-lg px-3 py-2.5 ${i === active ? 'bg-accent-soft' : ''}`}
              >
                <div className="flex items-baseline justify-between gap-3">
                  <span className="font-medium text-fg">
                    {hit.doc.title}
                    {hit.heading ? (
                      <span className="font-normal text-fg-muted"> › {hit.heading.text}</span>
                    ) : null}
                  </span>
                  <span className="shrink-0 text-xs text-fg-subtle">{hit.doc.section}</span>
                </div>
                <p className="mt-0.5 line-clamp-1 text-sm text-fg-muted">{hit.doc.description}</p>
              </li>
            ))}
          </ul>
          {results.length === 0 ? (
            <p className="px-3 py-8 text-center text-sm text-fg-muted" role="status">
              No pages match “{query}”.
            </p>
          ) : null}
        </div>
        <div className="hidden items-center gap-4 border-t border-line px-4 py-2 text-xs text-fg-subtle sm:flex">
          <span>
            <Kbd>↑</Kbd> <Kbd>↓</Kbd> to move
          </span>
          <span>
            <Kbd>Enter</Kbd> to open
          </span>
          <span>
            <Kbd>Esc</Kbd> to close
          </span>
        </div>
      </div>
    </div>
  );
}
