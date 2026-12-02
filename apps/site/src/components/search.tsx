import {
  createContext,
  lazy,
  Suspense,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { SearchIcon } from './icons';

const SearchDialog = lazy(() => import('./search-dialog'));

const SearchContext = createContext<() => void>(() => {});

export function useOpenSearch() {
  return useContext(SearchContext);
}

function isTypingTarget(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  return el.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName);
}

/** Owns the search dialog and its shortcuts: ⌘K / Ctrl+K anywhere, "/" outside text fields. */
export function SearchProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const returnFocus = useRef<HTMLElement | null>(null);

  const openSearch = useCallback(() => {
    returnFocus.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setOpen(true);
  }, []);
  const close = useCallback(() => {
    setOpen(false);
    window.setTimeout(() => returnFocus.current?.focus(), 0);
  }, []);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (open) close();
        else openSearch();
      } else if (e.key === '/' && !open && !isTypingTarget(e.target)) {
        e.preventDefault();
        openSearch();
      }
    }
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, openSearch, close]);

  return (
    <SearchContext.Provider value={openSearch}>
      {children}
      {open ? (
        <Suspense fallback={null}>
          <SearchDialog onClose={close} />
        </Suspense>
      ) : null}
    </SearchContext.Provider>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="rounded border border-line bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-fg-muted">
      {children}
    </kbd>
  );
}

export function SearchButton({ compact = false }: { compact?: boolean }) {
  const open = useOpenSearch();
  const [mac, setMac] = useState(false);
  useEffect(() => setMac(/Mac|iPhone|iPad/.test(navigator.platform)), []);
  if (compact) {
    return (
      <button
        type="button"
        onClick={open}
        aria-label="Search docs"
        className="rounded-md p-2 text-fg-muted hover:bg-chip hover:text-fg"
      >
        <SearchIcon size={18} />
      </button>
    );
  }
  return (
    <button
      type="button"
      onClick={open}
      aria-label="Search docs"
      aria-keyshortcuts="Meta+K Control+K /"
      className="flex h-9 w-56 items-center gap-2 rounded-lg border border-line bg-surface px-3 text-sm text-fg-subtle transition-colors hover:border-line-strong hover:text-fg-muted"
    >
      <SearchIcon size={15} />
      <span className="flex-1 text-left">Search docs</span>
      <Kbd>{mac ? '⌘K' : 'Ctrl K'}</Kbd>
    </button>
  );
}
