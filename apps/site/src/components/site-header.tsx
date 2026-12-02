import { NavLink } from 'react-router';
import { RELEASES_URL, REPO_URL, VERSION, RELEASE_LABEL } from '../config';
import { useTheme } from '../lib/theme';
import { GithubIcon, MenuIcon, MoonIcon, SunIcon } from './icons';
import { Wordmark } from './logo';
import { SearchButton } from './search';

function ThemeToggle() {
  const [theme, toggle] = useTheme();
  const next = theme === 'dark' ? 'light' : 'dark';
  return (
    <button
      type="button"
      onClick={toggle}
      aria-label={`Switch to ${next} theme`}
      title={`Switch to ${next} theme`}
      className="rounded-md p-2 text-fg-muted hover:bg-chip hover:text-fg"
    >
      {theme === 'dark' ? <SunIcon size={18} /> : <MoonIcon size={18} />}
    </button>
  );
}

export function VersionBadge({ className = '' }: { className?: string }) {
  return (
    <a
      href={RELEASES_URL}
      className={`items-center gap-1.5 whitespace-nowrap rounded-full border border-line bg-surface px-2.5 py-0.5 font-mono text-[11.5px] text-fg-muted hover:border-line-strong hover:text-fg ${className}`}
    >
      <span className="size-1.5 rounded-full bg-warn" aria-hidden="true" />
      {VERSION} · {RELEASE_LABEL}
    </a>
  );
}

const navLink = ({ isActive }: { isActive: boolean }) =>
  `rounded-md px-2.5 py-1.5 text-[15px] font-medium transition-colors ${isActive ? 'text-fg' : 'text-fg-muted hover:text-fg'}`;

interface SiteHeaderProps {
  /** Docs pages pass this to show the mobile sidebar button. */
  onOpenMenu?: () => void;
  menuOpen?: boolean;
}

export function SiteHeader({ onOpenMenu, menuOpen }: SiteHeaderProps) {
  return (
    <header className="sticky top-0 z-40 border-b border-line bg-bg/85 backdrop-blur supports-[backdrop-filter]:bg-bg/75">
      <div className="mx-auto flex h-16 max-w-[1400px] items-center gap-2 px-4 sm:gap-4 sm:px-6">
        {onOpenMenu ? (
          <button
            type="button"
            onClick={onOpenMenu}
            aria-label="Open docs navigation"
            aria-expanded={menuOpen}
            aria-controls="docs-drawer"
            className="-ml-1 rounded-md p-2 text-fg-muted hover:bg-chip hover:text-fg lg:hidden"
          >
            <MenuIcon size={20} />
          </button>
        ) : null}
        <Wordmark />
        <VersionBadge className="hidden md:inline-flex" />
        <nav aria-label="Main" className="ml-auto flex items-center sm:ml-4">
          <NavLink to="/docs" className={navLink}>
            Docs
          </NavLink>
          <a
            href={RELEASES_URL}
            className={`${navLink({ isActive: false })} hidden sm:inline-block`}
          >
            Releases
          </a>
        </nav>
        <div className="flex items-center gap-1 sm:ml-auto sm:gap-2">
          <div className="hidden md:block">
            <SearchButton />
          </div>
          <div className="md:hidden">
            <SearchButton compact />
          </div>
          <ThemeToggle />
          <a
            href={REPO_URL}
            aria-label="pPanel on GitHub"
            className="hidden rounded-md p-2 sm:block text-fg-muted hover:bg-chip hover:text-fg"
          >
            <GithubIcon size={18} />
          </a>
        </div>
      </div>
    </header>
  );
}
