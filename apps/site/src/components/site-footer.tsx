import { Link } from 'react-router';
import { RELEASES_URL, REPO_URL, VERSION } from '../config';
import { LogoMark } from './logo';

const columns: { title: string; links: { label: string; to: string }[] }[] = [
  {
    title: 'Get started',
    links: [
      { label: 'Introduction', to: '/docs/introduction' },
      { label: 'Quick start', to: '/docs/quick-start' },
      { label: 'Install the Center', to: '/docs/install-center' },
      { label: 'Enroll servers', to: '/docs/enroll-servers' },
    ],
  },
  {
    title: 'Reference',
    links: [
      { label: 'Security', to: '/docs/security' },
      { label: 'API', to: '/docs/api' },
      { label: 'Known limitations', to: '/docs/known-limitations' },
      { label: 'FAQ', to: '/docs/faq' },
    ],
  },
  {
    title: 'Project',
    links: [
      { label: 'GitHub', to: REPO_URL },
      { label: 'Releases', to: RELEASES_URL },
      { label: 'Report an issue', to: `${REPO_URL}/issues` },
    ],
  },
];

export function SiteFooter() {
  return (
    <footer className="border-t border-line bg-surface-2">
      <div className="mx-auto grid max-w-6xl gap-10 px-4 py-12 sm:px-6 md:grid-cols-[1.4fr_1fr_1fr_1fr]">
        <div>
          <div className="flex items-center gap-2 text-fg">
            <LogoMark />
            <span className="text-[17px] font-semibold tracking-tight">
              <span className="text-accent-text">p</span>Panel
            </span>
          </div>
          <p className="mt-3 max-w-xs text-sm text-fg-muted">
            A self-hosted control panel for your own Linux servers. Your fleet, your data, your
            audit log.
          </p>
          <p className="mt-4 font-mono text-xs text-fg-subtle">v{VERSION}</p>
        </div>
        {columns.map((col) => (
          <nav key={col.title} aria-label={col.title}>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-fg-subtle">
              {col.title}
            </h2>
            <ul className="mt-3 space-y-2 text-sm">
              {col.links.map((l) => (
                <li key={l.to}>
                  {l.to.startsWith('/') ? (
                    <Link to={l.to} className="text-fg-muted hover:text-fg">
                      {l.label}
                    </Link>
                  ) : (
                    <a href={l.to} className="text-fg-muted hover:text-fg">
                      {l.label}
                    </a>
                  )}
                </li>
              ))}
            </ul>
          </nav>
        ))}
      </div>
    </footer>
  );
}
