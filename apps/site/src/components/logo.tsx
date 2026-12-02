import { Link } from 'react-router';

export function LogoMark({ size = 24 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" focusable="false">
      <rect width="32" height="32" rx="7" fill="var(--sidebar)" />
      <rect x="7" y="8" width="18" height="4" rx="1.5" fill="#f2f2f0" />
      <rect x="7" y="14" width="18" height="4" rx="1.5" fill="#8b8d92" />
      <rect x="7" y="20" width="11" height="4" rx="1.5" fill="#8b8d92" />
      <circle cx="22.5" cy="22" r="2.5" fill="var(--accent)" />
    </svg>
  );
}

export function Wordmark({ className = '' }: { className?: string }) {
  return (
    <Link to="/" className={`inline-flex items-center gap-2 text-fg hover:text-fg ${className}`}>
      <LogoMark />
      <span className="text-[17px] font-semibold tracking-tight">
        <span className="text-accent-text">p</span>Panel
      </span>
      <span className="sr-only">home</span>
    </Link>
  );
}
