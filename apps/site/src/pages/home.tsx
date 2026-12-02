import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { CopyButton } from '../components/copy-button';
import { ArrowRightIcon, GithubIcon, ShieldIcon, WarningIcon } from '../components/icons';
import { SiteFooter } from '../components/site-footer';
import { SiteHeader, VersionBadge } from '../components/site-header';
import { INSTALL_COMMAND, REPO_URL, VERSION } from '../config';
import { usePageMeta } from '../lib/page-meta';

export function HomePage() {
  usePageMeta(null);
  return (
    <>
      <SiteHeader />
      <main id="main" tabIndex={-1} className="outline-none">
        <Hero />
        <HowItWorks />
        <Features />
        <SafeByDefault />
        <Status />
      </main>
      <SiteFooter />
    </>
  );
}

/* ------------------------------------------------------------------ hero */

function Hero() {
  return (
    <section aria-labelledby="hero-title" className="relative overflow-hidden border-b border-line">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-60 [background-image:linear-gradient(var(--line-soft)_1px,transparent_1px),linear-gradient(90deg,var(--line-soft)_1px,transparent_1px)] [background-size:32px_32px] [mask-image:radial-gradient(ellipse_at_top_left,black_10%,transparent_65%)]"
      />
      <div className="relative mx-auto grid max-w-6xl gap-12 px-4 pb-16 pt-14 sm:px-6 sm:pt-20 lg:grid-cols-[1.05fr_1fr] lg:items-center lg:gap-14 lg:pb-24">
        <div className="min-w-0">
          <VersionBadge className="inline-flex md:hidden" />
          <p className="mt-5 font-mono text-xs font-medium uppercase tracking-[0.18em] text-accent-text md:mt-0">
            Self-hosted · your servers · your data
          </p>
          <h1
            id="hero-title"
            className="mt-4 text-[2.1rem] font-semibold leading-[1.1] tracking-[-0.025em] text-fg sm:text-5xl lg:text-[3.35rem]"
          >
            Run your own Linux fleet from one panel — with approvals and audit built in.
          </h1>
          <p className="mt-5 max-w-xl text-lg leading-relaxed text-fg-muted">
            pPanel manages servers, Nginx, deploys, logs and backups across the machines you already
            own. Agents dial out, nothing listens on your hosts, and risky changes wait for a second
            pair of eyes.
          </p>
          <div className="mt-8 flex flex-wrap items-center gap-3">
            <Link
              to="/docs/install-center"
              className="inline-flex h-11 items-center gap-2 rounded-lg bg-accent-strong px-5 text-[15px] font-medium text-on-accent shadow-sm transition-colors hover:bg-accent-text hover:text-on-accent"
            >
              Install in one line
              <ArrowRightIcon size={16} />
            </Link>
            <Link
              to="/docs/introduction"
              className="inline-flex h-11 items-center rounded-lg border border-line-strong bg-surface px-5 text-[15px] font-medium text-fg transition-colors hover:border-fg-subtle hover:text-fg"
            >
              Read the docs
            </Link>
          </div>
        </div>
        <ConsolePreview />
      </div>
      <div className="relative mx-auto max-w-6xl px-4 pb-16 sm:px-6 lg:pb-20">
        <InstallBlock />
      </div>
    </section>
  );
}

function InstallBlock() {
  const [download, ...rest] = INSTALL_COMMAND.split(' && ');
  return (
    <div>
      <div className="overflow-hidden rounded-xl border border-terminal-line bg-terminal text-terminal-fg shadow-[0_20px_50px_-30px_rgba(0,0,0,0.6)]">
        <div className="flex items-center gap-3 border-b border-terminal-line px-4 py-2.5">
          <span className="flex gap-1.5" aria-hidden="true">
            <span className="size-2.5 rounded-full bg-[#3a3b3f]" />
            <span className="size-2.5 rounded-full bg-[#3a3b3f]" />
            <span className="size-2.5 rounded-full bg-[#3a3b3f]" />
          </span>
          <span className="truncate font-mono text-xs text-terminal-dim">
            on a fresh Ubuntu or Debian host
          </span>
          <CopyButton
            text={INSTALL_COMMAND}
            label="Copy install command"
            showText
            className="ml-auto border-terminal-line text-terminal-dim hover:border-terminal-dim hover:text-terminal-fg"
          />
        </div>
        <pre
          tabIndex={0}
          aria-label="Install command"
          className="overflow-x-auto px-4 py-4 font-mono text-[13px] leading-7 sm:px-5 sm:text-sm"
        >
          <code>
            <span className="select-none text-terminal-dim">$ </span>
            {download} &&{'\n'}
            <span className="select-none text-terminal-dim">{'  '}</span>
            {rest.join(' && ')}
          </code>
        </pre>
      </div>
      <p className="mt-3 text-sm text-fg-muted">
        Brings up the Center with Docker Compose and prints a one-time setup link.{' '}
        <Link to="/docs/install-options" className="font-medium">
          All installer options
        </Link>{' '}
        ·{' '}
        <Link to="/docs/requirements" className="font-medium">
          Requirements
        </Link>
      </p>
    </div>
  );
}

/** A static, product-styled illustration (not a screenshot): an approval waiting on a second person. */
function ConsolePreview() {
  return (
    <figure className="min-w-0">
      <div
        role="img"
        aria-label="Illustration of the pPanel console: an Nginx change on a production server waiting for a second person to approve it, next to a fleet list of three online servers."
        className="overflow-hidden rounded-xl border border-line bg-surface shadow-[0_30px_60px_-35px_rgba(23,24,26,0.45)]"
      >
        <div className="flex">
          <div aria-hidden="true" className="hidden w-36 shrink-0 bg-sidebar px-3 py-4 sm:block">
            <div className="mb-4 flex items-center gap-1.5 text-[13px] font-semibold text-sidebar-fg-strong">
              <span className="size-3 rounded-sm bg-accent" /> pPanel
            </div>
            {[
              'Overview',
              'Servers',
              'Applications',
              'Approvals',
              'Logs',
              'Backups',
              'Firewall',
            ].map((item) => (
              <div
                key={item}
                className={`mb-0.5 rounded-md px-2 py-1.5 text-[12px] ${item === 'Approvals' ? 'bg-sidebar-active text-sidebar-fg-strong' : 'text-sidebar-muted'}`}
              >
                {item}
                {item === 'Approvals' ? (
                  <span className="float-right rounded bg-accent px-1 font-mono text-[10px] text-white">
                    1
                  </span>
                ) : null}
              </div>
            ))}
          </div>
          <div aria-hidden="true" className="min-w-0 flex-1 p-4 sm:p-5">
            <div className="flex items-center justify-between gap-2">
              <div className="text-[13px] font-semibold text-fg">Approval request</div>
              <span className="rounded bg-crit px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-white">
                prod
              </span>
            </div>
            <div className="mt-3 rounded-lg border border-line bg-surface-2 p-3">
              <div className="text-[12.5px] font-medium text-fg">
                Nginx change · shop.example.com
              </div>
              <div className="mt-0.5 text-[11.5px] text-fg-muted">
                requested by <span className="font-mono">deploy-assistant</span> via MCP
              </div>
              <div className="mt-2.5 overflow-hidden rounded-md border border-line-soft bg-surface font-mono text-[11px] leading-5">
                <div className="truncate bg-crit-bg px-2 text-crit">
                  - proxy_pass http://10.0.1.12:3000;
                </div>
                <div className="truncate bg-ok-bg px-2 text-ok">
                  + proxy_pass http://10.0.1.14:3000;
                </div>
              </div>
              <ul className="mt-2.5 space-y-1 text-[11.5px] text-fg-muted">
                <li className="flex items-center gap-1.5">
                  <span className="text-ok">✓</span> nginx -t passed on web-02
                </li>
                <li className="flex items-center gap-1.5">
                  <span className="text-ok">✓</span> snapshot taken, revert ready
                </li>
                <li className="flex items-center gap-1.5">
                  <span className="text-warn">●</span> needs a second person + 2FA
                </li>
              </ul>
              <div className="mt-3 flex gap-2">
                <span className="rounded-md bg-accent-strong px-2.5 py-1 text-[11.5px] font-medium text-white">
                  Approve with 2FA
                </span>
                <span className="rounded-md border border-line-strong px-2.5 py-1 text-[11.5px] text-fg-muted">
                  Reject
                </span>
              </div>
            </div>
            <div className="mt-4 text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
              Fleet
            </div>
            <div className="mt-1.5 divide-y divide-line-soft rounded-lg border border-line">
              {[
                ['web-01', 'Ubuntu 24.04', 'online'],
                ['web-02', 'Ubuntu 24.04', 'online'],
                ['db-01', 'Debian 12', 'online'],
              ].map(([name, os, state]) => (
                <div key={name} className="flex items-center gap-2 px-3 py-1.5 text-[11.5px]">
                  <span className="size-1.5 rounded-full bg-ok" />
                  <span className="font-mono text-fg">{name}</span>
                  <span className="text-fg-subtle">{os}</span>
                  <span className="ml-auto text-ok">{state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
      <figcaption className="mt-3 text-center text-xs text-fg-subtle">
        Illustration of the console. An AI-proposed change waits for a human.
      </figcaption>
    </figure>
  );
}

/* --------------------------------------------------------- how it works */

function SectionHeader({
  id,
  eyebrow,
  title,
  children,
}: {
  id: string;
  eyebrow: string;
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="max-w-2xl">
      <p className="font-mono text-xs font-medium uppercase tracking-[0.18em] text-accent-text">
        {eyebrow}
      </p>
      <h2
        id={id}
        className="mt-3 text-3xl font-semibold tracking-[-0.02em] text-fg sm:text-[2.1rem]"
      >
        {title}
      </h2>
      {children ? <p className="mt-4 text-lg leading-relaxed text-fg-muted">{children}</p> : null}
    </div>
  );
}

function HowItWorks() {
  return (
    <section aria-labelledby="how-title" className="border-b border-line">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
        <SectionHeader
          id="how-title"
          eyebrow="How it works"
          title="One Center. An agent on every server."
        >
          The Center is where you and your tools work. Agents run next to your workloads and only
          ever dial out to it.
        </SectionHeader>
        <ArchitectureDiagram />
        <div className="mt-12 grid gap-8 md:grid-cols-3">
          <Fact title="Outbound only">
            Agents connect to the Center over mutual TLS on ports 443 and 4443. They open no
            listening port, so there is nothing new to expose on your servers.
          </Fact>
          <Fact title="Typed jobs, no generic shell">
            Every action is an allowlisted job with an expiry, a lease and an idempotency key. The
            Center cannot ask an agent to run arbitrary commands.
          </Fact>
          <Fact title="The Center can go down">
            Nginx, containers and databases keep running if the Center is offline. Agents reconnect
            when it comes back.
          </Fact>
        </div>
      </div>
    </section>
  );
}

function Fact({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="border-l-2 border-accent pl-4">
      <h3 className="font-semibold text-fg">{title}</h3>
      <p className="mt-1.5 text-[15px] leading-relaxed text-fg-muted">{children}</p>
    </div>
  );
}

const SERVERS = [
  { name: 'web-01', workloads: ['nginx', 'shop', 'api'] },
  { name: 'web-02', workloads: ['nginx', 'shop'] },
  { name: 'db-01', workloads: ['postgres', 'backups'] },
];

function ArchitectureDiagram() {
  return (
    <figure className="mt-12" aria-labelledby="arch-caption">
      <p className="mb-3 text-xs font-semibold uppercase tracking-wider text-fg-subtle">
        Your servers → your Center
      </p>
      <div className="grid gap-0 rounded-2xl border border-line bg-surface p-4 sm:p-8 lg:grid-cols-[1fr_180px_1.1fr] lg:items-center">
        {/* servers */}
        <ul className="grid gap-3" aria-label="Servers">
          {SERVERS.map((s) => (
            <li key={s.name} className="rounded-lg border border-line bg-surface-2 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-sm font-medium text-fg">{s.name}</span>
                <span className="rounded border border-line bg-surface px-1.5 py-px font-mono text-[11px] text-fg-muted">
                  ppanel-agent
                </span>
                <span className="ml-auto inline-flex items-center gap-1 text-[11.5px] text-fg-muted">
                  <span aria-hidden="true">⊘</span> no listening port
                </span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {s.workloads.map((w) => (
                  <span
                    key={w}
                    className="rounded bg-chip px-1.5 py-0.5 font-mono text-[11px] text-fg-muted"
                  >
                    {w}
                  </span>
                ))}
              </div>
            </li>
          ))}
        </ul>

        {/* link: desktop, three lines converging on the Center */}
        <div className="relative hidden self-stretch lg:block" aria-hidden="true">
          <svg
            viewBox="0 0 180 300"
            preserveAspectRatio="none"
            className="absolute inset-0 h-full w-full overflow-visible"
          >
            {[
              'M0 50 C 90 50, 90 150, 172 150',
              'M0 150 L 172 150',
              'M0 250 C 90 250, 90 150, 172 150',
            ].map((d) => (
              <path
                key={d}
                d={d}
                fill="none"
                stroke="var(--accent)"
                strokeWidth="1.6"
                strokeDasharray="5 4"
                vectorEffect="non-scaling-stroke"
                className="diagram-flow"
              />
            ))}
          </svg>
          <span className="absolute right-0 top-1/2 size-0 -translate-y-1/2 border-y-[6px] border-l-[9px] border-y-transparent border-l-accent" />
          <span className="absolute left-1/2 top-1/2 mt-4 -translate-x-1/2 whitespace-nowrap rounded-md bg-accent-soft px-2 py-1 text-center font-mono text-[11px] leading-snug text-accent-text">
            outbound mTLS
            <br />
            :443 · :4443
          </span>
        </div>

        {/* link: mobile, one arrow down */}
        <div className="flex flex-col items-center py-4 lg:hidden" aria-hidden="true">
          <span className="h-8 border-l-2 border-dashed border-accent" />
          <span className="size-0 border-x-[6px] border-t-[9px] border-x-transparent border-t-accent" />
          <span className="mt-2 rounded-md bg-accent-soft px-2 py-1 font-mono text-[11px] text-accent-text">
            outbound mTLS · :443 · :4443
          </span>
        </div>

        {/* center */}
        <div className="rounded-xl bg-sidebar p-5 text-sidebar-fg ring-1 ring-sidebar-line">
          <div className="flex items-center justify-between gap-2">
            <p className="text-sm font-semibold text-sidebar-fg-strong">pPanel Center</p>
            <span className="rounded border border-sidebar-line px-1.5 py-px font-mono text-[11px] text-sidebar-muted">
              docker compose
            </span>
          </div>
          <ul className="mt-4 grid gap-2 sm:grid-cols-2">
            {[
              ['Web UI', 'the console'],
              ['REST API', '/api/v1'],
              ['MCP server', 'optional, for AI clients'],
              ['PostgreSQL', 'state, secrets, audit'],
            ].map(([name, sub]) => (
              <li key={name} className="rounded-lg bg-sidebar-active px-3 py-2">
                <span className="block text-[13px] font-medium text-sidebar-fg-strong">{name}</span>
                <span className="block font-mono text-[11px] text-sidebar-muted">{sub}</span>
              </li>
            ))}
          </ul>
          <p className="mt-4 text-[12.5px] leading-relaxed text-sidebar-muted">
            You sign in with 2FA. AI clients connect over MCP with OAuth and act with your
            permissions, never more.
          </p>
        </div>
      </div>
      <figcaption id="arch-caption" className="mt-3 text-sm text-fg-subtle">
        Agents on each server open outbound mTLS connections to the Center. The Center never
        connects in. <Link to="/docs/network-and-ports">Network and ports</Link>
      </figcaption>
    </figure>
  );
}

/* -------------------------------------------------------------- features */

interface Feature {
  tag: string;
  title: string;
  body: string;
  to: string;
  extra?: { label: string; to: string };
}

const FEATURES: Feature[] = [
  {
    tag: 'fleet',
    title: 'Fleet and enrollment',
    body: 'Enroll a server with one command and a short-lived token. Inventory, groups, health and agent versions in one list.',
    to: '/docs/enroll-servers',
  },
  {
    tag: 'nginx',
    title: 'Legacy Nginx import',
    body: 'Scan the Nginx you already run, read-only. See sites, upstreams and certificates, and adopt them without a rewrite.',
    to: '/docs/nginx-import',
  },
  {
    tag: 'nginx',
    title: 'Safe Nginx changes',
    body: 'Targeted changes, never regenerated configs. Snapshot, nginx -t, post-checks, and an automatic revert if anything fails.',
    to: '/docs/nginx-changes',
  },
  {
    tag: 'deploy',
    title: 'Deploy apps',
    body: 'Ship container images and Compose apps with a preflight, health checks and history. Auto-deploy from signed webhooks.',
    to: '/docs/deploy-apps',
  },
  {
    tag: 'observe',
    title: 'Logs, metrics and alerts',
    body: 'Search logs across the fleet, watch host and app metrics, and route alerts to the channels you use.',
    to: '/docs/logs',
    extra: { label: 'Monitoring and alerts', to: '/docs/monitoring-alerts' },
  },
  {
    tag: 'backup',
    title: 'Backups and restore',
    body: 'Scheduled, encrypted backups of files and databases, with restores you can run and verify from the console.',
    to: '/docs/backups',
  },
  {
    tag: 'network',
    title: 'Private networking and Gateway',
    body: 'Map private networks between servers and route domains directly or through the pPanel Gateway.',
    to: '/docs/network-gateway',
  },
  {
    tag: 'ssh',
    title: 'Browser SSH',
    body: 'Open a terminal on any server from the browser, through the Center, with short-lived grants and an audit trail.',
    to: '/docs/ssh-terminal',
  },
  {
    tag: 'firewall',
    title: 'Firewall policies',
    body: 'Fleet-wide firewall policies with canary rollouts. Changes that would cut your SSH or Center path are refused.',
    to: '/docs/firewall',
  },
  {
    tag: 'plugins',
    title: 'Plugins and managed PostgreSQL',
    body: 'Install runtimes and services from verified built-in adapters, including managed PostgreSQL databases.',
    to: '/docs/plugins-databases',
  },
  {
    tag: 'ai',
    title: 'AI agents over MCP',
    body: 'Let Claude Code or another MCP client read your fleet and propose changes. Anything risky waits for a human to approve.',
    to: '/docs/ai-mcp',
  },
];

function Features() {
  return (
    <section aria-labelledby="features-title" className="border-b border-line">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
        <SectionHeader
          id="features-title"
          eyebrow="What it does"
          title="Everything a small ops team reaches for."
        >
          The everyday jobs of running servers, in one place, with the same rules for people and for
          automation.
        </SectionHeader>
        <ul className="mt-12 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map((f) => (
            <li
              key={f.title}
              className="group relative flex flex-col rounded-xl border border-line bg-surface p-5 transition-[border-color,box-shadow] hover:border-line-strong hover:shadow-[0_12px_30px_-20px_rgba(23,24,26,0.35)] focus-within:border-accent"
            >
              <span className="font-mono text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
                {f.tag}
              </span>
              <h3 className="mt-2 font-semibold text-fg">
                <Link
                  to={f.to}
                  className="text-fg after:absolute after:inset-0 after:rounded-xl hover:text-fg focus-visible:outline-none"
                >
                  {f.title}
                </Link>
              </h3>
              <p className="mt-1.5 flex-1 text-[15px] leading-relaxed text-fg-muted">{f.body}</p>
              <span
                className="mt-4 inline-flex items-center gap-1 text-sm font-medium text-link"
                aria-hidden="true"
              >
                Read more{' '}
                <ArrowRightIcon
                  size={14}
                  className="transition-transform group-hover:translate-x-0.5"
                />
              </span>
              {f.extra ? (
                <Link to={f.extra.to} className="relative z-10 mt-1 w-fit text-sm font-medium">
                  {f.extra.label}
                </Link>
              ) : null}
            </li>
          ))}
          <li className="flex flex-col justify-center rounded-xl border border-dashed border-line-strong p-5">
            <p className="font-semibold text-fg">Everything is in the API</p>
            <p className="mt-1.5 text-[15px] leading-relaxed text-fg-muted">
              The console is built on the same versioned REST API you can script against.
            </p>
            <Link to="/docs/api" className="mt-4 w-fit text-sm font-medium">
              API reference
            </Link>
          </li>
        </ul>
      </div>
    </section>
  );
}

/* -------------------------------------------------------- safe by default */

const SAFETY = [
  {
    title: '2FA step-up for production',
    body: 'Sensitive actions on production servers ask for a fresh second factor, even inside a signed-in session.',
  },
  {
    title: 'Second-person approvals',
    body: 'High-risk production changes need another person to approve. That includes changes proposed by AI clients.',
  },
  {
    title: 'An audit log for everything',
    body: 'Who did what, where, and who approved it. People, API tokens and MCP clients are all recorded the same way.',
  },
  {
    title: 'Secrets encrypted at rest',
    body: 'Application, webhook and channel secrets are stored with AES-256-GCM under a master key you hold.',
  },
  {
    title: 'Redaction before display',
    body: 'Secrets and tokens are redacted from logs and from anything returned to an AI client.',
  },
  {
    title: 'Firewall lockout validator',
    body: 'A rollout that would cut the SSH or Center path is rejected. A host watchdog reverts one that still loses the agent.',
  },
];

function SafeByDefault() {
  return (
    <section aria-labelledby="safe-title" className="bg-sidebar text-sidebar-fg">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
        <div className="max-w-2xl">
          <p className="font-mono text-xs font-medium uppercase tracking-[0.18em] text-[oklch(0.78_0.1_255)]">
            Safe by default
          </p>
          <h2
            id="safe-title"
            className="mt-3 text-3xl font-semibold tracking-[-0.02em] text-sidebar-fg-strong sm:text-[2.1rem]"
          >
            Guardrails you do not have to remember to switch on.
          </h2>
          <p className="mt-4 text-lg leading-relaxed text-sidebar-muted">
            pPanel assumes mistakes happen and that automation will be wrong sometimes. The safe
            path is the default path.
          </p>
        </div>
        <ul className="mt-12 grid gap-px overflow-hidden rounded-xl bg-sidebar-line sm:grid-cols-2 lg:grid-cols-3">
          {SAFETY.map((s) => (
            <li key={s.title} className="bg-sidebar p-6">
              <ShieldIcon size={18} className="text-[oklch(0.78_0.1_255)]" />
              <h3 className="mt-3 font-semibold text-sidebar-fg-strong">{s.title}</h3>
              <p className="mt-1.5 text-[15px] leading-relaxed text-sidebar-muted">{s.body}</p>
            </li>
          ))}
        </ul>
        <Link
          to="/docs/security"
          className="mt-8 inline-flex items-center gap-1.5 text-[15px] font-medium text-[oklch(0.8_0.1_255)] hover:text-white"
        >
          How pPanel is secured <ArrowRightIcon size={15} />
        </Link>
      </div>
    </section>
  );
}

/* ---------------------------------------------------------------- status */

function Status() {
  return (
    <section aria-labelledby="status-title" className="border-b border-line">
      <div className="mx-auto max-w-6xl px-4 py-14 sm:px-6">
        <div className="flex flex-col gap-5 rounded-xl border border-warn/40 bg-warn-bg p-5 sm:p-6 md:flex-row md:items-center">
          <WarningIcon size={22} className="shrink-0 text-warn" />
          <div className="min-w-0 flex-1">
            <h2 id="status-title" className="font-semibold text-fg">
              Honest status: {VERSION} is a release candidate
            </h2>
            <p className="mt-1 text-[15px] leading-relaxed text-fg-2">
              It has been tested end to end in a lab, not yet on long-running production fleets. The
              Center, MCP server and Gateway run as single instances, with no high availability yet.
              Read the limits before you rely on it.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap gap-3">
            <Link
              to="/docs/known-limitations"
              className="inline-flex h-10 items-center rounded-lg bg-fg px-4 text-sm font-medium text-bg hover:bg-fg-2 hover:text-bg"
            >
              Known limitations
            </Link>
            <a
              href={REPO_URL}
              className="inline-flex h-10 items-center gap-2 rounded-lg border border-line-strong bg-surface px-4 text-sm font-medium text-fg hover:text-fg"
            >
              <GithubIcon size={15} /> Source
            </a>
          </div>
        </div>
      </div>
    </section>
  );
}
