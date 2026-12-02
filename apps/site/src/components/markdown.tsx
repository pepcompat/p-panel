import {
  Children,
  isValidElement,
  type ComponentPropsWithoutRef,
  type ReactElement,
  type ReactNode,
} from 'react';
import ReactMarkdown, { type Components } from 'react-markdown';
import { Link } from 'react-router';
import rehypeSlug from 'rehype-slug';
import remarkGfm from 'remark-gfm';
import { rehypeCallouts, type CalloutKind } from '../lib/rehype-callouts';
import { CopyButton } from './copy-button';
import { InfoIcon, TipIcon, WarningIcon } from './icons';

const LANGUAGE_LABELS: Record<string, string> = {
  bash: 'bash',
  sh: 'shell',
  shell: 'shell',
  console: 'console',
  json: 'json',
  yaml: 'yaml',
  yml: 'yaml',
  text: 'text',
  txt: 'text',
  http: 'http',
  nginx: 'nginx',
  ini: 'ini',
  toml: 'toml',
  ts: 'typescript',
  typescript: 'typescript',
  js: 'javascript',
  javascript: 'javascript',
  sql: 'sql',
  dockerfile: 'dockerfile',
  diff: 'diff',
};

function nodeText(node: ReactNode): string {
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (Array.isArray(node)) return node.map(nodeText).join('');
  if (isValidElement<{ children?: ReactNode }>(node)) return nodeText(node.props.children);
  return '';
}

function CodeBlock({ children }: ComponentPropsWithoutRef<'pre'>) {
  const code = Children.toArray(children).find(isValidElement) as
    ReactElement<{ className?: string; children?: ReactNode }> | undefined;
  const lang = /language-([\w-]+)/.exec(code?.props.className ?? '')?.[1]?.toLowerCase();
  const text = nodeText(code?.props.children ?? children).replace(/\n$/, '');
  const label = lang ? (LANGUAGE_LABELS[lang] ?? lang) : 'text';
  return (
    <div className="not-prose group relative overflow-hidden rounded-lg border border-terminal-line bg-terminal text-terminal-fg">
      <div className="flex items-center justify-between border-b border-terminal-line px-3 py-1.5">
        <span className="font-mono text-[11px] uppercase tracking-wider text-terminal-dim">
          {label}
        </span>
        <CopyButton
          text={text}
          label="Copy code"
          showText
          className="border-terminal-line text-terminal-dim hover:border-terminal-dim hover:text-terminal-fg"
        />
      </div>
      <pre
        tabIndex={0}
        className="overflow-x-auto px-4 py-3 font-mono text-[13.5px] leading-relaxed"
      >
        <code>{text}</code>
      </pre>
    </div>
  );
}

const CALLOUT_STYLE: Record<
  CalloutKind,
  { label: string; className: string; tone: string; Icon: typeof InfoIcon }
> = {
  note: {
    label: 'Note',
    className: 'border-info/40 bg-info-bg text-fg',
    tone: 'text-info',
    Icon: InfoIcon,
  },
  warning: {
    label: 'Warning',
    className: 'border-warn/50 bg-warn-bg text-fg',
    tone: 'text-warn',
    Icon: WarningIcon,
  },
  tip: { label: 'Tip', className: 'border-ok/40 bg-ok-bg text-fg', tone: 'text-ok', Icon: TipIcon },
};

function Blockquote({
  children,
  ...rest
}: ComponentPropsWithoutRef<'blockquote'> & { 'data-callout'?: string }) {
  const kind = rest['data-callout'] as CalloutKind | undefined;
  const style = kind ? CALLOUT_STYLE[kind] : undefined;
  if (!style) return <blockquote>{children}</blockquote>;
  const { Icon } = style;
  return (
    <aside
      className={`callout flex gap-3 rounded-lg border px-4 py-3 ${style.className}`}
      aria-label={style.label}
    >
      <Icon size={18} className={`mt-1 shrink-0 ${style.tone}`} />
      <div className="min-w-0 flex-1">
        <strong className={`float-left mr-1.5 font-semibold ${style.tone}`}>{style.label}</strong>
        <div className="[&>*+*]:mt-2">{children}</div>
      </div>
    </aside>
  );
}

function Anchor({ href = '', children, ...rest }: ComponentPropsWithoutRef<'a'>) {
  if (href.startsWith('/') && !href.startsWith('//')) {
    return (
      <Link to={href} {...rest}>
        {children}
      </Link>
    );
  }
  if (href.startsWith('#')) {
    return (
      <a href={href} {...rest}>
        {children}
      </a>
    );
  }
  return (
    <a href={href} rel="noopener noreferrer" {...rest}>
      {children}
    </a>
  );
}

function heading(Tag: 'h2' | 'h3') {
  return function Heading({ id, children, ...rest }: ComponentPropsWithoutRef<'h2'>) {
    return (
      <Tag id={id} {...rest}>
        {children}
        {id ? (
          <a
            href={`#${id}`}
            className="heading-anchor"
            aria-label={`Link to section: ${nodeText(children)}`}
          >
            #
          </a>
        ) : null}
      </Tag>
    );
  };
}

function Table({ children, ...rest }: ComponentPropsWithoutRef<'table'>) {
  return (
    <div
      className="overflow-x-auto rounded-lg border border-line bg-surface"
      tabIndex={0}
      role="region"
      aria-label="Table"
    >
      <table {...rest}>{children}</table>
    </div>
  );
}

const H2 = heading('h2');
const H3 = heading('h3');

const components: Components = {
  pre: CodeBlock,
  a: ({ node: _node, ...props }) => <Anchor {...props} />,
  blockquote: ({ node: _node, ...props }) => <Blockquote {...props} />,
  h2: ({ node: _node, ...props }) => <H2 {...props} />,
  h3: ({ node: _node, ...props }) => <H3 {...props} />,
  table: ({ node: _node, ...props }) => <Table {...props} />,
  img: () => null,
};

export function Markdown({ source }: { source: string }) {
  return (
    <ReactMarkdown
      remarkPlugins={[remarkGfm]}
      rehypePlugins={[rehypeSlug, rehypeCallouts]}
      components={components}
      skipHtml
    >
      {source}
    </ReactMarkdown>
  );
}
