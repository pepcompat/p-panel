/**
 * Turns `> **Note** text` / `> **Warning** …` / `> **Tip** …` blockquotes into callouts: sets
 * `data-callout` on the blockquote and drops the bold label (plus a following `:`) from the text.
 * Works on the hast tree without extra dependencies.
 */

export const CALLOUT_KINDS = ['note', 'warning', 'tip'] as const;
export type CalloutKind = (typeof CALLOUT_KINDS)[number];

interface HNode {
  type: string;
  tagName?: string;
  value?: string;
  properties?: Record<string, unknown>;
  children?: HNode[];
}

function textOf(node: HNode): string {
  if (node.type === 'text') return node.value ?? '';
  return (node.children ?? []).map(textOf).join('');
}

function isBlank(node: HNode): boolean {
  return node.type === 'text' && (node.value ?? '').trim() === '';
}

export function calloutKind(label: string): CalloutKind | null {
  const k = label.trim().replace(/:$/, '').toLowerCase();
  return (CALLOUT_KINDS as readonly string[]).includes(k) ? (k as CalloutKind) : null;
}

function transform(node: HNode) {
  for (const child of node.children ?? []) transform(child);
  if (node.type !== 'element' || node.tagName !== 'blockquote') return;

  const para = (node.children ?? []).find((c) => !isBlank(c));
  if (!para || para.type !== 'element' || para.tagName !== 'p' || !para.children) return;
  const first = para.children[0];
  if (!first || first.type !== 'element' || first.tagName !== 'strong') return;
  const kind = calloutKind(textOf(first));
  if (!kind) return;

  para.children.shift();
  const next = para.children[0];
  if (next && next.type === 'text') {
    next.value = (next.value ?? '').replace(/^\s*:?\s*/, '');
    if (next.value === '') para.children.shift();
  }
  // a label on its own line leaves a leading <br>
  const after = para.children[0];
  if (after && after.type === 'element' && after.tagName === 'br') para.children.shift();
  if (para.children.length === 0) node.children = (node.children ?? []).filter((c) => c !== para);
  node.properties = { ...(node.properties ?? {}), dataCallout: kind };
}

export function rehypeCallouts() {
  return (tree: unknown) => transform(tree as HNode);
}
