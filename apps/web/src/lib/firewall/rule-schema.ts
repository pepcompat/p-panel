/**
 * Rule editor model ↔ the structured rule schema (P11 contract §1). The editor never has a free-text
 * rule field: it edits a typed draft and `draftToRule` emits only schema keys, or field errors.
 * The schema checks themselves are the shared-contracts ones (see ./shared).
 */
import type { MessageKey } from '@/i18n/en';
import type {
  FirewallAddress,
  FirewallAddressKind,
  FirewallRule,
  FirewallDirection,
  FirewallAction,
  FirewallProtocol,
} from '@/lib/api/p11-types';
import {
  firewallRuleSchema,
  isCidrOrIp,
  isPortSpec,
  RULE_COMMENT_RE,
  RULE_ID_RE,
  RULE_IFACE_RE,
} from './shared';

export interface AddressDraft {
  kind: FirewallAddressKind;
  /** cidr value / server id / group id; ignored for any + center */
  value: string;
}

export interface RuleDraft {
  id: string;
  direction: FirewallDirection;
  action: FirewallAction;
  protocol: FirewallProtocol;
  ports: string;
  addresses: AddressDraft[];
  interface: string;
  comment: string;
}

export type RuleField = 'id' | 'ports' | 'addresses' | 'interface' | 'comment';
export type RuleErrors = Partial<Record<RuleField, MessageKey>>;

export const emptyDraft = (id = ''): RuleDraft => ({
  id,
  direction: 'in',
  action: 'allow',
  protocol: 'tcp',
  ports: '',
  addresses: [{ kind: 'any', value: '' }],
  interface: '',
  comment: '',
});

export function ruleToDraft(r: FirewallRule): RuleDraft {
  const list = (r.direction === 'in' ? r.sources : r.destinations) ?? [{ kind: 'any' }];
  return {
    id: r.id,
    direction: r.direction,
    action: r.action,
    protocol: r.protocol,
    ports: r.ports ?? '',
    addresses: list.map((a) => ({
      kind: a.kind,
      value:
        a.kind === 'cidr'
          ? a.value
          : a.kind === 'server'
            ? a.serverId
            : a.kind === 'group'
              ? a.groupId
              : '',
    })),
    interface: r.interface ?? '',
    comment: r.comment ?? '',
  };
}

const portful = (p: FirewallProtocol) => p === 'tcp' || p === 'udp';

function toAddress(a: AddressDraft): FirewallAddress | null {
  const v = a.value.trim();
  switch (a.kind) {
    case 'any':
      return { kind: 'any' };
    case 'center':
      return { kind: 'center' };
    case 'cidr':
      return isCidrOrIp(v) ? { kind: 'cidr', value: v } : null;
    case 'server':
      return v ? { kind: 'server', serverId: v } : null;
    case 'group':
      return v ? { kind: 'group', groupId: v } : null;
  }
}

/**
 * Draft → schema rule. Returns either `{ rule }` (only schema keys, empty optionals omitted) or
 * `{ errors }` keyed by field with message keys. `taken` = ids already used in the version.
 */
export function draftToRule(
  d: RuleDraft,
  taken: readonly string[] = [],
  opts: { cloud?: boolean } = {},
): { rule: FirewallRule; errors?: undefined } | { rule?: undefined; errors: RuleErrors } {
  const errors: RuleErrors = {};
  const id = d.id.trim();
  if (!RULE_ID_RE.test(id)) errors.id = 'p11.rule.err.id';
  else if (taken.includes(id)) errors.id = 'p11.rule.err.idTaken';
  const ports = d.ports.replace(/\s+/g, '');
  if (portful(d.protocol)) {
    if (ports && !isPortSpec(ports)) errors.ports = 'p11.rule.err.ports';
  } else if (ports) errors.ports = 'p11.rule.err.portsProto';
  const addrs: FirewallAddress[] = [];
  if (!d.addresses.length) errors.addresses = 'p11.rule.err.addresses';
  for (const a of d.addresses) {
    const x = toAddress(a);
    if (!x) {
      errors.addresses = a.kind === 'cidr' ? 'p11.rule.err.cidr' : 'p11.rule.err.ref';
      break;
    }
    addrs.push(x);
  }
  if (addrs.some((a) => a.kind === 'any') && addrs.length > 1)
    errors.addresses = 'p11.rule.err.anyMixed';
  if (addrs.length > 20) errors.addresses = 'p11.rule.err.tooMany';
  const iface = d.interface.trim();
  if (iface && (opts.cloud || !RULE_IFACE_RE.test(iface)))
    errors.interface = opts.cloud ? 'p11.rule.err.ifaceCloud' : 'p11.rule.err.iface';
  const comment = d.comment.trim();
  if (comment.length > 64 || !RULE_COMMENT_RE.test(comment))
    errors.comment = 'p11.rule.err.comment';
  if (Object.keys(errors).length) return { errors };

  const rule: FirewallRule = {
    id,
    direction: d.direction,
    action: d.action,
    protocol: d.protocol,
  };
  if (portful(d.protocol) && ports) rule.ports = ports;
  if (d.direction === 'in') rule.sources = addrs;
  else rule.destinations = addrs;
  if (iface) rule.interface = iface;
  if (comment) rule.comment = comment;
  // final gate: the shared contract schema (strict keys, canonical CIDRs)
  const parsed = firewallRuleSchema.safeParse(rule);
  if (!parsed.success) {
    const field = String(parsed.error.issues[0]?.path[0] ?? 'id');
    const map: Record<string, RuleField> = {
      ports: 'ports',
      sources: 'addresses',
      destinations: 'addresses',
      interface: 'interface',
      comment: 'comment',
    };
    return { errors: { [map[field] ?? 'id']: 'p11.rule.err.schema' } };
  }
  return { rule: parsed.data };
}

/** Next free rule id like `rule-3`. */
export function nextRuleId(taken: readonly string[]): string {
  for (let i = taken.length + 1; ; i++) if (!taken.includes(`rule-${i}`)) return `rule-${i}`;
}

/** Short human text for an address list (rule tables). Labels resolve ids when known. */
export function addressText(
  list: readonly FirewallAddress[] | undefined,
  labels: { server?: (id: string) => string | null; group?: (id: string) => string | null } = {},
): string {
  if (!list || !list.length) return 'any';
  return list
    .map((a) =>
      a.kind === 'any'
        ? 'any'
        : a.kind === 'center'
          ? 'center'
          : a.kind === 'cidr'
            ? a.value
            : a.kind === 'server'
              ? `server:${labels.server?.(a.serverId) ?? a.serverId}`
              : `group:${labels.group?.(a.groupId) ?? a.groupId}`,
    )
    .join(', ');
}

export const ruleAddresses = (r: FirewallRule) =>
  r.direction === 'in' ? r.sources : r.destinations;
