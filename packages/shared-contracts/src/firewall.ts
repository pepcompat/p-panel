/**
 * P11 federated firewall policies and safe changes (docs/P11_FIREWALL_CONTRACT.md).
 *
 * Rules are a strict schema: no raw nft / ufw / iptables text is accepted anywhere. The agent renders
 * commands itself from these structures with fixed templates. The pure validator
 * (`evaluateFirewallPlan`) is shared by the API and the web so both show the same findings.
 *
 * Keep this module free of runtime imports from other contract modules (jobs.ts / agent.ts import it).
 */
import { z } from 'zod';
import type { Environment } from './server';

// ---------------------------------------------------------------- constants

export const FIREWALL_BACKEND_KINDS = ['nftables', 'ufw', 'do_cloud'] as const;
export type FirewallBackendKind = (typeof FIREWALL_BACKEND_KINDS)[number];
export const FIREWALL_HOST_BACKENDS = ['nftables', 'ufw'] as const;
export type FirewallHostBackend = (typeof FIREWALL_HOST_BACKENDS)[number];
export const FIREWALL_BACKEND_STATUSES = ['ok', 'unavailable', 'error'] as const;
export type FirewallBackendStatus = (typeof FIREWALL_BACKEND_STATUSES)[number];

export const FIREWALL_TARGET_KINDS = ['host', 'cloud'] as const;
export type FirewallTargetKind = (typeof FIREWALL_TARGET_KINDS)[number];

export const FIREWALL_SCOPE_TYPES = ['environment', 'group', 'server', 'cloud_firewall'] as const;
export type FirewallScopeType = (typeof FIREWALL_SCOPE_TYPES)[number];
/** Lower = higher precedence (§1: server > group > environment). A cloud firewall is a single target. */
export const FIREWALL_SCOPE_PRECEDENCE: Record<FirewallScopeType, number> = {
  server: 0,
  cloud_firewall: 0,
  group: 1,
  environment: 2,
};

export const FIREWALL_ROLLOUT_STATUSES = [
  'blocked',
  'awaiting_approval',
  'ready',
  'running',
  'paused',
  'partially_applied',
  'completed',
  'failed',
  'cancelled',
  'restoring',
  'restored',
] as const;
export type FirewallRolloutStatus = (typeof FIREWALL_ROLLOUT_STATUSES)[number];
export const FIREWALL_TARGET_STATUSES = [
  'pending',
  'applying',
  'verifying',
  'committed',
  'rolled_back',
  'failed',
  'skipped',
  'restoring',
  'restored',
] as const;
export type FirewallTargetStatus = (typeof FIREWALL_TARGET_STATUSES)[number];
export const FIREWALL_TARGET_STAGES = ['canary', 'batch'] as const;
export type FirewallTargetStage = (typeof FIREWALL_TARGET_STAGES)[number];

export const FIREWALL_MAX_RULES = 200;
export const FIREWALL_MAX_ADDRESSES_PER_RULE = 20;
/** After server/group/center expansion. */
export const FIREWALL_MAX_RESOLVED_ADDRESSES = 256;
export const FIREWALL_ROLLBACK_MIN_SEC = 30;
export const FIREWALL_ROLLBACK_MAX_SEC = 900;
export const FIREWALL_ROLLBACK_DEFAULT_SEC = 120;
export const FIREWALL_BATCH_DEFAULT = 5;
export const FIREWALL_BATCH_MAX = 20;
/** Verification must finish this long before the watchdog deadline. */
export const FIREWALL_CONFIRM_MARGIN_SEC = 15;
/** A target stuck in `verifying` this long after its deadline → failed OUTCOME_UNKNOWN. */
export const FIREWALL_OUTCOME_UNKNOWN_AFTER_SEC = 300;
export const FIREWALL_DB_PORTS = [5432, 3306, 6379, 27017, 9200] as const;
export const FIREWALL_WEB_PORTS = [80, 443] as const;

/** Error codes (Center HTTP errors + agent result codes) introduced by P11. */
export const FIREWALL_ERROR_CODES = [
  'MANAGEMENT_LOCKOUT',
  'CAPABILITY_UNSUPPORTED',
  'DRIFT_UNREVIEWED',
  'BACKEND_UNAVAILABLE',
  'ADDRESS_UNRESOLVED',
  'RISK_NOT_ACKNOWLEDGED',
  'PLAN_STALE',
  'SELF_APPROVAL_FORBIDDEN',
  'FIREWALL_DRIFT',
  'POST_PROBE_FAILED',
  'OUTCOME_UNKNOWN',
  'CLOUD_WRITE_DISABLED',
  'BACKEND_CHANGED',
] as const;
export type FirewallErrorCode = (typeof FIREWALL_ERROR_CODES)[number];

export const FIREWALL_FINDING_SEVERITIES = ['blocking', 'high', 'medium', 'low'] as const;
export type FirewallFindingSeverity = (typeof FIREWALL_FINDING_SEVERITIES)[number];
export const FIREWALL_FINDING_CODES = [
  'LOCKOUT_CENTER_PATH',
  'LOCKOUT_SSH',
  'CAPABILITY_UNSUPPORTED',
  'DRIFT_UNREVIEWED',
  'BACKEND_UNAVAILABLE',
  'ADDRESS_UNRESOLVED',
  'WEB_PORT_BLOCKED',
  'DB_PORT_PUBLIC',
  'DEFAULT_DENY_NO_ALLOW',
  'RULE_SHADOWED',
  'BROAD_SOURCE',
  'NO_CHANGE',
] as const;
export type FirewallFindingCode = (typeof FIREWALL_FINDING_CODES)[number];
export const FIREWALL_FINDING_SEVERITY: Record<FirewallFindingCode, FirewallFindingSeverity> = {
  LOCKOUT_CENTER_PATH: 'blocking',
  LOCKOUT_SSH: 'blocking',
  CAPABILITY_UNSUPPORTED: 'blocking',
  DRIFT_UNREVIEWED: 'blocking',
  BACKEND_UNAVAILABLE: 'blocking',
  ADDRESS_UNRESOLVED: 'blocking',
  WEB_PORT_BLOCKED: 'high',
  DB_PORT_PUBLIC: 'high',
  DEFAULT_DENY_NO_ALLOW: 'high',
  RULE_SHADOWED: 'medium',
  BROAD_SOURCE: 'medium',
  NO_CHANGE: 'low',
};
export type FirewallRisk = 'low' | 'medium' | 'high' | 'critical';

// ---------------------------------------------------------------- IP / CIDR helpers (pure)

interface ParsedIp {
  v: 4 | 6;
  addr: bigint;
}
export interface ParsedCidr {
  v: 4 | 6;
  addr: bigint;
  bits: number;
}

const V4_OCTET = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function parseIpv4(s: string): bigint | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!V4_OCTET.test(p)) return null;
    n = (n << 8n) | BigInt(Number(p));
  }
  return n;
}

function parseIpv6(s: string): bigint | null {
  if (s.length < 2 || s.length > 45 || !/^[0-9a-fA-F:.]+$/.test(s)) return null;
  const dbl = s.indexOf('::');
  if (dbl !== -1 && s.indexOf('::', dbl + 1) !== -1) return null;
  const parseGroups = (part: string): number[] | null => {
    if (part === '') return [];
    const out: number[] = [];
    const items = part.split(':');
    for (let i = 0; i < items.length; i++) {
      const it = items[i]!;
      if (it.includes('.')) {
        if (i !== items.length - 1) return null;
        const v4 = parseIpv4(it);
        if (v4 === null) return null;
        out.push(Number(v4 >> 16n), Number(v4 & 0xffffn));
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(it)) return null;
        out.push(parseInt(it, 16));
      }
    }
    return out;
  };
  let groups: number[];
  if (dbl === -1) {
    const g = parseGroups(s);
    if (!g || g.length !== 8) return null;
    groups = g;
  } else {
    const head = parseGroups(s.slice(0, dbl));
    const tailStr = s.slice(dbl + 2);
    const tail = parseGroups(tailStr);
    if (!head || !tail) return null;
    // a v4 tail is only valid as the last element (checked in parseGroups)
    if (head.length + tail.length > 7) return null;
    groups = [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail];
  }
  let n = 0n;
  for (const g of groups) n = (n << 16n) | BigInt(g);
  return n;
}

function parseIp(s: string): ParsedIp | null {
  const v4 = parseIpv4(s);
  if (v4 !== null) return { v: 4, addr: v4 };
  if (s.includes(':')) {
    const v6 = parseIpv6(s);
    if (v6 !== null) return { v: 6, addr: v6 };
  }
  return null;
}

/** Parse `IP` or `IP/prefix`. Host bits must be zero (`10.0.0.5/24` is rejected). */
export function parseCidr(s: string): ParsedCidr | null {
  if (typeof s !== 'string' || s.length === 0 || s.length > 49) return null;
  const slash = s.indexOf('/');
  const ipPart = slash === -1 ? s : s.slice(0, slash);
  const ip = parseIp(ipPart);
  if (!ip) return null;
  const width = ip.v === 4 ? 32 : 128;
  let bits = width;
  if (slash !== -1) {
    const pfx = s.slice(slash + 1);
    if (!/^(0|[1-9]\d{0,2})$/.test(pfx)) return null;
    bits = Number(pfx);
    if (bits > width) return null;
  }
  const hostMask = (1n << BigInt(width - bits)) - 1n;
  if ((ip.addr & hostMask) !== 0n) return null;
  return { v: ip.v, addr: ip.addr, bits };
}

function formatIpv6(n: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) groups.push(Number((n >> BigInt(i * 16)) & 0xffffn));
  // RFC 5952: compress the longest run (≥ 2) of zero groups, first one on ties
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestStart === -1) return hex.join(':');
  const head = hex.slice(0, bestStart).join(':');
  const tail = hex.slice(bestStart + bestLen).join(':');
  return `${head}::${tail}`;
}

/** Canonical text: IPv4 dotted / RFC 5952 IPv6, always with the prefix (`10.0.0.1/32`). */
export function formatCidr(c: ParsedCidr): string {
  if (c.v === 4) {
    const n = c.addr;
    const ip = [24n, 16n, 8n, 0n].map((s) => String(Number((n >> s) & 0xffn))).join('.');
    return `${ip}/${c.bits}`;
  }
  return `${formatIpv6(c.addr)}/${c.bits}`;
}

export function canonicalCidr(s: string): string | null {
  const c = parseCidr(s);
  return c ? formatCidr(c) : null;
}

/** true when `inner` lies entirely inside `outer`. */
export function cidrContains(outer: ParsedCidr, inner: ParsedCidr): boolean {
  if (outer.v !== inner.v || outer.bits > inner.bits) return false;
  const width = outer.v === 4 ? 32 : 128;
  const shift = BigInt(width - outer.bits);
  return outer.addr >> shift === inner.addr >> shift;
}

export function cidrOverlaps(a: ParsedCidr, b: ParsedCidr): boolean {
  return cidrContains(a, b) || cidrContains(b, a);
}

const ANY_V4: ParsedCidr = { v: 4, addr: 0n, bits: 0 };

// ---------------------------------------------------------------- ports

export const PORT_SPEC_RE = /^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?){0,9}$/;
export type PortRange = [number, number];

/** `'22' | '8000-8100' | '80,443'` (≤ 10 items, 1–65535, lo ≤ hi, no leading zeros). */
export function parsePortSpec(spec: string): PortRange[] | null {
  if (typeof spec !== 'string' || !PORT_SPEC_RE.test(spec)) return null;
  const out: PortRange[] = [];
  for (const item of spec.split(',')) {
    const [a, b] = item.split('-');
    const nums = [a!, b ?? a!].map((x) => (/^[1-9]\d{0,4}$/.test(x) ? Number(x) : NaN));
    const lo = nums[0]!;
    const hi = nums[1]!;
    if (!Number.isInteger(lo) || !Number.isInteger(hi)) return null;
    if (lo < 1 || hi > 65535 || lo > hi) return null;
    out.push([lo, hi]);
  }
  return out;
}

function portsContain(ranges: PortRange[], port: number): boolean {
  return ranges.some(([lo, hi]) => port >= lo && port <= hi);
}

/** every port of `inner` is in `outer` */
function portRangesSubset(inner: PortRange[], outer: PortRange[]): boolean {
  return inner.every(([lo, hi]) => {
    // walk the range through outer ranges (ranges are small in count)
    let cur = lo;
    while (cur <= hi) {
      const cover = outer.find(([a, b]) => cur >= a && cur <= b);
      if (!cover) return false;
      cur = cover[1] + 1;
    }
    return true;
  });
}

// ---------------------------------------------------------------- §1 schemas

export const FIREWALL_RULE_ID_RE = /^[a-z0-9-]{1,40}$/;
export const FIREWALL_INTERFACE_RE = /^[a-zA-Z0-9_.-]{1,15}$/;
export const FIREWALL_COMMENT_RE = /^[A-Za-z0-9 ._:-]*$/;

export const firewallCidrSchema = z
  .string()
  .max(49)
  .refine((s) => parseCidr(s) !== null, 'invalid IPv4/IPv6 address or CIDR (host bits must be 0)')
  .transform((s) => canonicalCidr(s)!);

const anyAddress = z.object({ kind: z.literal('any') }).strict();
const cidrAddress = z.object({ kind: z.literal('cidr'), value: firewallCidrSchema }).strict();
export const firewallAddressSchema = z.discriminatedUnion('kind', [
  anyAddress,
  cidrAddress,
  z.object({ kind: z.literal('server'), serverId: z.string().uuid() }).strict(),
  z.object({ kind: z.literal('group'), groupId: z.string().uuid() }).strict(),
  z.object({ kind: z.literal('center') }).strict(),
]);
export type FirewallAddress = z.infer<typeof firewallAddressSchema>;
/** Literal-only addresses (what the agent receives). */
export const resolvedFirewallAddressSchema = z.discriminatedUnion('kind', [
  anyAddress,
  cidrAddress,
]);
export type ResolvedFirewallAddress = z.infer<typeof resolvedFirewallAddressSchema>;

export const portSpecSchema = z
  .string()
  .max(64)
  .refine((s) => parsePortSpec(s) !== null, 'ports: "22", "8000-8100" or "80,443" (≤ 10 items)');

export const firewallDefaultsSchema = z
  .object({ inbound: z.enum(['accept', 'drop']), outbound: z.enum(['accept', 'drop']) })
  .strict();
export type FirewallDefaults = z.infer<typeof firewallDefaultsSchema>;
export const FIREWALL_DEFAULTS_ACCEPT: FirewallDefaults = { inbound: 'accept', outbound: 'accept' };

function ruleSchema<A extends z.ZodTypeAny>(address: A, maxAddresses: number) {
  return z
    .object({
      id: z.string().regex(FIREWALL_RULE_ID_RE),
      direction: z.enum(['in', 'out']),
      action: z.enum(['allow', 'deny']),
      protocol: z.enum(['tcp', 'udp', 'icmp', 'any']),
      ports: portSpecSchema.optional(),
      sources: z.array(address).min(1).max(maxAddresses).optional(),
      destinations: z.array(address).min(1).max(maxAddresses).optional(),
      interface: z
        .string()
        .regex(FIREWALL_INTERFACE_RE)
        .refine((s) => s !== '.' && s !== '..', 'invalid interface')
        .optional(),
      comment: z.string().max(64).regex(FIREWALL_COMMENT_RE).optional(),
    })
    .strict()
    .superRefine((r, ctx) => {
      if (r.ports !== undefined && r.protocol !== 'tcp' && r.protocol !== 'udp')
        ctx.addIssue({ code: 'custom', path: ['ports'], message: 'ports only for tcp/udp' });
      if (r.direction === 'in' && r.destinations !== undefined)
        ctx.addIssue({
          code: 'custom',
          path: ['destinations'],
          message: 'inbound rules use sources',
        });
      if (r.direction === 'out' && r.sources !== undefined)
        ctx.addIssue({
          code: 'custom',
          path: ['sources'],
          message: 'outbound rules use destinations',
        });
    });
}

export const firewallRuleSchema = ruleSchema(
  firewallAddressSchema,
  FIREWALL_MAX_ADDRESSES_PER_RULE,
);
export type FirewallRule = z.infer<typeof firewallRuleSchema>;
export const resolvedFirewallRuleSchema = ruleSchema(
  resolvedFirewallAddressSchema,
  FIREWALL_MAX_RESOLVED_ADDRESSES,
);
export type ResolvedFirewallRule = z.infer<typeof resolvedFirewallRuleSchema>;

const uniqueIds = (rules: Array<{ id: string }>) =>
  new Set(rules.map((r) => r.id)).size === rules.length;

export const firewallRulesSchema = z
  .array(firewallRuleSchema)
  .max(FIREWALL_MAX_RULES)
  .refine(uniqueIds, 'rule ids must be unique');

// ---------------------------------------------------------------- backends + capabilities

export interface FirewallCapabilities {
  ingress: boolean;
  egress: boolean;
  deny: boolean;
  ranges: boolean;
  ipv6: boolean;
  interfaces: boolean;
  /** non-accept default policies can be rendered */
  defaults: boolean;
  atomicApply: boolean;
  timedRollback: boolean;
  centerTimedRollback: boolean;
  /** allow-list backend: anything not allowed is dropped (DigitalOcean) */
  implicitDeny: boolean;
}

export const FIREWALL_BACKEND_CAPABILITIES: Record<FirewallBackendKind, FirewallCapabilities> = {
  nftables: {
    ingress: true,
    egress: true,
    deny: true,
    ranges: true,
    ipv6: true,
    interfaces: true,
    defaults: true,
    atomicApply: true,
    timedRollback: true,
    centerTimedRollback: false,
    implicitDeny: false,
  },
  ufw: {
    ingress: true,
    egress: true,
    deny: true,
    ranges: true,
    ipv6: true,
    interfaces: true,
    defaults: false,
    atomicApply: false,
    timedRollback: true,
    centerTimedRollback: false,
    implicitDeny: false,
  },
  do_cloud: {
    ingress: true,
    egress: true,
    deny: false,
    ranges: true,
    ipv6: true,
    interfaces: false,
    defaults: false,
    atomicApply: true,
    timedRollback: false,
    centerTimedRollback: true,
    implicitDeny: true,
  },
};

const shortVersion = z.string().max(64).nullish();
/** Agent facts / inspect `backends` (§2). Lenient: unknown keys stripped. */
export const firewallDetectionSchema = z
  .object({
    nftables: z
      .object({ available: z.boolean(), version: shortVersion })
      .strip()
      .nullish()
      .catch(null),
    ufw: z
      .object({ available: z.boolean(), active: z.boolean().default(false), version: shortVersion })
      .strip()
      .nullish()
      .catch(null),
    iptablesMode: z.enum(['nft', 'legacy']).nullish().catch(null),
  })
  .strip();
export type FirewallDetection = z.infer<typeof firewallDetectionSchema>;

/** §2: `ufw` if UFW is active, else `nftables` if available, else none. */
export function chooseHostBackend(
  d: FirewallDetection | null | undefined,
): FirewallHostBackend | null {
  if (!d) return null;
  if (d.ufw?.available && d.ufw.active) return 'ufw';
  if (d.nftables?.available) return 'nftables';
  return null;
}

// ---------------------------------------------------------------- effective rules (§1 precedence)

export interface FirewallPolicyLayer {
  policyId: string;
  policyName?: string | null;
  versionId: string;
  version: number;
  scopeType: FirewallScopeType;
  scopeId: string;
  priority: number;
  rules: FirewallRule[];
  defaults: FirewallDefaults;
}

export type FirewallRuleOrigin = 'baseline' | 'policy';

export interface EffectiveFirewallRule {
  /** unique within the effective set (equals the rule id unless two policies share an id) */
  key: string;
  origin: FirewallRuleOrigin;
  /** baseline rules are rendered by the agent and never sent as rules */
  baseline?: 'loopback' | 'established';
  policyId: string | null;
  policyName: string | null;
  version: number | null;
  scopeType: FirewallScopeType | null;
  rule: FirewallRule;
}

export interface EffectiveFirewallRuleset {
  rules: EffectiveFirewallRule[];
  defaults: FirewallDefaults;
  /** policy whose defaults apply (highest precedence), null when nothing is assigned */
  defaultsFrom: string | null;
  layers: Array<Omit<FirewallPolicyLayer, 'rules' | 'defaults'>>;
}

export const FIREWALL_BASELINE_RULES: EffectiveFirewallRule[] = (
  [
    ['baseline-lo-in', 'in', 'loopback'],
    ['baseline-lo-out', 'out', 'loopback'],
    ['baseline-established-in', 'in', 'established'],
    ['baseline-established-out', 'out', 'established'],
  ] as const
).map(([id, direction, baseline]) => ({
  key: id,
  origin: 'baseline' as const,
  baseline,
  policyId: null,
  policyName: null,
  version: null,
  scopeType: null,
  rule: {
    id,
    direction,
    action: 'allow' as const,
    protocol: 'any' as const,
    ...(baseline === 'loopback' ? { interface: 'lo' } : {}),
    comment: baseline === 'loopback' ? 'loopback' : 'ct state established,related',
  },
}));

/** Sort layers by §1 precedence: scope (server > group > environment), then priority, then name/id. */
export function sortPolicyLayers<T extends Omit<FirewallPolicyLayer, 'rules' | 'defaults'>>(
  layers: T[],
): T[] {
  return [...layers].sort(
    (a, b) =>
      FIREWALL_SCOPE_PRECEDENCE[a.scopeType] - FIREWALL_SCOPE_PRECEDENCE[b.scopeType] ||
      a.priority - b.priority ||
      (a.policyName ?? '').localeCompare(b.policyName ?? '') ||
      a.policyId.localeCompare(b.policyId),
  );
}

/**
 * Merge every policy reaching a target into one first-match ruleset: baseline (host backends), then
 * policies by precedence, then rule order. A policy reached through several scopes counts once, at its
 * highest-precedence scope. Defaults = those of the highest-precedence policy.
 */
export function mergeEffectiveRules(
  layers: FirewallPolicyLayer[],
  opts: { backend?: FirewallBackendKind | null } = {},
): EffectiveFirewallRuleset {
  const sorted = sortPolicyLayers(layers);
  const seen = new Set<string>();
  const unique = sorted.filter((l) =>
    seen.has(l.policyId) ? false : (seen.add(l.policyId), true),
  );
  const out: EffectiveFirewallRule[] =
    opts.backend === 'do_cloud' ? [] : FIREWALL_BASELINE_RULES.map((r) => ({ ...r }));
  const keys = new Set(out.map((r) => r.key));
  unique.forEach((l, idx) => {
    for (const rule of l.rules) {
      let key = rule.id;
      for (let n = idx + 1; keys.has(key); n++) key = `${rule.id.slice(0, 34)}-p${n}`;
      keys.add(key);
      out.push({
        key,
        origin: 'policy',
        policyId: l.policyId,
        policyName: l.policyName ?? null,
        version: l.version,
        scopeType: l.scopeType,
        rule,
      });
    }
  });
  return {
    rules: out,
    defaults: unique[0]?.defaults ?? { ...FIREWALL_DEFAULTS_ACCEPT },
    defaultsFrom: unique[0]?.policyId ?? null,
    layers: unique.map(({ rules: _r, defaults: _d, ...rest }) => rest),
  };
}

// ---------------------------------------------------------------- address resolution

export interface FirewallAddressBook {
  /** PPANEL_CENTER_SOURCE_CIDRS; null/[] = unknown */
  center?: string[] | null;
  /** serverId → known private + public IPv4s */
  servers?: Record<string, string[]>;
  /** groupId → member IPv4s */
  groups?: Record<string, string[]>;
}

export interface UnresolvedAddress {
  ruleId: string;
  address: FirewallAddress;
}

function resolveAddressList(
  list: FirewallAddress[] | undefined,
  book: FirewallAddressBook,
): { list: ResolvedFirewallAddress[] | undefined; unresolved: FirewallAddress[] } {
  if (list === undefined) return { list: undefined, unresolved: [] };
  const unresolved: FirewallAddress[] = [];
  const cidrs: string[] = [];
  let any = false;
  const pushAll = (vals: string[] | null | undefined, a: FirewallAddress) => {
    const ok = (vals ?? []).map((v) => canonicalCidr(v)).filter((v): v is string => v !== null);
    if (ok.length === 0) unresolved.push(a);
    cidrs.push(...ok);
  };
  for (const a of list) {
    switch (a.kind) {
      case 'any':
        any = true;
        break;
      case 'cidr':
        cidrs.push(a.value);
        break;
      case 'center':
        pushAll(book.center, a);
        break;
      case 'server':
        pushAll(book.servers?.[a.serverId], a);
        break;
      case 'group':
        pushAll(book.groups?.[a.groupId], a);
        break;
    }
  }
  if (any) return { list: [{ kind: 'any' }], unresolved };
  const uniq = [...new Set(cidrs)].slice(0, FIREWALL_MAX_RESOLVED_ADDRESSES);
  return { list: uniq.map((value) => ({ kind: 'cidr' as const, value })), unresolved };
}

/** Resolve server / group / center to literal CIDRs. A rule whose list resolves to nothing is dropped. */
export function resolveFirewallRule(
  rule: FirewallRule,
  book: FirewallAddressBook,
): { rule: ResolvedFirewallRule | null; unresolved: UnresolvedAddress[] } {
  const s = resolveAddressList(rule.sources, book);
  const d = resolveAddressList(rule.destinations, book);
  const unresolved = [...s.unresolved, ...d.unresolved].map((address) => ({
    ruleId: rule.id,
    address,
  }));
  const empty = (l: ResolvedFirewallAddress[] | undefined) => l !== undefined && l.length === 0;
  if (empty(s.list) || empty(d.list)) return { rule: null, unresolved };
  const { sources: _s, destinations: _d, ...rest } = rule;
  const out: ResolvedFirewallRule = { ...rest };
  if (s.list) out.sources = s.list;
  if (d.list) out.destinations = d.list;
  return { rule: out, unresolved };
}

export function resolveFirewallRules(
  rules: FirewallRule[],
  book: FirewallAddressBook,
): { rules: ResolvedFirewallRule[]; unresolved: UnresolvedAddress[] } {
  const out: ResolvedFirewallRule[] = [];
  const unresolved: UnresolvedAddress[] = [];
  for (const r of rules) {
    const x = resolveFirewallRule(r, book);
    unresolved.push(...x.unresolved);
    if (x.rule) out.push(x.rule);
  }
  return { rules: out, unresolved };
}

// ---------------------------------------------------------------- first-match simulation (§5)

export interface FirewallSimFlow {
  direction: 'in' | 'out';
  protocol: 'tcp' | 'udp' | 'icmp';
  port?: number;
  /** remote side: an IP / CIDR, or 'any' (= the whole IPv4 space) */
  peer: string;
  /** ingress/egress interface when known; null = unknown */
  interface?: string | null;
}

export interface FirewallSimResult {
  verdict: 'allow' | 'deny';
  /** effective key of the matching rule; null = decided by the defaults */
  matchedKey: string | null;
  matchedRuleId: string | null;
}

interface SimRule {
  key: string;
  rule: ResolvedFirewallRule;
}

function peerCidr(peer: string): ParsedCidr | null {
  if (peer === 'any') return ANY_V4;
  return parseCidr(peer);
}

function addrList(r: ResolvedFirewallRule): ResolvedFirewallAddress[] {
  return (r.direction === 'in' ? r.sources : r.destinations) ?? [{ kind: 'any' }];
}

/**
 * Does `rule` match `flow`? Conservative: an allow must match the whole flow (its peer CIDR is
 * entirely inside a rule address, the interface is known to be equal), while a deny matches as soon
 * as it could apply (overlapping peer, unknown interface).
 */
function ruleMatches(rule: ResolvedFirewallRule, flow: FirewallSimFlow, peer: ParsedCidr): boolean {
  if (rule.direction !== flow.direction) return false;
  if (rule.protocol !== 'any' && rule.protocol !== flow.protocol) return false;
  if (rule.ports !== undefined) {
    const ranges = parsePortSpec(rule.ports);
    if (!ranges || flow.port === undefined || !portsContain(ranges, flow.port)) return false;
  }
  const strict = rule.action === 'allow';
  if (rule.interface !== undefined) {
    if (flow.interface == null) {
      if (strict) return false;
    } else if (flow.interface !== rule.interface) return false;
  }
  return addrList(rule).some((a) => {
    if (a.kind === 'any') return true;
    const c = parseCidr(a.value);
    if (!c) return false;
    return strict ? cidrContains(c, peer) : cidrOverlaps(c, peer);
  });
}

function toSimRules(rules: Array<EffectiveFirewallRule | ResolvedFirewallRule>): SimRule[] {
  const out: SimRule[] = [];
  for (const r of rules) {
    if ('rule' in r) {
      // baseline rules (lo / established) never match a new, non-loopback flow
      if (r.origin === 'baseline') continue;
      out.push({ key: r.key, rule: r.rule as ResolvedFirewallRule });
    } else out.push({ key: r.id, rule: r });
  }
  return out;
}

/** First match wins; then the defaults (an implicit-deny backend drops everything not allowed). */
export function simulateFirewallFlow(
  rules: Array<EffectiveFirewallRule | ResolvedFirewallRule>,
  defaults: FirewallDefaults,
  flow: FirewallSimFlow,
): FirewallSimResult {
  const peer = peerCidr(flow.peer);
  const sim = toSimRules(rules);
  if (peer) {
    for (const { key, rule } of sim) {
      if (ruleMatches(rule, flow, peer))
        return { verdict: rule.action, matchedKey: key, matchedRuleId: rule.id };
    }
  }
  const d = flow.direction === 'in' ? defaults.inbound : defaults.outbound;
  return { verdict: d === 'accept' ? 'allow' : 'deny', matchedKey: null, matchedRuleId: null };
}

// ---------------------------------------------------------------- protected flows + evaluator

export const PROTECTED_FLOW_KINDS = ['center_gateway', 'ssh', 'web'] as const;
export type ProtectedFlowKind = (typeof PROTECTED_FLOW_KINDS)[number];

export interface ProtectedFlow {
  kind: ProtectedFlowKind;
  direction: 'in' | 'out';
  protocol: 'tcp';
  port: number;
  /** CIDRs / IPs of the remote side, or ['any'] when it is unknown or must be "anyone" */
  peers: string[];
  label: string;
}

export interface ProtectedFlowInputs {
  /** advertised Center gateway endpoints the server's connection policy allows */
  gatewayEndpoints?: Array<{ host: string; port: number; path?: string }>;
  /** PPANEL_CENTER_DEST_CIDRS (used instead of the endpoint host when set) */
  centerDestCidrs?: string[] | null;
  /** P10 SSH endpoints of the server */
  sshEndpoints?: Array<{ host: string; port: number; path?: string }>;
  /** PPANEL_CENTER_SOURCE_CIDRS; unset → SSH must be allowed from any */
  centerSourceCidrs?: string[] | null;
  /** the server has Nginx sites or applications */
  hasWeb?: boolean;
}

/** Build the protected management flows of one server (§5 table). */
export function buildProtectedFlows(i: ProtectedFlowInputs): ProtectedFlow[] {
  const flows: ProtectedFlow[] = [];
  const dest = (i.centerDestCidrs ?? []).filter((c) => parseCidr(c) !== null);
  for (const ep of i.gatewayEndpoints ?? []) {
    const hostIsIp = parseIp(ep.host) !== null;
    const peers = dest.length > 0 ? dest : hostIsIp ? [ep.host] : ['any'];
    flows.push({
      kind: 'center_gateway',
      direction: 'out',
      protocol: 'tcp',
      port: ep.port,
      peers,
      label: `agent → Center gateway ${ep.path ? `(${ep.path}) ` : ''}${ep.host}:${ep.port}`,
    });
  }
  const src = (i.centerSourceCidrs ?? []).filter((c) => parseCidr(c) !== null);
  for (const ep of i.sshEndpoints ?? []) {
    flows.push({
      kind: 'ssh',
      direction: 'in',
      protocol: 'tcp',
      port: ep.port,
      peers: src.length > 0 ? src : ['any'],
      label: `Center SSH gateway → ${ep.path ? `${ep.path} ` : ''}${ep.host}:${ep.port}`,
    });
  }
  if (i.hasWeb) {
    for (const port of FIREWALL_WEB_PORTS)
      flows.push({
        kind: 'web',
        direction: 'in',
        protocol: 'tcp',
        port,
        peers: ['any'],
        label: `web ${port}/tcp from any`,
      });
  }
  return flows;
}

export interface FirewallFinding {
  code: FirewallFindingCode;
  severity: FirewallFindingSeverity;
  ruleId?: string;
  flow?: string;
  message: string;
}

export interface FirewallPreflightResult {
  risk: FirewallRisk;
  blocking: boolean;
  findings: FirewallFinding[];
}

export interface EvaluateFirewallPlanInput {
  /** effective rules (from mergeEffectiveRules) or plain rules; addresses may be symbolic */
  effectiveRules: Array<EffectiveFirewallRule | FirewallRule>;
  defaults: FirewallDefaults;
  backend: FirewallBackendKind | null;
  capabilities?: FirewallCapabilities | null;
  protectedFlows: ProtectedFlow[];
  context?: {
    addressBook?: FirewallAddressBook;
    /** observed pPanel objects differ from the last applied state */
    drift?: boolean;
    driftReviewed?: boolean;
    backendStatus?: FirewallBackendStatus | null;
    /** observed (normalized) pPanel rules + defaults, for NO_CHANGE */
    observedRules?: ResolvedFirewallRule[] | null;
    observedDefaults?: FirewallDefaults | null;
  };
}

function isAnyAddressList(list: ResolvedFirewallAddress[] | undefined): boolean {
  if (list === undefined) return true;
  return list.some((a) => {
    if (a.kind === 'any') return true;
    const c = parseCidr(a.value);
    return !!c && c.bits === 0;
  });
}

function addressListCovers(
  outer: ResolvedFirewallAddress[] | undefined,
  inner: ResolvedFirewallAddress[] | undefined,
): boolean {
  if (isAnyAddressList(outer)) return true;
  if (isAnyAddressList(inner)) return false;
  const o = outer!.map((a) => (a.kind === 'cidr' ? parseCidr(a.value) : null));
  return inner!.every((a) => {
    if (a.kind !== 'cidr') return false;
    const c = parseCidr(a.value);
    return !!c && o.some((x) => !!x && cidrContains(x, c));
  });
}

/** true when every packet `later` matches is already matched by `earlier` (so `later` never fires). */
export function ruleCovers(earlier: ResolvedFirewallRule, later: ResolvedFirewallRule): boolean {
  if (earlier.direction !== later.direction) return false;
  if (earlier.protocol !== 'any' && earlier.protocol !== later.protocol) return false;
  if (earlier.interface !== undefined && earlier.interface !== later.interface) return false;
  if (earlier.ports !== undefined) {
    if (later.ports === undefined) return false;
    const a = parsePortSpec(earlier.ports);
    const b = parsePortSpec(later.ports);
    if (!a || !b || !portRangesSubset(b, a)) return false;
  }
  const key = earlier.direction === 'in' ? 'sources' : 'destinations';
  return addressListCovers(earlier[key], later[key]);
}

function ruleHasIpv6(r: ResolvedFirewallRule | FirewallRule): boolean {
  return [...(r.sources ?? []), ...(r.destinations ?? [])].some(
    (a) => a.kind === 'cidr' && parseCidr(a.value)?.v === 6,
  );
}

function stableSort(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stableSort);
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v as Record<string, unknown>).sort()) {
      const x = (v as Record<string, unknown>)[k];
      if (x !== undefined) out[k] = stableSort(x);
    }
    return out;
  }
  return v;
}

/** Deterministic JSON (sorted keys, undefined dropped) — input of every P11 sha256 / plan hash. */
export function canonicalJson(v: unknown): string {
  return JSON.stringify(stableSort(v));
}

/** Order-sensitive structural equality of two literal rulesets (ids, fields, address order-insensitive). */
export function sameFirewallRuleset(a: ResolvedFirewallRule[], b: ResolvedFirewallRule[]): boolean {
  if (a.length !== b.length) return false;
  const norm = (r: ResolvedFirewallRule) => {
    const sortList = (l?: ResolvedFirewallAddress[]) =>
      l
        ?.map((x) => (x.kind === 'any' ? 'any' : (canonicalCidr(x.value) ?? x.value)))
        .sort()
        .join(',');
    return canonicalJson({
      ...r,
      sources: sortList(r.sources),
      destinations: sortList(r.destinations),
    });
  };
  return a.every((r, i) => norm(r) === norm(b[i]!));
}

function isEffective(r: EffectiveFirewallRule | FirewallRule): r is EffectiveFirewallRule {
  return typeof (r as EffectiveFirewallRule).key === 'string' && 'rule' in r;
}

const RISK_ORDER: Record<FirewallRisk, number> = { low: 0, medium: 1, high: 2, critical: 3 };

/**
 * The §5 preflight. Pure and deterministic: same input → same findings (web and API agree).
 * Blocking findings make the risk `critical`.
 */
export function evaluateFirewallPlan(input: EvaluateFirewallPlanInput): FirewallPreflightResult {
  const findings: FirewallFinding[] = [];
  const add = (code: FirewallFindingCode, message: string, extra: Partial<FirewallFinding> = {}) =>
    findings.push({ code, severity: FIREWALL_FINDING_SEVERITY[code], message, ...extra });
  const ctx = input.context ?? {};
  const book = ctx.addressBook ?? {};
  const caps =
    input.capabilities ?? (input.backend ? FIREWALL_BACKEND_CAPABILITIES[input.backend] : null);

  if (!input.backend || ctx.backendStatus === 'unavailable' || ctx.backendStatus === 'error')
    add('BACKEND_UNAVAILABLE', 'no usable firewall backend on this target');
  if (ctx.drift && !ctx.driftReviewed)
    add(
      'DRIFT_UNREVIEWED',
      "pPanel's own firewall objects were changed outside pPanel; review the drift first",
    );

  // effective list → (key, origin, resolved rule)
  const entries = input.effectiveRules.map((r) =>
    isEffective(r)
      ? // effective keys are unique across merged policies: findings + NO_CHANGE use them as ids
        { key: r.key, baseline: r.origin === 'baseline', rule: { ...r.rule, id: r.key } }
      : { key: r.id, baseline: false, rule: r },
  );
  const policyEntries = entries.filter((e) => !e.baseline);
  const resolved: Array<{ key: string; baseline: boolean; rule: ResolvedFirewallRule }> = [];
  for (const e of entries) {
    if (e.baseline) {
      resolved.push({ key: e.key, baseline: true, rule: e.rule as ResolvedFirewallRule });
      continue;
    }
    const x = resolveFirewallRule(e.rule, book);
    for (const u of x.unresolved)
      add('ADDRESS_UNRESOLVED', `rule ${u.ruleId}: ${u.address.kind} address cannot be resolved`, {
        ruleId: u.ruleId,
      });
    if (x.rule) resolved.push({ key: e.key, baseline: false, rule: x.rule });
  }

  if (policyEntries.length > FIREWALL_MAX_RULES)
    add(
      'CAPABILITY_UNSUPPORTED',
      `${policyEntries.length} effective rules exceed the limit of ${FIREWALL_MAX_RULES}`,
    );

  if (caps) {
    for (const { rule } of policyEntries) {
      const why: string[] = [];
      if (rule.direction === 'in' && !caps.ingress) why.push('ingress');
      if (rule.direction === 'out' && !caps.egress) why.push('egress');
      if (rule.action === 'deny' && !caps.deny) why.push('deny rules');
      if (rule.ports?.includes('-') && !caps.ranges) why.push('port ranges');
      if (ruleHasIpv6(rule) && !caps.ipv6) why.push('IPv6');
      if (rule.interface !== undefined && !caps.interfaces) why.push('interfaces');
      if (why.length)
        add(
          'CAPABILITY_UNSUPPORTED',
          `rule ${rule.id} needs ${why.join(', ')}, which the ${input.backend ?? 'target'} backend does not support`,
          { ruleId: rule.id },
        );
    }
    if (
      !caps.defaults &&
      !caps.implicitDeny &&
      (input.defaults.inbound !== 'accept' || input.defaults.outbound !== 'accept')
    )
      add(
        'CAPABILITY_UNSUPPORTED',
        `the ${input.backend ?? 'target'} backend cannot set default policies (host defaults are left untouched)`,
      );
  }

  // implicit-deny backends drop whatever is not allowed
  const simDefaults: FirewallDefaults = caps?.implicitDeny
    ? { inbound: 'drop', outbound: 'drop' }
    : input.defaults;
  const simRules = resolved.map((r) => ({
    key: r.key,
    origin: r.baseline ? ('baseline' as const) : ('policy' as const),
    policyId: null,
    policyName: null,
    version: null,
    scopeType: null,
    rule: r.rule as FirewallRule,
  }));

  for (const flow of input.protectedFlows) {
    const blockedPeers = flow.peers.filter(
      (peer) =>
        simulateFirewallFlow(simRules, simDefaults, {
          direction: flow.direction,
          protocol: flow.protocol,
          port: flow.port,
          peer,
          interface: null,
        }).verdict === 'deny',
    );
    if (blockedPeers.length === 0) continue;
    const firstBlock = simulateFirewallFlow(simRules, simDefaults, {
      direction: flow.direction,
      protocol: flow.protocol,
      port: flow.port,
      peer: blockedPeers[0]!,
      interface: null,
    });
    const extra: Partial<FirewallFinding> = { flow: flow.label };
    if (firstBlock.matchedRuleId) extra.ruleId = firstBlock.matchedRuleId;
    const by = firstBlock.matchedRuleId ? `rule ${firstBlock.matchedRuleId}` : 'the default policy';
    if (flow.kind === 'center_gateway')
      add('LOCKOUT_CENTER_PATH', `${flow.label} would be blocked by ${by}`, extra);
    else if (flow.kind === 'ssh')
      add('LOCKOUT_SSH', `${flow.label} would be blocked by ${by}`, extra);
    else add('WEB_PORT_BLOCKED', `${flow.label} would be blocked by ${by}`, extra);
  }

  for (const port of FIREWALL_DB_PORTS) {
    const r = simulateFirewallFlow(simRules, simDefaults, {
      direction: 'in',
      protocol: 'tcp',
      port,
      peer: 'any',
      interface: null,
    });
    if (r.verdict === 'allow' && r.matchedRuleId)
      add('DB_PORT_PUBLIC', `database port ${port}/tcp is open to any source`, {
        ruleId: r.matchedRuleId,
      });
  }

  const inboundAllows = resolved.filter(
    (r) => !r.baseline && r.rule.direction === 'in' && r.rule.action === 'allow',
  );
  if (input.defaults.inbound === 'drop' && inboundAllows.length === 0 && !caps?.implicitDeny)
    add('DEFAULT_DENY_NO_ALLOW', 'inbound default is drop and no inbound allow rule exists');
  if (caps?.implicitDeny && inboundAllows.length === 0)
    add(
      'DEFAULT_DENY_NO_ALLOW',
      'allow-list backend with no inbound allow rule: all inbound is dropped',
    );

  const pol = resolved.filter((r) => !r.baseline);
  for (let j = 0; j < pol.length; j++) {
    for (let i = 0; i < j; i++) {
      if (ruleCovers(pol[i]!.rule, pol[j]!.rule)) {
        add(
          'RULE_SHADOWED',
          `rule ${pol[j]!.rule.id} never matches: rule ${pol[i]!.rule.id} comes first`,
          {
            ruleId: pol[j]!.rule.id,
          },
        );
        break;
      }
    }
  }

  for (const { rule } of inboundAllows) {
    if (rule.protocol === 'icmp' || !isAnyAddressList(rule.sources)) continue;
    const ranges = rule.ports ? parsePortSpec(rule.ports) : null;
    const webOnly =
      rule.protocol !== 'any' &&
      !!ranges &&
      portRangesSubset(ranges, [
        [80, 80],
        [443, 443],
      ]);
    if (!webOnly)
      add('BROAD_SOURCE', `rule ${rule.id} opens ${rule.ports ?? 'all ports'} to any source`, {
        ruleId: rule.id,
      });
  }

  if (ctx.observedRules) {
    const desired = pol.map((r) => r.rule);
    const sameDefaults =
      !ctx.observedDefaults ||
      (ctx.observedDefaults.inbound === input.defaults.inbound &&
        ctx.observedDefaults.outbound === input.defaults.outbound);
    if (sameDefaults && sameFirewallRuleset(desired, ctx.observedRules))
      add('NO_CHANGE', 'the observed pPanel rules already match the desired state');
  }

  const blocking = findings.some((f) => f.severity === 'blocking');
  let risk: FirewallRisk = 'low';
  for (const f of findings) {
    const r: FirewallRisk =
      f.severity === 'blocking'
        ? 'critical'
        : f.severity === 'high'
          ? 'high'
          : f.severity === 'medium'
            ? 'medium'
            : 'low';
    if (RISK_ORDER[r] > RISK_ORDER[risk]) risk = r;
  }
  return { risk, blocking, findings };
}

/** Codes of high findings that must be acknowledged before a rollout starts. */
export function requiredAcknowledgements(findings: FirewallFinding[]): FirewallFindingCode[] {
  return [...new Set(findings.filter((f) => f.severity === 'high').map((f) => f.code))].sort();
}

// ---------------------------------------------------------------- rule diff

export interface FirewallRuleChange<R> {
  id: string;
  before: R;
  after: R;
  fields: string[];
}
export interface FirewallRuleDiff<R = FirewallRule> {
  added: R[];
  removed: R[];
  changed: Array<FirewallRuleChange<R>>;
  /** same id, same content, but a different position */
  moved: string[];
  unchanged: number;
}

/** Rule-level diff by rule id (added / removed / changed fields / moved). */
export function diffFirewallRules<R extends { id: string }>(
  from: R[],
  to: R[],
): FirewallRuleDiff<R> {
  const a = new Map(from.map((r, i) => [r.id, { r, i }]));
  const b = new Map(to.map((r, i) => [r.id, { r, i }]));
  const diff: FirewallRuleDiff<R> = {
    added: [],
    removed: [],
    changed: [],
    moved: [],
    unchanged: 0,
  };
  for (const r of from) if (!b.has(r.id)) diff.removed.push(r);
  const fromOrder = from.filter((r) => b.has(r.id)).map((r) => r.id);
  const toOrder = to.filter((r) => a.has(r.id)).map((r) => r.id);
  for (const r of to) {
    const prev = a.get(r.id);
    if (!prev) {
      diff.added.push(r);
      continue;
    }
    const keys = [...new Set([...Object.keys(prev.r), ...Object.keys(r)])].sort();
    const fields = keys.filter(
      (k) =>
        canonicalJson((prev.r as Record<string, unknown>)[k]) !==
        canonicalJson((r as Record<string, unknown>)[k]),
    );
    if (fields.length) diff.changed.push({ id: r.id, before: prev.r, after: r, fields });
    else if (fromOrder.indexOf(r.id) !== toOrder.indexOf(r.id)) diff.moved.push(r.id);
    else diff.unchanged++;
  }
  return diff;
}

// ---------------------------------------------------------------- agent jobs (§6)

const sha256Hex = z.string().regex(/^[a-f0-9]{64}$/);
/** Center gateway ping URL the agent probes after apply (https, no userinfo). */
export const FIREWALL_PROBE_URL_RE =
  /^https:\/\/[A-Za-z0-9.-]{1,253}(:\d{1,5})?(\/[A-Za-z0-9._~/-]{0,200})?$|^https:\/\/\[[0-9a-fA-F:.]{2,45}\](:\d{1,5})?(\/[A-Za-z0-9._~/-]{0,200})?$/;

export const firewallInspectParams = z.object({}).strict();
export const firewallApplyParams = z
  .object({
    applyId: z.string().uuid(),
    backend: z.enum(FIREWALL_HOST_BACKENDS),
    rules: z
      .array(resolvedFirewallRuleSchema)
      .max(FIREWALL_MAX_RULES)
      .refine(uniqueIds, 'rule ids must be unique'),
    defaults: firewallDefaultsSchema,
    expectedPpanelSha256: sha256Hex.nullable(),
    rollbackAfterSec: z
      .number()
      .int()
      .min(FIREWALL_ROLLBACK_MIN_SEC)
      .max(FIREWALL_ROLLBACK_MAX_SEC),
    center: z.object({ probeUrl: z.string().max(512).regex(FIREWALL_PROBE_URL_RE) }).strict(),
  })
  .strict();
export type FirewallApplyParams = z.infer<typeof firewallApplyParams>;
export const firewallConfirmParams = z.object({ applyId: z.string().uuid() }).strict();
export const firewallRollbackParams = z.object({ applyId: z.string().uuid() }).strict();

export const FIREWALL_AGENT_ERROR_CODES = [
  'FIREWALL_DRIFT',
  'POST_PROBE_FAILED',
  'FIREWALL_APPLY_UNKNOWN',
  'FIREWALL_APPLY_PENDING',
  'FIREWALL_ALREADY_COMMITTED',
  'FIREWALL_UFW_CONFLICT',
  'CAPABILITY_UNSUPPORTED',
  'FIREWALL_DISABLED',
  'BACKEND_UNAVAILABLE',
] as const;

const lenientSha = z.string().max(128).nullish();
const isoish = z.string().max(64);

/** Inspect `external` (best-effort normalization; unparsable rules stay raw with normalized: null). */
export const firewallExternalSchema = z
  .object({
    nftables: z.preprocess(
      (v) => (v === null ? [] : v),
      z
        .array(
          z
            .object({
              family: z.string().max(16),
              table: z.string().max(64),
              chains: z.preprocess(
                (v) => (v === null ? [] : v),
                z
                  .array(
                    z
                      .object({
                        name: z.string().max(64),
                        hook: z.string().max(32).nullish(),
                        policy: z.string().max(16).nullish(),
                        ruleCount: z.number().int().nonnegative().max(1_000_000).default(0),
                      })
                      .strip(),
                  )
                  .max(64),
              ),
            })
            .strip(),
        )
        .max(64)
        .default([]),
    ),
    ufw: z.preprocess(
      (v) => (v === null ? [] : v),
      z
        .array(
          z
            .object({
              number: z.number().int().nonnegative().max(100_000),
              rule: z.string().max(512),
              normalized: z.unknown().nullish(),
            })
            .strip(),
        )
        .max(500)
        .default([]),
    ),
    iptablesSaveSha256: lenientSha,
  })
  .strip();
export type FirewallExternalRules = z.infer<typeof firewallExternalSchema>;

/** `firewall.inspect` result (§4). */
export const firewallInspectResultSchema = z
  .object({
    backends: firewallDetectionSchema,
    ppanel: z
      .object({
        present: z.boolean(),
        rules: z.preprocess(
          (v) => (v === null ? [] : v),
          z.array(resolvedFirewallRuleSchema).max(FIREWALL_MAX_RULES * 2),
        ),
        defaults: firewallDefaultsSchema.nullish(),
        sha256: z.string().max(128),
      })
      .strip(),
    external: firewallExternalSchema.default({}),
    rawSha256: z.string().max(128).default(''),
  })
  .strip();
export type FirewallInspectResult = z.infer<typeof firewallInspectResultSchema>;

export const firewallApplyResultSchema = z
  .object({
    status: z.enum(['pending_confirm', 'rolled_back']),
    appliedSha256: lenientSha,
    previousSha256: lenientSha,
    deadline: isoish.nullish(),
    watchdogPid: z.number().int().nullish(),
    reason: z.string().max(64).nullish(),
    probe: z
      .object({
        ok: z.boolean(),
        latencyMs: z.number().nullish(),
        error: z.string().max(512).nullish(),
      })
      .strip()
      .nullish(),
  })
  .strip();
export type FirewallApplyResult = z.infer<typeof firewallApplyResultSchema>;
export const firewallConfirmResultSchema = z
  .object({
    status: z.enum(['committed', 'rolled_back']),
    reason: z.string().max(64).nullish(),
  })
  .strip();
export const firewallRollbackResultSchema = z
  .object({ status: z.enum(['rolled_back']), reason: z.string().max(64).nullish() })
  .strip();

/** Keep the valid entries of a list, drop the rest (one bad item never hides the others). */
function tolerantList<T extends z.ZodTypeAny>(item: T, max: number) {
  return z.preprocess(
    (v) => (Array.isArray(v) ? v.filter((x) => item.safeParse(x).success).slice(0, max) : []),
    z.array(item).max(max),
  );
}

const heartbeatPendingSchema = z.object({ applyId: z.string().uuid(), deadline: isoish }).strip();
const heartbeatOutcomeSchema = z
  .object({
    applyId: z.string().uuid(),
    status: z.string().regex(/^[a-z_]{1,32}$/),
    reason: z.string().max(64).nullish(),
    at: isoish,
  })
  .strip();

/** Heartbeat `firewall` block (§6): pending watchdogs + the last 10 outcomes (per-item tolerant). */
export const heartbeatFirewallSchema = z
  .object({
    backends: firewallDetectionSchema.nullish().catch(null),
    pending: tolerantList(heartbeatPendingSchema, 50),
    outcomes: tolerantList(heartbeatOutcomeSchema, 50),
  })
  .strip();
export type HeartbeatFirewall = z.infer<typeof heartbeatFirewallSchema>;

// ---------------------------------------------------------------- §4 API requests

export const createFirewallPolicySchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(1)
      .max(64)
      .regex(/^[A-Za-z0-9 ._-]+$/),
    description: z.string().trim().max(500).optional(),
    targetKind: z.enum(FIREWALL_TARGET_KINDS).default('host'),
  })
  .strict();
export type CreateFirewallPolicyInput = z.infer<typeof createFirewallPolicySchema>;

export const createFirewallVersionSchema = z
  .object({
    rules: firewallRulesSchema,
    defaults: firewallDefaultsSchema.default({ inbound: 'accept', outbound: 'accept' }),
    note: z.string().trim().max(500).optional(),
  })
  .strict();
export type CreateFirewallVersionInput = z.infer<typeof createFirewallVersionSchema>;

export const createFirewallAssignmentSchema = z
  .object({
    scopeType: z.enum(FIREWALL_SCOPE_TYPES),
    scopeId: z.string().trim().min(1).max(64),
    priority: z.number().int().min(0).max(10_000).default(100),
  })
  .strict()
  .superRefine((v, ctx) => {
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    if (v.scopeType === 'environment') {
      if (!['production', 'uat', 'development'].includes(v.scopeId))
        ctx.addIssue({ code: 'custom', path: ['scopeId'], message: 'unknown environment' });
    } else if (!uuid.test(v.scopeId))
      ctx.addIssue({ code: 'custom', path: ['scopeId'], message: 'scopeId must be a uuid' });
  });
export type CreateFirewallAssignmentInput = z.infer<typeof createFirewallAssignmentSchema>;

export const firewallDiffQuerySchema = z
  .object({
    from: z.coerce.number().int().min(1),
    to: z.coerce.number().int().min(1),
  })
  .strict();

export const reviewFirewallDriftSchema = z
  .object({ note: z.string().trim().min(3).max(500) })
  .strict();
export type ReviewFirewallDriftInput = z.infer<typeof reviewFirewallDriftSchema>;

export const firewallWriteToggleSchema = z.object({ enabled: z.boolean() }).strict();

// ---------------------------------------------------------------- §5/§6 API requests

export const validateFirewallSchema = z
  .object({
    policyId: z.string().uuid(),
    versionId: z.string().uuid(),
    serverIds: z.array(z.string().uuid()).min(1).max(500).optional(),
  })
  .strict();
export type ValidateFirewallInput = z.infer<typeof validateFirewallSchema>;

export const createFirewallRolloutSchema = z
  .object({
    policyId: z.string().uuid(),
    versionId: z.string().uuid(),
    canaryServerIds: z.array(z.string().uuid()).min(1).max(5).optional(),
    batchSize: z.number().int().min(1).max(FIREWALL_BATCH_MAX).default(FIREWALL_BATCH_DEFAULT),
    rollbackAfterSec: z
      .number()
      .int()
      .min(FIREWALL_ROLLBACK_MIN_SEC)
      .max(FIREWALL_ROLLBACK_MAX_SEC)
      .default(FIREWALL_ROLLBACK_DEFAULT_SEC),
  })
  .strict();
export type CreateFirewallRolloutInput = z.infer<typeof createFirewallRolloutSchema>;

export const approveFirewallRolloutSchema = z.object({ planHash: sha256Hex.optional() }).strict();
export const startFirewallRolloutSchema = z
  .object({
    acknowledgedRisks: z
      .array(z.enum(FIREWALL_FINDING_CODES))
      .max(FIREWALL_FINDING_CODES.length)
      .default([]),
  })
  .strict();
export type StartFirewallRolloutInput = z.infer<typeof startFirewallRolloutSchema>;

export const listFirewallRolloutsQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    status: z.enum(FIREWALL_ROLLOUT_STATUSES).optional(),
    policy_id: z.string().uuid().optional(),
  })
  .strip();

// ---------------------------------------------------------------- API responses

export interface FirewallBackendView {
  id: string;
  kind: FirewallBackendKind;
  serverId: string | null;
  serverName: string | null;
  providerIntegrationId: string | null;
  externalId: string | null;
  name: string;
  capabilities: FirewallCapabilities;
  status: FirewallBackendStatus;
  detectedAt: string;
}

export interface FirewallObservationView {
  id: string;
  backendId: string;
  serverId: string | null;
  inspectedAt: string;
  ppanelPresent: boolean;
  ppanelSha256: string;
  ppanelRules: ResolvedFirewallRule[];
  ppanelDefaults: FirewallDefaults | null;
  external: FirewallExternalRules;
  /** external rule lines added / removed since the previous observation (never drift) */
  externalChanges: { added: string[]; removed: string[] };
  rawSha256: string;
  drift: boolean;
  driftReviewedAt: string | null;
  driftReviewedBy: string | null;
  driftReviewedByLabel: string | null;
}

export interface FirewallLayerView {
  policyId: string;
  policyName: string | null;
  versionId: string;
  version: number;
  scopeType: FirewallScopeType;
  scopeId: string;
  priority: number;
}

export interface ServerFirewallView {
  serverId: string;
  serverName: string;
  environment: Environment;
  detection: FirewallDetection | null;
  backend: FirewallBackendView | null;
  observation: FirewallObservationView | null;
  desired: {
    rules: EffectiveFirewallRule[];
    resolvedRules: ResolvedFirewallRule[];
    defaults: FirewallDefaults;
    layers: FirewallLayerView[];
  };
  /** desired (resolved) ↔ observed pPanel rules; null when never inspected */
  diff: FirewallRuleDiff<ResolvedFirewallRule> | null;
  drift: { drift: boolean; reviewed: boolean; lastAppliedSha256: string | null };
  lastRolloutTarget: FirewallRolloutTargetView | null;
}

/** `GET /firewall/servers` row (one per server in scope). */
export interface FirewallServerSummary {
  serverId: string;
  serverName: string;
  environment: Environment;
  backend: Pick<FirewallBackendView, 'kind' | 'capabilities' | 'status'> | null;
  /** baseline = rendered by the agent; policy = observed pPanel rules; external = observed external rules/chains */
  ruleCounts: { baseline: number; policy: number; external: number };
  drift: boolean;
  driftReviewedAt: string | null;
  lastApply: { rolloutId: string; status: FirewallTargetStatus; at: string } | null;
  lastInspectedAt: string | null;
}

export interface FirewallPolicyVersionView {
  id: string;
  policyId: string;
  version: number;
  rules: FirewallRule[];
  defaults: FirewallDefaults;
  sha256: string;
  note: string | null;
  createdBy: string | null;
  createdByLabel: string | null;
  createdAt: string;
}
export type FirewallPolicyVersionSummary = Omit<FirewallPolicyVersionView, 'rules'> & {
  ruleCount: number;
};

export interface FirewallAssignmentView {
  id: string;
  policyId: string;
  policyName: string | null;
  scopeType: FirewallScopeType;
  scopeId: string;
  /** environment name, group name, server name or cloud firewall name */
  scopeLabel: string | null;
  priority: number;
  createdBy: string | null;
  createdByLabel: string | null;
  createdAt: string;
}

export interface FirewallPolicyView {
  id: string;
  name: string;
  description: string | null;
  targetKind: FirewallTargetKind;
  createdBy: string | null;
  createdByLabel: string | null;
  createdAt: string;
  archivedAt: string | null;
  latestVersion: number | null;
  latestVersionId: string | null;
  assignmentCount: number;
}
export interface FirewallPolicyDetail extends FirewallPolicyView {
  versions: FirewallPolicyVersionSummary[];
  assignments: FirewallAssignmentView[];
}

export interface FirewallVersionDiffView {
  from: number;
  to: number;
  rules: FirewallRuleDiff;
  defaults: { from: FirewallDefaults; to: FirewallDefaults; changed: boolean };
}

export interface FirewallPlanTarget {
  backendId: string | null;
  backendKind: FirewallBackendKind | null;
  serverId: string | null;
  serverName: string | null;
  environment: Environment | null;
  /** DO firewall name for cloud targets */
  cloudFirewallName: string | null;
  effectiveRules: EffectiveFirewallRule[];
  resolvedRules: ResolvedFirewallRule[];
  defaults: FirewallDefaults;
  effectiveSha256: string;
  observedSha256: string | null;
  diff: FirewallRuleDiff<ResolvedFirewallRule> | null;
  protectedFlows: ProtectedFlow[];
  preflight: FirewallPreflightResult;
}

export interface FirewallPlanView {
  policyId: string;
  policyName: string | null;
  versionId: string;
  version: number;
  versionSha256: string;
  targets: FirewallPlanTarget[];
  risk: FirewallRisk;
  blocking: boolean;
  /** high findings that must be acknowledged at start */
  requiredAcknowledgements: FirewallFindingCode[];
  planHash: string;
}

/** 422 details of a blocked plan (`MANAGEMENT_LOCKOUT` or the finding's code). */
export interface FirewallPlanBlockedDetails {
  targets: Array<{
    backendId: string | null;
    serverId: string | null;
    serverName: string | null;
    findings: FirewallFinding[];
  }>;
}

export interface FirewallVerification {
  probeOk: boolean | null;
  heartbeatAfterApply: boolean | null;
  sshTcp: Array<{ host: string; port: number; ok: boolean; error?: string }>;
  /** cloud targets: every affected server */
  servers?: Array<{ serverId: string; heartbeatAfterApply: boolean }>;
  checkedAt: string | null;
  outcome?: string | null;
}

export interface FirewallRolloutTargetView {
  id: string;
  rolloutId: string;
  backendId: string;
  backendKind: FirewallBackendKind;
  serverId: string | null;
  serverName: string | null;
  environment: Environment | null;
  stage: FirewallTargetStage;
  position: number;
  status: FirewallTargetStatus;
  applyId: string | null;
  previousSha256: string | null;
  appliedSha256: string | null;
  deadline: string | null;
  verification: FirewallVerification | null;
  errorCode: string | null;
  error: string | null;
  updatedAt: string;
}

export const FIREWALL_ROLLOUT_ACTIONS = [
  'approve',
  'start',
  'resume',
  'retry',
  'restore',
  'cancel',
] as const;
export type FirewallRolloutAction = (typeof FIREWALL_ROLLOUT_ACTIONS)[number];

export interface FirewallRolloutView {
  id: string;
  policyId: string;
  policyName: string | null;
  versionId: string;
  version: number | null;
  status: FirewallRolloutStatus;
  planHash: string;
  risk: FirewallRisk;
  requiredAcknowledgements: FirewallFindingCode[];
  approvalRequired: boolean;
  approvedBy: string | null;
  approvedByLabel: string | null;
  approvedAt: string | null;
  canaryTargetIds: string[];
  batchSize: number;
  rollbackAfterSec: number;
  acknowledgedRisks: string[];
  createdBy: string;
  createdByLabel: string | null;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  counts: Record<FirewallTargetStatus, number> & { total: number };
  allowedActions: FirewallRolloutAction[];
}
export interface FirewallRolloutDetail extends FirewallRolloutView {
  targets: FirewallRolloutTargetView[];
  /** per-target preflight from the plan */
  plan: Array<{
    backendId: string | null;
    serverId: string | null;
    preflight: FirewallPreflightResult;
    effectiveSha256: string;
  }>;
}

export interface CloudFirewallView {
  backendId: string;
  integrationId: string;
  integrationName: string | null;
  firewallId: string;
  name: string;
  status: string | null;
  inboundRuleCount: number;
  outboundRuleCount: number;
  dropletIds: string[];
  tags: string[];
  servers: Array<{ serverId: string; serverName: string; dropletId: string }>;
  firewallWrite: boolean;
  /** the firewall is the scope of at least one assignment */
  managed: boolean;
}

export interface FirewallJobQueued {
  jobId: string;
}
