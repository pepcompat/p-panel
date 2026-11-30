/**
 * The single seam between the web and the shared P11 contract module (§1 rule format). The preflight
 * verdict (§5, `evaluateFirewallPlan`) is never re-implemented here: pages display what
 * POST /firewall/validate and the rollout endpoints return.
 */
import {
  FIREWALL_COMMENT_RE,
  FIREWALL_INTERFACE_RE,
  FIREWALL_RULE_ID_RE,
  firewallRuleSchema,
  firewallRulesSchema,
  parseCidr,
  parsePortSpec,
} from '@ppanel/shared-contracts';

export const RULE_ID_RE = FIREWALL_RULE_ID_RE;
export const RULE_IFACE_RE = FIREWALL_INTERFACE_RE;
export const RULE_COMMENT_RE = FIREWALL_COMMENT_RE;
export { firewallRuleSchema, firewallRulesSchema };

/** IPv4/IPv6 address or CIDR with host bits 0 (shared parser). */
export const isCidrOrIp = (value: string) => parseCidr(value.trim()) !== null;

/** `22` | `8000-8100` | `80,443` (≤ 10 items, 1–65535) — shared parser. */
export const isPortSpec = (value: string) => parsePortSpec(value) !== null;
