/**
 * P11 shapes (docs/P11_FIREWALL_CONTRACT.md §1–§7). The rule schema, the API read models and the
 * preflight validator all come from @ppanel/shared-contracts (`firewall.ts`), so the web renders
 * exactly what the API computes. This module only gives them short web-side names.
 */
export type {
  CloudFirewallView as CloudFirewall,
  CreateFirewallRolloutInput as CreateRolloutInput,
  EffectiveFirewallRule as EffectiveRule,
  FirewallAddress,
  FirewallAssignmentView as FirewallAssignment,
  FirewallBackendKind as BackendKind,
  FirewallBackendStatus as BackendStatus,
  FirewallBackendView as FirewallBackend,
  FirewallCapabilities,
  FirewallDefaults as PolicyDefaults,
  FirewallDetection as BackendDetection,
  FirewallExternalRules as ExternalRules,
  FirewallFinding as PlanFinding,
  FirewallFindingSeverity as FindingSeverity,
  FirewallObservationView as FirewallObservation,
  FirewallPlanBlockedDetails,
  FirewallPlanTarget as ValidateTarget,
  FirewallPlanView as ValidateResult,
  FirewallPolicyDetail,
  FirewallPolicyVersionSummary,
  FirewallPolicyVersionView as FirewallPolicyVersion,
  FirewallPolicyView as FirewallPolicy,
  FirewallPreflightResult as PlanEvaluation,
  FirewallRisk as PlanRisk,
  FirewallRolloutAction as RolloutAction,
  FirewallRolloutDetail,
  FirewallRolloutStatus as RolloutStatus,
  FirewallRolloutTargetView as FirewallRolloutTarget,
  FirewallRolloutView as FirewallRollout,
  FirewallRule,
  FirewallRuleDiff as RuleDiff,
  FirewallScopeType as AssignmentScope,
  FirewallTargetKind as PolicyTargetKind,
  FirewallTargetStatus as TargetStatus,
  FirewallVerification as TargetVerification,
  FirewallVersionDiffView as PolicyVersionDiff,
  ResolvedFirewallRule,
  ServerFirewallView as FirewallServerView,
  FirewallServerSummary,
} from '@ppanel/shared-contracts';
export {
  FIREWALL_BATCH_DEFAULT as BATCH_DEFAULT,
  FIREWALL_BATCH_MAX as BATCH_MAX,
  FIREWALL_MAX_RULES as MAX_RULES,
  FIREWALL_ROLLBACK_DEFAULT_SEC as ROLLBACK_DEFAULT_SEC,
  FIREWALL_ROLLBACK_MAX_SEC as ROLLBACK_MAX_SEC,
  FIREWALL_ROLLBACK_MIN_SEC as ROLLBACK_MIN_SEC,
  FIREWALL_ROLLOUT_STATUSES as ROLLOUT_STATUSES,
  FIREWALL_TARGET_STATUSES as TARGET_STATUSES,
} from '@ppanel/shared-contracts';

import type { FirewallAddress, FirewallCapabilities } from '@ppanel/shared-contracts';

export type FirewallDirection = 'in' | 'out';
export type FirewallAction = 'allow' | 'deny';
export type FirewallProtocol = 'tcp' | 'udp' | 'icmp' | 'any';
export type FirewallAddressKind = FirewallAddress['kind'];
export type DefaultVerdict = 'accept' | 'drop';
/** Displayed origin of a rule on a host: desired (baseline/policy) or discovered (external). */
export type RuleOrigin = 'baseline' | 'policy' | 'external';
export type CapabilityKey = keyof FirewallCapabilities;
export const CAPABILITY_KEYS: CapabilityKey[] = [
  'ingress',
  'egress',
  'deny',
  'ranges',
  'ipv6',
  'interfaces',
  'defaults',
  'atomicApply',
  'timedRollback',
  'centerTimedRollback',
  'implicitDeny',
];
export const BATCH_MIN = 1;
