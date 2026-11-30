/**
 * P12 shapes (docs/P12_PLUGINS_CONTRACT.md §1–§5). Manifest schema, option validation and every API
 * read model come from @ppanel/shared-contracts (`plugins.ts`), so the web renders exactly what the
 * API returns. This module gives them short web-side names and adds a few optional
 * "web-requested" display fields the UI tolerates being absent.
 */
import type {
  DatabaseInstanceView,
  ManagedDatabaseView,
  PluginCatalogEntry,
  PluginDetail,
  PluginFinding,
  PluginInstallationView,
  PluginManifest,
} from '@ppanel/shared-contracts';

export type {
  CatalogTrustError,
  CreatePluginPlanInput,
  DatabaseInstanceView,
  DatabaseOperationAccepted,
  DatabaseOperationKind,
  DatabaseOperationStatus,
  DatabaseOperationView,
  ManagedDatabaseStatus,
  ManagedDatabaseView,
  PluginAction,
  PluginCatalogEntry,
  PluginCategory,
  PluginDetail,
  PluginFinding,
  PluginImpactItem,
  PluginInstallationState as InstallationState,
  PluginInstallationView,
  PluginManifest,
  PluginOperationResult,
  PluginOperationStatus as OperationStatus,
  PluginOperationView,
  PluginOption,
  PluginOptionValue,
  PluginOptionValues,
  PluginPlanStatus as PlanStatus,
  PluginPlanTargetView as PlanTarget,
  PluginPlanView,
  PluginRisk,
  PluginScope,
  PluginServerState,
  PluginSupport,
  PluginTrust,
  PluginVerify as VerifyResult,
  RuntimeBindingInput,
  RuntimeBindingView,
  ServerDatabasesView,
  ServerPluginsView,
  ServerRuntimesView,
} from '@ppanel/shared-contracts';
export {
  DB_IDENT_RE,
  PLUGIN_ACTIONS,
  PLUGIN_BLOCKING_FINDINGS,
  PLUGIN_CATEGORIES,
  PLUGIN_INSTALLATION_STATES as INSTALLATION_STATES,
  PLUGIN_OPERATION_STATUSES as OPERATION_STATUSES,
  PLUGIN_PLAN_STATUSES as PLAN_STATUSES,
  PLUGIN_WARNING_FINDINGS,
  RESERVED_DB_NAMES,
  SAFE_OPTION_VALUE_RE,
  effectivePluginPorts,
  pickPluginVersion,
  validatePluginOptions,
} from '@ppanel/shared-contracts';

export type PreflightFinding = PluginFinding;
export type OsSupport = PluginManifest['os'][number];

/** GET /plugins item (os + attentionOn are part of the shared view). */
export type CatalogEntry = PluginCatalogEntry;

/** One installation as displayed (server env + plugin name joined client-side). */
export type InstallationRow = PluginInstallationView & {
  environment?: string | null;
  pluginName?: string | null;
};

export type DbInstance = DatabaseInstanceView & { managedDatabases: ManagedDatabaseView[] };

/** POST /managed-databases/:id/backup-policy body (docs/API_CONTRACTS.md §14.4; P6 shapes). */
export interface DbBackupPolicyInput {
  name?: string;
  repositoryId: string;
  schedule: { cron: string; timezone: string };
  retention: { keepDaily: number; keepWeekly: number; keepMonthly: number };
}

export type { PluginPlanSummary } from '@ppanel/shared-contracts';
export type PluginDetailView = PluginDetail;
