/**
 * P12 endpoints (docs/P12_PLUGINS_CONTRACT.md §1–§4). Writes the contract puts behind step-up take
 * the token explicitly and send it as X-Step-Up. No endpoint ever returns a database password.
 */
import { api } from './index';
import type {
  CatalogEntry,
  CreatePluginPlanInput,
  DatabaseOperationAccepted,
  DatabaseOperationView,
  DbBackupPolicyInput,
  ManagedDatabaseView,
  PluginDetailView,
  PluginOperationView,
  PluginPlanView,
  RuntimeBindingInput,
  RuntimeBindingView,
  ServerDatabasesView,
  ServerPluginsView,
  ServerRuntimesView,
} from './p12-types';

const enc = encodeURIComponent;
const stepUp = (token?: string) => (token ? { 'X-Step-Up': token } : undefined);
const pinned = (planHash: string | null) => (planHash ? { planHash } : {});

export const pluginsApi = {
  list: () => api.list<CatalogEntry>('/plugins', { query: { limit: 100 } }).then((r) => r.items),
  get: (id: string) => api.get<PluginDetailView>(`/plugins/${enc(id)}`),
  /** plugins.install + step-up: rescan the catalog dir */
  reload: (stepUpToken: string) =>
    api.post<unknown>('/plugins/reload', undefined, { headers: stepUp(stepUpToken) }),
  /** 201: plan + per-target preflight (agent jobs; `preflighting` until they finish) */
  createPlan: (id: string, body: Partial<CreatePluginPlanInput> & { serverIds: string[] }) =>
    api.post<PluginPlanView>(`/plugins/${enc(id)}/plans`, body),
};

export const pluginPlansApi = {
  get: (planId: string) => api.get<PluginPlanView>(`/plugin-plans/${enc(planId)}`),
  /** approvals.decide + step-up; 403 SELF_APPROVAL_FORBIDDEN; 409 PLAN_HASH_MISMATCH */
  approve: (p: Pick<PluginPlanView, 'planId' | 'planHash'>, stepUpToken: string) =>
    api.post<PluginPlanView>(`/plugin-plans/${enc(p.planId)}/approve`, pinned(p.planHash), {
      headers: stepUp(stepUpToken),
    }),
  /**
   * plugins.install (+ step-up for production): one operation per runnable target. Every warning
   * finding code must be acknowledged (server-side 422 RISK_NOT_ACKNOWLEDGED otherwise).
   */
  execute: (
    p: Pick<PluginPlanView, 'planId' | 'planHash'>,
    acknowledgedWarnings: string[],
    stepUpToken?: string,
  ) =>
    api.post<PluginPlanView>(
      `/plugin-plans/${enc(p.planId)}/execute`,
      { ...pinned(p.planHash), acknowledgedWarnings },
      { headers: stepUp(stepUpToken) },
    ),
};

export const pluginOperationsApi = {
  get: (id: string) => api.get<PluginOperationView>(`/plugin-operations/${enc(id)}`),
};

export const serverSoftwareApi = {
  plugins: (serverId: string) => api.get<ServerPluginsView>(`/servers/${enc(serverId)}/plugins`),
  runtimes: (serverId: string) => api.get<ServerRuntimesView>(`/servers/${enc(serverId)}/runtimes`),
  databases: (serverId: string) =>
    api.get<ServerDatabasesView>(`/servers/${enc(serverId)}/databases`),
};

export const runtimeApi = {
  /** apps.deploy; metadata only, never changes the host */
  bind: (applicationId: string, body: RuntimeBindingInput) =>
    api.post<RuntimeBindingView>(`/applications/${enc(applicationId)}/runtime-binding`, body),
};

export interface CreateDbBody {
  name: string;
  applicationId?: string;
  envKey?: string;
}

export const databasesApi = {
  list: (instanceId: string) =>
    api
      .list<ManagedDatabaseView>(`/database-instances/${enc(instanceId)}/databases`)
      .then((r) => r.items),
  /** db.manage (+ step-up in production); 202. The password is generated and never returned. */
  create: (instanceId: string, body: CreateDbBody, stepUpToken?: string) =>
    api.post<DatabaseOperationAccepted>(`/database-instances/${enc(instanceId)}/databases`, body, {
      headers: stepUp(stepUpToken),
    }),
  rotate: (id: string, stepUpToken?: string) =>
    api.post<DatabaseOperationAccepted>(
      `/managed-databases/${enc(id)}/rotate`,
      {},
      { headers: stepUp(stepUpToken) },
    ),
  drop: (id: string, confirm: string, stepUpToken?: string) =>
    api.post<DatabaseOperationAccepted>(
      `/managed-databases/${enc(id)}/drop`,
      { confirm, dropRole: true },
      { headers: stepUp(stepUpToken) },
    ),
  /** approvals.decide + step-up; approver ≠ requester (route assumed from approveDatabaseOperationSchema) */
  approve: (op: Pick<DatabaseOperationView, 'id' | 'planHash'>, stepUpToken: string) =>
    api.post<DatabaseOperationView>(
      `/database-operations/${enc(op.id)}/approve`,
      { planHash: op.planHash },
      { headers: stepUp(stepUpToken) },
    ),
  /** db.manage + backups.create → 201 { database, policy } (a P6 policy with a postgres target) */
  backupPolicy: (id: string, body: DbBackupPolicyInput) =>
    api.post<{ database: ManagedDatabaseView; policy: unknown }>(
      `/managed-databases/${enc(id)}/backup-policy`,
      body,
    ),
};
