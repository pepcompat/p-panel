'use client';

import { useQueries, useQuery } from '@tanstack/react-query';
import {
  pluginOperationsApi,
  pluginPlansApi,
  pluginsApi,
  serverSoftwareApi,
} from './api/p12-endpoints';
import { isApiError } from './api/errors';
import type {
  PluginDetailView as PluginDetail,
  ServerDatabasesView,
  ServerPluginsView,
} from './api/p12-types';
import { useAuth } from './auth/auth-provider';
import { isOpLive, planLive } from './p12-gates';

export const p12k = {
  all: ['p12'] as const,
  catalog: ['p12', 'catalog'] as const,
  plugin: (id: string) => ['p12', 'plugin', id] as const,
  plan: (id: string) => ['p12', 'plan', id] as const,
  op: (id: string) => ['p12', 'op', id] as const,
  serverPlugins: (id: string) => ['p12', 'server', id, 'plugins'] as const,
  runtimes: (id: string) => ['p12', 'server', id, 'runtimes'] as const,
  databases: (id: string) => ['p12', 'server', id, 'databases'] as const,
};

const retry = (n: number, e: unknown) =>
  n < 1 && !(isApiError(e) && [401, 403, 404, 409, 422, 429].includes(e.status));

function useAuthed() {
  const { status } = useAuth();
  return status === 'authenticated';
}

const busyStates = new Set(['installing', 'uninstalling']);
const pluginBusy = (d: PluginDetail) =>
  d.servers.some((s) =>
    s.installations.some(
      (i) => busyStates.has(i.state) || (i.lastOperation && isOpLive(i.lastOperation.status)),
    ),
  );
const serverBusy = (v: ServerPluginsView) => v.installations.some((i) => busyStates.has(i.state));
const dbBusy = (v: ServerDatabasesView) =>
  v.instances.some((i) =>
    i.managedDatabases.some(
      (d) =>
        d.status === 'creating' ||
        d.status === 'dropping' ||
        (d.pendingOperation &&
          (d.pendingOperation.status === 'queued' || d.pendingOperation.status === 'running')),
    ),
  );

export function useCatalog() {
  const authed = useAuthed();
  return useQuery({
    queryKey: p12k.catalog,
    queryFn: pluginsApi.list,
    enabled: authed,
    staleTime: 15_000,
    retry,
  });
}

export function usePlugin(id: string) {
  const authed = useAuthed();
  return useQuery({
    queryKey: p12k.plugin(id),
    queryFn: () => pluginsApi.get(id),
    enabled: authed && !!id,
    refetchInterval: (q) => (q.state.data && pluginBusy(q.state.data) ? 1500 : 20_000),
    retry,
  });
}

export function usePlan(planId: string | null) {
  const authed = useAuthed();
  return useQuery({
    queryKey: p12k.plan(planId ?? ''),
    queryFn: () => pluginPlansApi.get(planId!),
    enabled: authed && !!planId,
    refetchInterval: (q) => (q.state.data && planLive(q.state.data) ? 1000 : 10_000),
    retry,
  });
}

/** GET /plugin-operations/:id for each plan target that has an operation. */
export function useOperations(ids: string[]) {
  const authed = useAuthed();
  return useQueries({
    queries: ids.map((id) => ({
      queryKey: p12k.op(id),
      queryFn: () => pluginOperationsApi.get(id),
      enabled: authed,
      refetchInterval: (q: { state: { data?: { status: Parameters<typeof isOpLive>[0] } } }) =>
        !q.state.data || isOpLive(q.state.data.status) ? 1000 : false,
      retry,
    })),
  });
}

export function useServerPlugins(serverId: string, enabled = true) {
  const authed = useAuthed();
  return useQuery({
    queryKey: p12k.serverPlugins(serverId),
    queryFn: () => serverSoftwareApi.plugins(serverId),
    enabled: authed && !!serverId && enabled,
    staleTime: 15_000,
    refetchInterval: (q) => (q.state.data && serverBusy(q.state.data) ? 1500 : 30_000),
    retry,
  });
}

export function useServerRuntimes(serverId: string, enabled = true) {
  const authed = useAuthed();
  return useQuery({
    queryKey: p12k.runtimes(serverId),
    queryFn: () => serverSoftwareApi.runtimes(serverId),
    enabled: authed && !!serverId && enabled,
    retry,
  });
}

export function useServerDatabases(serverId: string, enabled = true) {
  const authed = useAuthed();
  return useQuery({
    queryKey: p12k.databases(serverId),
    queryFn: () => serverSoftwareApi.databases(serverId),
    enabled: authed && !!serverId && enabled,
    refetchInterval: (q) => (q.state.data && dbBusy(q.state.data) ? 1200 : 30_000),
    retry,
  });
}

/** GET /servers/:id/databases for many servers (Databases page: no fleet route in the contract). */
export function useFleetDatabases(serverIds: string[]) {
  const authed = useAuthed();
  return useQueries({
    queries: serverIds.map((id) => ({
      queryKey: p12k.databases(id),
      queryFn: () => serverSoftwareApi.databases(id),
      enabled: authed,
      refetchInterval: (q: { state: { data?: ServerDatabasesView } }) =>
        q.state.data && dbBusy(q.state.data) ? 1200 : 30_000,
      retry,
    })),
  });
}
