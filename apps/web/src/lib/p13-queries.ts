'use client';

import { useQueries, useQuery } from '@tanstack/react-query';
import { approvalsApi, mcpApi } from './api/p13-endpoints';
import type { Query } from './api/client';
import { isApiError } from './api/errors';
import { jobOutcome } from './p13-gates';
import { useAuth } from './auth/auth-provider';

/** Query keys. No key ever holds a client secret: create/rotate responses are not cached. */
export const p13k = {
  all: ['p13'] as const,
  info: ['p13', 'server-info'] as const,
  clients: ['p13', 'clients'] as const,
  tools: ['p13', 'tools'] as const,
  toolsFor: (clientId: string) => ['p13', 'tools', clientId] as const,
  policies: ['p13', 'policies'] as const,
  invocations: (q: Query) => ['p13', 'invocations', q] as const,
  invocation: (id: string) => ['p13', 'invocation', id] as const,
  jobs: ['p13', 'jobs'] as const,
  timeline: (deploymentId: string) => ['p13', 'timeline', deploymentId] as const,
  approvals: (q: Query) => ['approvals', q] as const,
  approval: (id: string) => ['approvals', 'one', id] as const,
};

const retry = (n: number, e: unknown) =>
  n < 1 && !(isApiError(e) && [401, 403, 404, 409, 422, 429].includes(e.status));

function useAdmin() {
  const { status, can } = useAuth();
  return status === 'authenticated' && can('ai.admin');
}

export function useMcpServerInfo() {
  const ok = useAdmin();
  return useQuery({ queryKey: p13k.info, queryFn: mcpApi.serverInfo, enabled: ok, retry });
}

export function useMcpClients() {
  const ok = useAdmin();
  return useQuery({
    queryKey: p13k.clients,
    queryFn: mcpApi.clients,
    enabled: ok,
    refetchInterval: 30_000,
    retry,
  });
}

export function useMcpTools() {
  const ok = useAdmin();
  return useQuery({
    queryKey: p13k.tools,
    queryFn: () => mcpApi.tools(),
    enabled: ok,
    staleTime: 60_000,
    retry,
  });
}

export function useAiPolicies() {
  const ok = useAdmin();
  return useQuery({
    queryKey: p13k.policies,
    queryFn: () => mcpApi.policies(),
    enabled: ok,
    retry,
  });
}

export function useInvocations(q: Query) {
  const ok = useAdmin();
  return useQuery({
    queryKey: p13k.invocations(q),
    queryFn: () => mcpApi.invocations(q),
    enabled: ok,
    refetchInterval: 15_000,
    retry,
  });
}

export function useInvocation(id: string | null) {
  const ok = useAdmin();
  return useQuery({
    queryKey: p13k.invocation(id ?? ''),
    queryFn: () => mcpApi.invocation(id!),
    enabled: ok && !!id,
    retry,
  });
}

/** `allowed` per tool for each client (GET /mcp/tools?clientId=). */
export function useToolAllowances(clientIds: string[]) {
  const ok = useAdmin();
  return useQueries({
    queries: clientIds.map((id) => ({
      queryKey: p13k.toolsFor(id),
      queryFn: () => mcpApi.tools(id),
      enabled: ok,
      staleTime: 60_000,
      retry,
    })),
  });
}

export interface AiJobRow {
  deploymentId: string;
  clientId: string;
  clientName: string | null;
  tool: string;
  createdAt: string;
}

/**
 * AI-requested deployments: the deployment create/rollback tool calls that produced a deployment
 * (GET /mcp/invocations?tool[in]=…), newest first, one row per deployment.
 */
export function useAiJobs() {
  const ok = useAdmin();
  return useQuery({
    queryKey: p13k.jobs,
    queryFn: async (): Promise<AiJobRow[]> => {
      const r = await mcpApi.invocations({
        'tool[in]': 'w3_deployment_create,w3_deployment_rollback',
        outcome: 'ok',
        limit: 100,
        sort: 'created_at',
        order: 'desc',
      });
      const seen = new Set<string>();
      return r.items
        .filter((x) => x.resourceId && !seen.has(x.resourceId) && !!seen.add(x.resourceId))
        .map((x) => ({
          deploymentId: x.resourceId!,
          clientId: x.clientId,
          clientName: x.clientName,
          tool: x.tool,
          createdAt: x.createdAt,
        }));
    },
    enabled: ok,
    refetchInterval: 20_000,
    retry,
  });
}

export function useAiTimeline(deploymentId: string | null) {
  const ok = useAdmin();
  return useQuery({
    queryKey: p13k.timeline(deploymentId ?? ''),
    queryFn: () => mcpApi.timeline(deploymentId!),
    enabled: ok && !!deploymentId,
    refetchInterval: (q) =>
      q.state.data && jobOutcome(q.state.data.entries) === 'in_progress' ? 1_500 : false,
    retry,
  });
}

export function useApprovals(q: Query) {
  const { status, can } = useAuth();
  return useQuery({
    queryKey: p13k.approvals(q),
    queryFn: () => approvalsApi.list(q),
    enabled: status === 'authenticated' && can('apps.read'),
    refetchInterval: 15_000,
    retry,
  });
}
