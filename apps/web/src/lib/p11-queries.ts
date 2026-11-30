'use client';

import { useQuery } from '@tanstack/react-query';
import {
  firewallCloudApi,
  firewallPoliciesApi,
  firewallRolloutsApi,
  firewallServersApi,
} from './api/p11-endpoints';
import { isApiError } from './api/errors';
import type { FirewallRollout, FirewallRolloutDetail } from './api/p11-types';
import { useAuth } from './auth/auth-provider';
import { isRolloutLive } from './p11-gates';

export const p11k = {
  all: ['firewall'] as const,
  servers: ['firewall', 'servers'] as const,
  server: (id: string) => ['firewall', 'servers', id] as const,
  policies: ['firewall', 'policies'] as const,
  policy: (id: string) => ['firewall', 'policies', id] as const,
  diff: (id: string, from: number, to: number) =>
    ['firewall', 'policies', id, 'diff', from, to] as const,
  rollouts: ['firewall', 'rollouts'] as const,
  rollout: (id: string) => ['firewall', 'rollouts', id] as const,
  cloud: ['firewall', 'cloud'] as const,
};

const retry = (n: number, e: unknown) =>
  n < 1 && !(isApiError(e) && [401, 403, 404, 409, 422, 429].includes(e.status));

function useAuthed() {
  const { status } = useAuth();
  return status === 'authenticated';
}

const busy = (r: FirewallRollout | FirewallRolloutDetail) =>
  isRolloutLive(r.status) ||
  ('targets' in r && r.targets.some((t) => t.status === 'applying' || t.status === 'verifying'));

/** GET /firewall/servers/:id: the full per-server view (server detail → Firewall). */
export function useFirewallServer(serverId: string, enabled = true) {
  const authed = useAuthed();
  return useQuery({
    queryKey: p11k.server(serverId),
    queryFn: () => firewallServersApi.get(serverId),
    enabled: authed && !!serverId && enabled,
    refetchInterval: 30_000,
    retry,
  });
}

/** GET /firewall/servers: fleet summaries in one request (Firewall → Servers, server cards). */
export function useFirewallServerSummaries() {
  const authed = useAuthed();
  return useQuery({
    queryKey: p11k.servers,
    queryFn: () => firewallServersApi.list(),
    enabled: authed,
    refetchInterval: 30_000,
    retry,
  });
}

export function useFirewallPolicies() {
  const authed = useAuthed();
  return useQuery({
    queryKey: p11k.policies,
    queryFn: () => firewallPoliciesApi.list(),
    enabled: authed,
    retry,
  });
}

export function useFirewallPolicy(id: string | null) {
  const authed = useAuthed();
  return useQuery({
    queryKey: p11k.policy(id ?? ''),
    queryFn: () => firewallPoliciesApi.get(id!),
    enabled: authed && !!id,
    retry,
  });
}

export function usePolicyVersion(id: string, version: number | null) {
  const authed = useAuthed();
  return useQuery({
    queryKey: ['firewall', 'policies', id, 'v', version ?? 0] as const,
    queryFn: () => firewallPoliciesApi.version(id, version!),
    enabled: authed && !!id && !!version,
    staleTime: Infinity, // versions are immutable
    retry,
  });
}

export function usePolicyDiff(id: string, from: number | null, to: number | null) {
  const authed = useAuthed();
  return useQuery({
    queryKey: p11k.diff(id, from ?? 0, to ?? 0),
    queryFn: () => firewallPoliciesApi.diff(id, from!, to!),
    enabled: authed && !!id && !!from && !!to && from !== to,
    retry,
  });
}

export function useFirewallRollouts() {
  const authed = useAuthed();
  return useQuery({
    queryKey: p11k.rollouts,
    queryFn: () => firewallRolloutsApi.list(),
    enabled: authed,
    refetchInterval: (q) => ((q.state.data ?? []).some(busy) ? 1500 : 15_000),
    retry,
  });
}

export function useFirewallRollout(id: string) {
  const authed = useAuthed();
  return useQuery({
    queryKey: p11k.rollout(id),
    queryFn: () => firewallRolloutsApi.get(id),
    enabled: authed && !!id,
    refetchInterval: (q) => (q.state.data && busy(q.state.data) ? 1000 : 10_000),
    retry,
  });
}

export function useCloudFirewalls() {
  const authed = useAuthed();
  return useQuery({
    queryKey: p11k.cloud,
    queryFn: firewallCloudApi.list,
    enabled: authed,
    retry,
  });
}
