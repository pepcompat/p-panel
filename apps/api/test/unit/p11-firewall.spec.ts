/**
 * P11 unit tests: renderer-independent planning helpers (canary order, plan hash / staleness),
 * rollout action state machine, DigitalOcean rendering, config parsing, the shared validator as the
 * API uses it, and the DigitalOcean client's GET-only guarantee (+ the single PUT path).
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  buildProtectedFlows,
  evaluateFirewallPlan,
  type FirewallPreflightResult,
  mergeEffectiveRules,
  resolveFirewallRules,
} from '@ppanel/shared-contracts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseCidrList } from '../../src/config/config';
import { defaultTcpProbe, renderDoRules } from '../../src/firewall/firewall-common';
import net from 'node:net';
import {
  computePlanHash,
  endpointHostPort,
  FirewallPlanner,
} from '../../src/firewall/firewall-planner';
import { orderTargets, rolloutActions } from '../../src/firewall/rollouts.service';
import { DoClient, ProviderError } from '../../src/network/do-client';

const PF = (risk: FirewallPreflightResult['risk'] = 'low'): FirewallPreflightResult => ({
  risk,
  blocking: risk === 'critical',
  findings: [],
});

describe('canary selection', () => {
  const T = (serverId: string, production: boolean) => ({ serverId, production });
  it('single target: no canary', () => {
    expect(orderTargets([T('a', true)]).map((t) => t.stage)).toEqual(['batch']);
  });
  it('first non-production target is the canary; positions are contiguous', () => {
    const o = orderTargets([T('p1', true), T('d1', false), T('p2', true)]);
    expect(o.map((t) => `${t.serverId}:${t.stage}:${t.position}`)).toEqual([
      'd1:canary:0',
      'p1:batch:1',
      'p2:batch:2',
    ]);
  });
  it('all production → first one; explicit canaryServerIds win', () => {
    expect(orderTargets([T('p1', true), T('p2', true)])[0]!.serverId).toBe('p1');
    const o = orderTargets([T('p1', true), T('p2', true), T('p3', true)], ['p3']);
    expect(o.map((t) => t.serverId)).toEqual(['p3', 'p1', 'p2']);
    expect(o[0]!.stage).toBe('canary');
  });
});

describe('rollout state machine (allowed actions)', () => {
  const tg = (status: string, stage = 'batch', phase: string | null = null) => ({
    status,
    stage,
    phase,
  });
  it('approval gate', () => {
    expect(rolloutActions('awaiting_approval', [tg('pending')])).toEqual(['approve', 'cancel']);
    expect(rolloutActions('ready', [tg('pending')])).toEqual(['start', 'cancel']);
  });
  it('partial failure: retry / restore / resume; never while a target is in flight', () => {
    const partial = [tg('committed', 'canary'), tg('failed'), tg('pending')];
    expect(rolloutActions('partially_applied', partial).sort()).toEqual(
      ['cancel', 'restore', 'resume', 'retry'].sort(),
    );
    const inflight = [tg('committed', 'canary'), tg('verifying'), tg('pending')];
    expect(rolloutActions('partially_applied', inflight)).toEqual(['cancel']);
  });
  it('a failed canary cannot be skipped by resume (retry it first)', () => {
    const r = rolloutActions('failed', [tg('rolled_back', 'canary'), tg('pending')]);
    expect(r).toContain('retry');
    expect(r).not.toContain('resume');
    expect(r).not.toContain('restore');
  });
  it('completed → restore only; restored / restoring → nothing', () => {
    expect(rolloutActions('completed', [tg('committed')])).toEqual(['restore']);
    expect(rolloutActions('restored', [tg('restored')])).toEqual([]);
    expect(rolloutActions('restoring', [tg('restoring', 'batch', 'verify')])).toEqual([]);
  });
});

describe('plan hash / staleness', () => {
  const t1 = {
    backendId: 'b1',
    serverId: 's1',
    effectiveSha256: 'e1',
    observedSha256: 'o1',
    preflight: PF(),
  };
  const t2 = {
    backendId: 'b2',
    serverId: 's2',
    effectiveSha256: 'e2',
    observedSha256: null,
    preflight: PF(),
  };
  it('is order-insensitive across targets', () => {
    expect(computePlanHash('v', [t1, t2])).toBe(computePlanHash('v', [t2, t1]));
  });
  it('changes with the version, an effective ruleset, an observation or the preflight', () => {
    const h = computePlanHash('v', [t1, t2]);
    expect(computePlanHash('v2', [t1, t2])).not.toBe(h);
    expect(computePlanHash('v', [{ ...t1, effectiveSha256: 'eX' }, t2])).not.toBe(h);
    expect(computePlanHash('v', [{ ...t1, observedSha256: 'oX' }, t2])).not.toBe(h);
    expect(computePlanHash('v', [{ ...t1, preflight: PF('high') }, t2])).not.toBe(h);
    expect(computePlanHash('v', [t1])).not.toBe(h);
  });
});

describe('planning helpers', () => {
  it('gateway endpoint host/port', () => {
    expect(endpointHostPort('https://10.0.0.1:4443')).toEqual({ host: '10.0.0.1', port: 4443 });
    expect(endpointHostPort('https://center.example')).toEqual({
      host: 'center.example',
      port: 443,
    });
    expect(endpointHostPort('https://[fd00::1]:4444')).toEqual({ host: 'fd00::1', port: 4444 });
    expect(endpointHostPort('nope')).toBeNull();
  });
  it('effective rules → unique keys as ids → literal resolution (no symbolic address survives)', () => {
    const m = mergeEffectiveRules(
      [
        {
          policyId: 'a',
          versionId: 'va',
          version: 1,
          scopeType: 'server',
          scopeId: 's',
          priority: 1,
          defaults: { inbound: 'drop', outbound: 'accept' },
          rules: [
            {
              id: 'ssh',
              direction: 'in',
              action: 'allow',
              protocol: 'tcp',
              ports: '22',
              sources: [{ kind: 'center' }],
            },
          ],
        },
        {
          policyId: 'b',
          versionId: 'vb',
          version: 1,
          scopeType: 'environment',
          scopeId: 'production',
          priority: 1,
          defaults: { inbound: 'accept', outbound: 'accept' },
          rules: [{ id: 'ssh', direction: 'in', action: 'deny', protocol: 'tcp', ports: '22' }],
        },
      ],
      { backend: 'nftables' },
    );
    const rules = FirewallPlanner.policyRules(m.rules);
    expect(rules.map((r) => r.id)).toEqual(['ssh', 'ssh-p2']);
    const resolved = resolveFirewallRules(rules, { center: ['172.30.0.1/32'] });
    expect(JSON.stringify(resolved.rules)).not.toMatch(/center|server|group/);
    // the server-scoped allow precedes the environment deny → SSH from the Center stays open
    const pf = evaluateFirewallPlan({
      effectiveRules: m.rules,
      defaults: m.defaults,
      backend: 'nftables',
      protectedFlows: buildProtectedFlows({
        sshEndpoints: [{ host: '10.0.0.5', port: 22 }],
        centerSourceCidrs: ['172.30.0.1/32'],
      }),
      context: { addressBook: { center: ['172.30.0.1/32'] } },
    });
    expect(pf.findings.map((f) => f.code)).not.toContain('LOCKOUT_SSH');
  });
  it('config CIDR lists are canonical and strict', () => {
    expect(parseCidrList('X', ' 10.0.0.1, 172.30.0.0/16,10.0.0.1/32 ')).toEqual([
      '10.0.0.1/32',
      '172.30.0.0/16',
    ]);
    expect(() => parseCidrList('X', '10.0.0.0/33')).toThrow(/X/);
    expect(parseCidrList('X', '')).toEqual([]);
  });
});

describe('DigitalOcean rendering', () => {
  it('allow-only, any protocol fans out, comma ports split, any → both families', () => {
    const r = renderDoRules([
      {
        id: 'a',
        direction: 'in',
        action: 'allow',
        protocol: 'tcp',
        ports: '80,443',
        sources: [{ kind: 'any' }],
      },
      {
        id: 'b',
        direction: 'out',
        action: 'allow',
        protocol: 'any',
        destinations: [{ kind: 'cidr', value: '10.0.0.0/8' }],
      },
      { id: 'c', direction: 'in', action: 'deny', protocol: 'tcp', ports: '25' },
    ]);
    expect(r.inbound_rules).toEqual([
      { protocol: 'tcp', ports: '80', sources: { addresses: ['0.0.0.0/0', '::/0'] } },
      { protocol: 'tcp', ports: '443', sources: { addresses: ['0.0.0.0/0', '::/0'] } },
    ]);
    expect(r.outbound_rules).toEqual([
      { protocol: 'tcp', ports: 'all', destinations: { addresses: ['10.0.0.0/8'] } },
      { protocol: 'udp', ports: 'all', destinations: { addresses: ['10.0.0.0/8'] } },
      { protocol: 'icmp', destinations: { addresses: ['10.0.0.0/8'] } },
    ]);
  });
});

describe('DigitalOcean client: GET-only except the firewall PUT path', () => {
  let server: http.Server;
  let base: string;
  const calls: string[] = [];
  beforeAll(async () => {
    server = http.createServer((req, res) => {
      calls.push(`${req.method} ${req.url}`);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));
  const client = (firewallWrite?: boolean) =>
    new DoClient({ apiBase: base, token: 't', timeoutMs: 2000, allowPrivate: true, firewallWrite });

  it('request() refuses every method but GET before opening a socket, even with firewallWrite', async () => {
    calls.length = 0;
    for (const m of ['PUT', 'POST', 'DELETE', 'PATCH', 'get'])
      await expect(client(true).request(m, '/v2/firewalls/abc')).rejects.toBeInstanceOf(
        ProviderError,
      );
    expect(calls).toEqual([]);
    await client(true).get('/v2/firewalls');
    expect(calls).toEqual(['GET /v2/firewalls']);
  });

  it('putFirewall is refused unless the integration enabled firewall writes', async () => {
    calls.length = 0;
    await expect(client().putFirewall('abc', {})).rejects.toThrow(/not enabled/);
    await expect(client(false).putFirewall('abc', {})).rejects.toThrow(/not enabled/);
    expect(calls).toEqual([]);
  });

  it('putFirewall only reaches PUT /v2/firewalls/:id with a strict id', async () => {
    calls.length = 0;
    for (const id of ['../droplets', 'a/b', 'x?y=1', '', 'a'.repeat(65), 'abc%2F..'])
      await expect(client(true).putFirewall(id, {})).rejects.toThrow(/invalid firewall id/);
    expect(calls).toEqual([]);
    await client(true).putFirewall('fw-1234', { name: 'x' });
    expect(calls).toEqual(['PUT /v2/firewalls/fw-1234']);
  });
});

describe('SSH reachability probe reads the banner', () => {
  const serve = (onConn: (s: net.Socket) => void) =>
    new Promise<{ srv: net.Server; port: number }>((r) => {
      const srv = net.createServer(onConn);
      srv.listen(0, '127.0.0.1', () => r({ srv, port: (srv.address() as AddressInfo).port }));
    });
  it('SSH-2.0- banner → ok; accepted connect without a banner → not reachable', async () => {
    const good = await serve((s) => s.write('SSH-2.0-OpenSSH_9.6\r\n'));
    expect(await defaultTcpProbe('127.0.0.1', good.port, 1000)).toEqual({ ok: true });
    good.srv.close();
    const silent = await serve(() => undefined); // like a port publish whose target drops traffic
    expect(await defaultTcpProbe('127.0.0.1', silent.port, 300)).toEqual({
      ok: false,
      error: 'TIMEOUT',
    });
    silent.srv.close();
    const http1 = await serve((s) => s.end('HTTP/1.1 400 Bad Request\r\n\r\n'));
    expect((await defaultTcpProbe('127.0.0.1', http1.port, 1000)).ok).toBe(false);
    http1.srv.close();
  });
});
