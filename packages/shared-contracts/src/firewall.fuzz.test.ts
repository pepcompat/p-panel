/**
 * P11 firewall contract: strict rule schema (no raw nft/ufw text), CIDR / port parsing, effective-rule
 * precedence, first-match simulation and the preflight validator. Deterministic unit cases first,
 * then property tests (fast-check).
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  buildProtectedFlows,
  canonicalCidr,
  chooseHostBackend,
  cidrContains,
  createFirewallAssignmentSchema,
  createFirewallVersionSchema,
  diffFirewallRules,
  evaluateFirewallPlan,
  FIREWALL_BACKEND_CAPABILITIES,
  firewallApplyParams,
  firewallRuleSchema,
  heartbeatFirewallSchema,
  heartbeatSchema,
  JOB_TYPES,
  mergeEffectiveRules,
  parseCidr,
  parsePortSpec,
  requiredAcknowledgements,
  resolveFirewallRules,
  ruleCovers,
  simulateFirewallFlow,
  type FirewallPolicyLayer,
  type FirewallRule,
  type ResolvedFirewallRule,
} from './index';
import { NUM_RUNS } from './fuzz-helpers.fuzz.test';

const S1 = '0190a6b8-1111-7000-8000-000000000001';
const G1 = '0190a6b8-1111-7000-8000-0000000000g1'.replace('g1', 'a1');
const CENTER = ['172.30.0.1/32'];

const sshFlows = buildProtectedFlows({
  gatewayEndpoints: [{ host: '172.30.0.10', port: 4443, path: 'public' }],
  sshEndpoints: [{ host: '172.30.0.21', port: 22, path: 'private' }],
  centerSourceCidrs: CENTER,
});

function rule(r: Partial<FirewallRule> & { id: string }): FirewallRule {
  return firewallRuleSchema.parse({ direction: 'in', action: 'allow', protocol: 'tcp', ...r });
}

function layer(
  over: Partial<FirewallPolicyLayer> & Pick<FirewallPolicyLayer, 'policyId' | 'rules'>,
): FirewallPolicyLayer {
  return {
    policyName: over.policyId,
    versionId: S1,
    version: 1,
    scopeType: 'environment',
    scopeId: 'production',
    priority: 100,
    defaults: { inbound: 'accept', outbound: 'accept' },
    ...over,
  };
}

describe('cidr + ports', () => {
  it('parses and canonicalizes', () => {
    expect(canonicalCidr('10.0.0.1')).toBe('10.0.0.1/32');
    expect(canonicalCidr('10.0.0.0/8')).toBe('10.0.0.0/8');
    expect(canonicalCidr('10.0.0.5/24')).toBeNull(); // host bits
    expect(canonicalCidr('010.0.0.1')).toBeNull();
    expect(canonicalCidr('2001:DB8::/32')).toBe('2001:db8::/32');
    expect(canonicalCidr('::')).toBe('::/128');
    expect(canonicalCidr('::ffff:1.2.3.4')).toBe('::ffff:102:304/128');
    expect(canonicalCidr('1::2::3')).toBeNull();
    expect(canonicalCidr('10.0.0.0/33')).toBeNull();
    expect(canonicalCidr('fe80::1%eth0')).toBeNull();
    expect(cidrContains(parseCidr('10.0.0.0/8')!, parseCidr('10.1.2.3')!)).toBe(true);
    expect(cidrContains(parseCidr('10.1.2.3')!, parseCidr('10.0.0.0/8')!)).toBe(false);
  });
  it('port specs', () => {
    expect(parsePortSpec('22')).toEqual([[22, 22]]);
    expect(parsePortSpec('80,443')).toEqual([
      [80, 80],
      [443, 443],
    ]);
    expect(parsePortSpec('8000-8100')).toEqual([[8000, 8100]]);
    for (const bad of ['0', '65536', '100-50', '022', '1,2,3,4,5,6,7,8,9,10,11', '', '22;', '22 '])
      expect(parsePortSpec(bad)).toBeNull();
  });
});

describe('rule schema', () => {
  it('rejects raw nft syntax in comment / interface and unknown keys', () => {
    for (const comment of ['ok; drop', 'x"y', 'tcp dport 22 accept\n', '$(id)', '{ }'])
      expect(firewallRuleSchema.safeParse({ ...rule({ id: 'a' }), comment }).success).toBe(false);
    for (const iface of ['eth0;', 'eth 0', 'a'.repeat(16), '..', '$x'])
      expect(firewallRuleSchema.safeParse({ ...rule({ id: 'a' }), interface: iface }).success).toBe(
        false,
      );
    expect(
      firewallRuleSchema.safeParse({ ...rule({ id: 'a' }), raw: 'tcp dport 22 drop' }).success,
    ).toBe(false);
    expect(firewallRuleSchema.safeParse({ ...rule({ id: 'a' }), id: 'A' }).success).toBe(false);
  });
  it('ports only for tcp/udp; sources only inbound', () => {
    expect(
      firewallRuleSchema.safeParse({
        id: 'a',
        direction: 'in',
        action: 'allow',
        protocol: 'icmp',
        ports: '1',
      }).success,
    ).toBe(false);
    expect(
      firewallRuleSchema.safeParse({
        id: 'a',
        direction: 'out',
        action: 'allow',
        protocol: 'tcp',
        sources: [{ kind: 'any' }],
      }).success,
    ).toBe(false);
  });
  it('version: unique ids, ≤ 200 rules', () => {
    expect(
      createFirewallVersionSchema.safeParse({ rules: [rule({ id: 'a' }), rule({ id: 'a' })] })
        .success,
    ).toBe(false);
    const many = Array.from({ length: 201 }, (_, i) => rule({ id: `r${i}` }));
    expect(createFirewallVersionSchema.safeParse({ rules: many }).success).toBe(false);
    expect(createFirewallVersionSchema.parse({ rules: [] }).defaults).toEqual({
      inbound: 'accept',
      outbound: 'accept',
    });
  });
  it('assignment scope ids', () => {
    expect(
      createFirewallAssignmentSchema.safeParse({ scopeType: 'environment', scopeId: 'production' })
        .success,
    ).toBe(true);
    expect(
      createFirewallAssignmentSchema.safeParse({ scopeType: 'environment', scopeId: 'prod' })
        .success,
    ).toBe(false);
    expect(
      createFirewallAssignmentSchema.safeParse({ scopeType: 'server', scopeId: 'x' }).success,
    ).toBe(false);
  });
});

describe('backend detection', () => {
  it('ufw if active, else nftables, else none', () => {
    expect(
      chooseHostBackend({ ufw: { available: true, active: true }, nftables: { available: true } }),
    ).toBe('ufw');
    expect(
      chooseHostBackend({ ufw: { available: true, active: false }, nftables: { available: true } }),
    ).toBe('nftables');
    expect(chooseHostBackend({ ufw: null, nftables: { available: false } })).toBeNull();
    expect(chooseHostBackend(null)).toBeNull();
  });
});

describe('effective rules (§1 precedence)', () => {
  it('baseline, then server > group > environment, then priority, then rule order', () => {
    const env = layer({
      policyId: 'env',
      scopeType: 'environment',
      rules: [rule({ id: 'x', ports: '1' })],
    });
    const grp = layer({
      policyId: 'grp',
      scopeType: 'group',
      priority: 1,
      rules: [rule({ id: 'y', ports: '2' })],
    });
    const srvB = layer({
      policyId: 'srvb',
      scopeType: 'server',
      priority: 50,
      rules: [rule({ id: 'z', ports: '3' })],
    });
    const srvA = layer({
      policyId: 'srva',
      scopeType: 'server',
      priority: 10,
      defaults: { inbound: 'drop', outbound: 'accept' },
      rules: [rule({ id: 'x', ports: '4' }), rule({ id: 'w', ports: '5' })],
    });
    const m = mergeEffectiveRules([env, grp, srvB, srvA], { backend: 'nftables' });
    expect(m.rules.slice(0, 4).every((r) => r.origin === 'baseline')).toBe(true);
    expect(m.rules.slice(4).map((r) => r.policyId)).toEqual(['srva', 'srva', 'srvb', 'grp', 'env']);
    // colliding ids get unique keys
    expect(new Set(m.rules.map((r) => r.key)).size).toBe(m.rules.length);
    expect(m.defaults).toEqual({ inbound: 'drop', outbound: 'accept' });
    expect(m.defaultsFrom).toBe('srva');
  });
  it('a policy reached twice counts once at its highest scope; do_cloud has no baseline', () => {
    const a = layer({ policyId: 'p', scopeType: 'environment', rules: [rule({ id: 'a' })] });
    const b = layer({ policyId: 'p', scopeType: 'server', rules: [rule({ id: 'a' })] });
    const m = mergeEffectiveRules([a, b], { backend: 'do_cloud' });
    expect(m.rules).toHaveLength(1);
    expect(m.layers[0]!.scopeType).toBe('server');
    expect(mergeEffectiveRules([]).defaults).toEqual({ inbound: 'accept', outbound: 'accept' });
  });
});

describe('address resolution', () => {
  it('server / group / center → literal cidrs; unknown → unresolved', () => {
    const rules = [
      rule({ id: 'a', sources: [{ kind: 'server', serverId: S1 }] }),
      rule({ id: 'b', sources: [{ kind: 'group', groupId: G1 }, { kind: 'center' }] }),
      rule({ id: 'c', sources: [{ kind: 'center' }] }),
    ];
    const r = resolveFirewallRules(rules, {
      servers: { [S1]: ['10.0.0.2', 'bogus'] },
      center: null,
    });
    expect(r.rules.map((x) => x.id)).toEqual(['a']);
    expect(r.rules[0]!.sources).toEqual([{ kind: 'cidr', value: '10.0.0.2/32' }]);
    expect(r.unresolved.map((u) => `${u.ruleId}:${u.address.kind}`)).toEqual([
      'b:group',
      'b:center',
      'c:center',
    ]);
  });
});

describe('simulation + preflight', () => {
  const allowSshCenter = rule({ id: 'ssh', ports: '22', sources: [{ kind: 'center' }] });
  const book = { center: CENTER };

  it('T1: default-deny without SSH allow → LOCKOUT_SSH (blocking, critical)', () => {
    const res = evaluateFirewallPlan({
      effectiveRules: [rule({ id: 'web', ports: '80,443' })],
      defaults: { inbound: 'drop', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: sshFlows,
      context: { addressBook: book },
    });
    expect(res.blocking).toBe(true);
    expect(res.risk).toBe('critical');
    expect(res.findings.map((f) => f.code)).toContain('LOCKOUT_SSH');
  });

  it('explicit deny of SSH from the Center is caught even with accept defaults', () => {
    const res = evaluateFirewallPlan({
      effectiveRules: [rule({ id: 'nossh', action: 'deny', ports: '22' })],
      defaults: { inbound: 'accept', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: sshFlows,
    });
    const f = res.findings.find((x) => x.code === 'LOCKOUT_SSH');
    expect(f?.ruleId).toBe('nossh');
  });

  it('egress deny to the Center gateway → LOCKOUT_CENTER_PATH', () => {
    const res = evaluateFirewallPlan({
      effectiveRules: [
        allowSshCenter,
        rule({
          id: 'noout',
          direction: 'out',
          action: 'deny',
          ports: '4443',
          destinations: [{ kind: 'cidr', value: '172.30.0.0/24' }],
        }),
      ],
      defaults: { inbound: 'accept', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: sshFlows,
      context: { addressBook: book },
    });
    expect(res.findings.map((f) => f.code)).toEqual(['LOCKOUT_CENTER_PATH']);
  });

  it('a partially overlapping deny still blocks (conservative); a partial allow does not allow', () => {
    const flows = buildProtectedFlows({
      sshEndpoints: [{ host: '10.0.0.1', port: 22 }],
      centerSourceCidrs: ['10.9.0.0/16'],
    });
    const deny = evaluateFirewallPlan({
      effectiveRules: [
        rule({
          id: 'd',
          action: 'deny',
          ports: '22',
          sources: [{ kind: 'cidr', value: '10.9.1.0/24' }],
        }),
      ],
      defaults: { inbound: 'accept', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: flows,
    });
    expect(deny.blocking).toBe(true);
    const allow = evaluateFirewallPlan({
      effectiveRules: [
        rule({ id: 'a', ports: '22', sources: [{ kind: 'cidr', value: '10.9.1.0/24' }] }),
      ],
      defaults: { inbound: 'drop', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: flows,
    });
    expect(allow.findings.map((f) => f.code)).toContain('LOCKOUT_SSH');
  });

  it('valid policy: no blocking findings; interface-bound allow does not count for unknown iface', () => {
    const ok = evaluateFirewallPlan({
      effectiveRules: mergeEffectiveRules(
        [
          layer({
            policyId: 'p',
            defaults: { inbound: 'drop', outbound: 'accept' },
            rules: [allowSshCenter],
          }),
        ],
        { backend: 'nftables' },
      ).rules,
      defaults: { inbound: 'drop', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: sshFlows,
      context: { addressBook: book },
    });
    expect(ok.blocking).toBe(false);
    const ifaceOnly = evaluateFirewallPlan({
      effectiveRules: [rule({ id: 'ssh', ports: '22', interface: 'eth1' })],
      defaults: { inbound: 'drop', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: sshFlows,
    });
    expect(ifaceOnly.blocking).toBe(true);
  });

  it('capabilities: ufw cannot set defaults; do_cloud has no deny / interfaces, implicit deny', () => {
    const ufw = evaluateFirewallPlan({
      effectiveRules: [allowSshCenter],
      defaults: { inbound: 'drop', outbound: 'accept' },
      backend: 'ufw',
      protectedFlows: [],
      context: { addressBook: book },
    });
    expect(ufw.findings.map((f) => f.code)).toEqual(['CAPABILITY_UNSUPPORTED']);
    const doc = evaluateFirewallPlan({
      effectiveRules: [
        rule({ id: 'd', action: 'deny', ports: '25' }),
        rule({ id: 'i', ports: '22', interface: 'eth0' }),
      ],
      defaults: { inbound: 'accept', outbound: 'accept' },
      backend: 'do_cloud',
      protectedFlows: sshFlows,
    });
    const codes = doc.findings.map((f) => f.code);
    expect(codes.filter((c) => c === 'CAPABILITY_UNSUPPORTED')).toHaveLength(2);
    // implicit deny: nothing allows egress to the Center
    expect(codes).toContain('LOCKOUT_CENTER_PATH');
    expect(FIREWALL_BACKEND_CAPABILITIES.do_cloud.deny).toBe(false);
  });

  it('drift, backend, address findings are blocking', () => {
    const r = evaluateFirewallPlan({
      effectiveRules: [rule({ id: 'g', sources: [{ kind: 'group', groupId: G1 }] })],
      defaults: { inbound: 'accept', outbound: 'accept' },
      backend: null,
      protectedFlows: [],
      context: { drift: true, driftReviewed: false },
    });
    expect(r.findings.map((f) => f.code).sort()).toEqual([
      'ADDRESS_UNRESOLVED',
      'BACKEND_UNAVAILABLE',
      'DRIFT_UNREVIEWED',
    ]);
    const reviewed = evaluateFirewallPlan({
      effectiveRules: [],
      defaults: { inbound: 'accept', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: [],
      context: { drift: true, driftReviewed: true },
    });
    expect(reviewed.blocking).toBe(false);
  });

  it('high / medium / low findings', () => {
    const r = evaluateFirewallPlan({
      effectiveRules: [
        allowSshCenter,
        rule({ id: 'pg', ports: '5432' }),
        rule({ id: 'pg2', ports: '5432', sources: [{ kind: 'cidr', value: '10.0.0.0/8' }] }),
        rule({ id: 'blockweb', action: 'deny', ports: '443' }),
      ],
      defaults: { inbound: 'accept', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: buildProtectedFlows({ hasWeb: true }),
      context: { addressBook: book },
    });
    const codes = r.findings.map((f) => f.code);
    expect(codes).toContain('DB_PORT_PUBLIC');
    expect(codes).toContain('WEB_PORT_BLOCKED');
    expect(codes).toContain('RULE_SHADOWED');
    expect(codes).toContain('BROAD_SOURCE');
    expect(r.risk).toBe('high');
    expect(r.blocking).toBe(false);
    expect(requiredAcknowledgements(r.findings)).toEqual(['DB_PORT_PUBLIC', 'WEB_PORT_BLOCKED']);
    const dd = evaluateFirewallPlan({
      effectiveRules: [],
      defaults: { inbound: 'drop', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: [],
    });
    expect(dd.findings.map((f) => f.code)).toEqual(['DEFAULT_DENY_NO_ALLOW']);
  });

  it('NO_CHANGE when the observed rules equal the desired ones', () => {
    const desired: ResolvedFirewallRule[] = [
      {
        id: 'ssh',
        direction: 'in',
        action: 'allow',
        protocol: 'tcp',
        ports: '22',
        sources: [{ kind: 'cidr', value: '172.30.0.1/32' }],
      },
    ];
    const r = evaluateFirewallPlan({
      effectiveRules: [allowSshCenter],
      defaults: { inbound: 'accept', outbound: 'accept' },
      backend: 'nftables',
      protectedFlows: [],
      context: {
        addressBook: book,
        observedRules: desired,
        observedDefaults: { inbound: 'accept', outbound: 'accept' },
      },
    });
    expect(r.findings.map((f) => f.code)).toEqual(['NO_CHANGE']);
    expect(r.risk).toBe('low');
  });

  it('first match wins', () => {
    const rules: ResolvedFirewallRule[] = [
      {
        id: 'a',
        direction: 'in',
        action: 'deny',
        protocol: 'tcp',
        ports: '22',
        sources: [{ kind: 'cidr', value: '10.0.0.0/8' }],
      },
      { id: 'b', direction: 'in', action: 'allow', protocol: 'tcp', ports: '22' },
    ];
    const d = { inbound: 'drop', outbound: 'accept' } as const;
    expect(
      simulateFirewallFlow(rules, d, {
        direction: 'in',
        protocol: 'tcp',
        port: 22,
        peer: '10.1.1.1',
      }).matchedRuleId,
    ).toBe('a');
    expect(
      simulateFirewallFlow(rules, d, {
        direction: 'in',
        protocol: 'tcp',
        port: 22,
        peer: '11.1.1.1',
      }).verdict,
    ).toBe('allow');
    expect(
      simulateFirewallFlow(rules, d, {
        direction: 'in',
        protocol: 'udp',
        port: 22,
        peer: '11.1.1.1',
      }),
    ).toEqual({
      verdict: 'deny',
      matchedKey: null,
      matchedRuleId: null,
    });
  });
});

describe('diff', () => {
  it('added / removed / changed / moved', () => {
    const a = [
      rule({ id: 'a', ports: '1' }),
      rule({ id: 'b', ports: '2' }),
      rule({ id: 'c', ports: '3' }),
    ];
    const b = [
      rule({ id: 'c', ports: '3' }),
      rule({ id: 'b', ports: '22' }),
      rule({ id: 'd', ports: '4' }),
    ];
    const d = diffFirewallRules(a, b);
    expect(d.added.map((r) => r.id)).toEqual(['d']);
    expect(d.removed.map((r) => r.id)).toEqual(['a']);
    expect(d.changed).toEqual([expect.objectContaining({ id: 'b', fields: ['ports'] })]);
    expect(d.moved).toEqual(['c']);
  });
});

describe('agent job + heartbeat contracts', () => {
  it('firewall jobs are allowlisted; apply accepts literal addresses only', () => {
    for (const t of ['firewall.inspect', 'firewall.apply', 'firewall.confirm', 'firewall.rollback'])
      expect(t in JOB_TYPES).toBe(true);
    const base = {
      applyId: S1,
      backend: 'nftables',
      rules: [
        {
          id: 'a',
          direction: 'in',
          action: 'allow',
          protocol: 'tcp',
          ports: '22',
          sources: [{ kind: 'cidr', value: '10.0.0.1' }],
        },
      ],
      defaults: { inbound: 'drop', outbound: 'accept' },
      expectedPpanelSha256: null,
      rollbackAfterSec: 60,
      center: { probeUrl: 'https://172.30.0.10:4443/agent/v1/ping' },
    };
    expect(firewallApplyParams.parse(base).rules[0]!.sources![0]).toEqual({
      kind: 'cidr',
      value: '10.0.0.1/32',
    });
    const sym = { ...base, rules: [{ ...base.rules[0], sources: [{ kind: 'center' }] }] };
    expect(firewallApplyParams.safeParse(sym).success).toBe(false);
    expect(firewallApplyParams.safeParse({ ...base, backend: 'do_cloud' }).success).toBe(false);
    expect(firewallApplyParams.safeParse({ ...base, rollbackAfterSec: 10 }).success).toBe(false);
    expect(
      firewallApplyParams.safeParse({ ...base, center: { probeUrl: 'http://x/ping' } }).success,
    ).toBe(false);
  });
  it('heartbeat firewall block is lenient (malformed → ignored, null lists → [])', () => {
    const hb = {
      seq: 1,
      sentAt: new Date().toISOString(),
      agentVersion: '0.8.0',
    };
    expect(heartbeatSchema.parse({ ...hb, firewall: 'garbage' }).firewall).toBeUndefined();
    const ok = heartbeatSchema.parse({
      ...hb,
      firewall: {
        pending: null,
        outcomes: [
          { applyId: S1, status: 'rolled_back', reason: 'DEADLINE', at: '2026-11-30T00:00:00Z' },
        ],
      },
    });
    expect(ok.firewall?.pending).toEqual([]);
    expect(ok.firewall?.outcomes[0]!.status).toBe('rolled_back');
    const mixed = heartbeatFirewallSchema.parse({
      outcomes: [
        { applyId: 'x', status: 'a', at: '' },
        { applyId: S1, status: 'committed', at: '2026-11-30T00:00:00Z' },
      ],
      pending: 'garbage',
    });
    expect(mixed.outcomes.map((o) => o.applyId)).toEqual([S1]);
    expect(mixed.pending).toEqual([]);
  });
});

// ---------------------------------------------------------------- property tests

const nasty = fc.oneof(
  fc.string({ unit: 'binary', maxLength: 120 }),
  fc.string({
    unit: fc.constantFrom(...'abzAZ09.-_/:;{}$ "\'\n\r\t\0*@[]%\\#?&=,|`'.split('')),
    maxLength: 70,
  }),
);
const v4 = fc.ipV4();
const cidr4 = fc
  .tuple(fc.integer({ min: 0, max: 0xffffffff }), fc.integer({ min: 0, max: 32 }))
  .map(([n, bits]) => {
    const masked = bits === 0 ? 0 : (n >>> (32 - bits)) << (32 - bits);
    const u = masked >>> 0;
    return `${u >>> 24}.${(u >>> 16) & 255}.${(u >>> 8) & 255}.${u & 255}/${bits}`;
  });

const ruleArb: fc.Arbitrary<unknown> = fc.record(
  {
    id: fc.oneof(fc.stringMatching(/^[a-z0-9-]{1,40}$/), nasty),
    direction: fc.constantFrom('in', 'out'),
    action: fc.constantFrom('allow', 'deny'),
    protocol: fc.constantFrom('tcp', 'udp', 'icmp', 'any'),
    ports: fc.oneof(fc.constantFrom('22', '80,443', '8000-8100', '5432'), nasty),
    sources: fc.array(
      fc.oneof(
        fc.constant({ kind: 'any' }),
        cidr4.map((value) => ({ kind: 'cidr', value })),
        nasty.map((value) => ({ kind: 'cidr', value })),
        fc.constant({ kind: 'center' }),
      ),
      { minLength: 1, maxLength: 3 },
    ),
    interface: fc.oneof(fc.constantFrom('eth0', 'lo', 'ens3'), nasty),
    comment: nasty,
  },
  { requiredKeys: ['id', 'direction', 'action', 'protocol'] },
);

describe('property: schema trust boundary', () => {
  it('accepted rules carry no shell / nft metacharacters in any free-text field', () => {
    fc.assert(
      fc.property(ruleArb, (input) => {
        const r = firewallRuleSchema.safeParse(input);
        if (!r.success) return;
        const d = r.data;
        expect(d.id).toMatch(/^[a-z0-9-]{1,40}$/);
        if (d.comment !== undefined) expect(d.comment).toMatch(/^[A-Za-z0-9 ._:-]{0,64}$/);
        if (d.interface !== undefined) expect(d.interface).toMatch(/^[a-zA-Z0-9_.-]{1,15}$/);
        if (d.ports !== undefined) expect(d.ports).toMatch(/^[0-9,-]+$/);
        for (const a of [...(d.sources ?? []), ...(d.destinations ?? [])])
          if (a.kind === 'cidr') expect(a.value).toMatch(/^[0-9a-f:.]+\/\d{1,3}$/);
        const strings = [d.id, d.comment, d.interface, d.ports].filter(
          (x): x is string => x !== undefined,
        );
        for (const x of strings) expect(/[;{}$"'`|\\\n\r\0]/.test(x)).toBe(false);
      }),
      { numRuns: NUM_RUNS },
    );
  });

  it('cidr canonicalization is idempotent and parse-consistent', () => {
    fc.assert(
      fc.property(fc.oneof(v4, fc.ipV6(), cidr4, nasty), (s) => {
        const c = canonicalCidr(s);
        if (c === null) return;
        expect(canonicalCidr(c)).toBe(c);
        expect(cidrContains(parseCidr(c)!, parseCidr(c)!)).toBe(true);
      }),
      { numRuns: NUM_RUNS },
    );
  });

  it('port specs: accepted ⇒ every range within 1..65535 and ≤ 10 items', () => {
    fc.assert(
      fc.property(
        fc.oneof(
          nasty,
          fc
            .array(fc.integer({ min: -5, max: 70000 }), { minLength: 1, maxLength: 12 })
            .map((a) => a.join(',')),
        ),
        (s) => {
          const p = parsePortSpec(s);
          if (!p) return;
          expect(p.length).toBeLessThanOrEqual(10);
          for (const [lo, hi] of p) {
            expect(lo).toBeGreaterThanOrEqual(1);
            expect(hi).toBeLessThanOrEqual(65535);
            expect(lo).toBeLessThanOrEqual(hi);
          }
        },
      ),
      { numRuns: NUM_RUNS },
    );
  });
});

const simRule: fc.Arbitrary<ResolvedFirewallRule> = fc
  .record({
    id: fc.stringMatching(/^[a-z]{1,6}$/),
    direction: fc.constantFrom('in' as const, 'out' as const),
    action: fc.constantFrom('allow' as const, 'deny' as const),
    protocol: fc.constantFrom('tcp' as const, 'udp' as const, 'any' as const),
    ports: fc.option(fc.constantFrom('22', '22,80', '1-1000', '4443', '443'), { nil: undefined }),
    addrs: fc.option(fc.array(cidr4, { minLength: 1, maxLength: 2 }), { nil: undefined }),
  })
  .map(({ addrs, ports, ...r }) => {
    const out: ResolvedFirewallRule = { ...r };
    if (ports && r.protocol !== 'any') out.ports = ports;
    if (addrs)
      out[r.direction === 'in' ? 'sources' : 'destinations'] = addrs.map((value) => ({
        kind: 'cidr' as const,
        value,
      }));
    return out;
  });

describe('property: simulation + validator', () => {
  it('a plan with no blocking finding never drops a protected flow (simulated independently)', () => {
    fc.assert(
      fc.property(
        fc.array(simRule, { maxLength: 8 }),
        fc.constantFrom('accept' as const, 'drop' as const),
        fc.constantFrom('accept' as const, 'drop' as const),
        v4,
        (rules, inbound, outbound, center) => {
          const uniq = rules.map((r, i) => ({ ...r, id: `${r.id}-${i}` }));
          const flows = buildProtectedFlows({
            gatewayEndpoints: [{ host: '172.30.0.10', port: 4443 }],
            sshEndpoints: [{ host: '172.30.0.21', port: 22 }],
            centerSourceCidrs: [`${center}/32`],
          });
          const res = evaluateFirewallPlan({
            effectiveRules: uniq,
            defaults: { inbound, outbound },
            backend: 'nftables',
            protectedFlows: flows,
          });
          const dropped = flows.some((f) =>
            f.peers.some(
              (peer) =>
                simulateFirewallFlow(
                  uniq,
                  { inbound, outbound },
                  {
                    direction: f.direction,
                    protocol: 'tcp',
                    port: f.port,
                    peer,
                  },
                ).verdict === 'deny',
            ),
          );
          if (dropped) expect(res.blocking).toBe(true);
          expect(res.blocking).toBe(res.risk === 'critical');
        },
      ),
      { numRuns: NUM_RUNS },
    );
  });

  it('ruleCovers ⇒ the later rule never decides a matching flow', () => {
    fc.assert(
      fc.property(simRule, simRule, v4, fc.integer({ min: 1, max: 1100 }), (a, b, peer, port) => {
        if (!ruleCovers(a, b)) return;
        const rules = [
          { ...a, id: 'first' },
          { ...b, id: 'second' },
        ];
        const r = simulateFirewallFlow(
          rules,
          { inbound: 'drop', outbound: 'drop' },
          {
            direction: b.direction,
            protocol: 'tcp',
            port,
            peer,
          },
        );
        expect(r.matchedRuleId).not.toBe('second');
      }),
      { numRuns: NUM_RUNS },
    );
  });

  it('merge is deterministic regardless of layer input order', () => {
    fc.assert(
      fc.property(
        fc.array(
          fc.record({
            policyId: fc.constantFrom('a', 'b', 'c', 'd'),
            scopeType: fc.constantFrom('server' as const, 'group' as const, 'environment' as const),
            priority: fc.integer({ min: 0, max: 3 }),
          }),
          { maxLength: 6 },
        ),
        (ls) => {
          const layers = ls.map((l) => layer({ ...l, rules: [rule({ id: `r-${l.policyId}` })] }));
          const m1 = mergeEffectiveRules(layers);
          const m2 = mergeEffectiveRules([...layers].reverse());
          expect(m1.rules.map((r) => r.policyId)).toEqual(m2.rules.map((r) => r.policyId));
          expect(new Set(m1.rules.map((r) => r.key)).size).toBe(m1.rules.length);
        },
      ),
      { numRuns: Math.min(NUM_RUNS, 500) },
    );
  });
});
