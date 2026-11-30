/**
 * P12 plugin contract: strict manifest schema (hostile keys anywhere are rejected), option
 * validation never lets a shell / option-injection value through, canonical JSON is key-order
 * independent, heartbeat plugin facts never fail a heartbeat. Property tests (fast-check).
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  canonicalManifestJson,
  dbPostgresCreateParams,
  heartbeatSchema,
  pluginManifestSchema,
  pluginOperationParams,
  SAFE_OPTION_VALUE_RE,
  validatePluginOptions,
} from './index';
import { NUM_RUNS } from './fuzz-helpers.fuzz.test';

const MANIFEST = {
  schemaVersion: 1,
  id: 'fuzzplug',
  name: 'Fuzz',
  summary: 'Fuzz plugin',
  description: 'Fuzz plugin',
  category: 'security',
  publisher: 'ppanel',
  support: 'verified',
  adapter: 'fail2ban',
  scope: 'host',
  os: [{ id: 'ubuntu', versions: ['24.04'], arch: ['amd64', 'arm64'] }],
  versions: [{ id: 'archive', default: true }],
  options: [
    { key: 'mode', type: 'enum', values: ['a', 'b-1', 'c.2'], default: 'a' },
    { key: 'name', type: 'string', pattern: '^[a-z0-9-]{1,20}$' },
    { key: 'port', type: 'port', default: 8080, min: 1024, max: 65535 },
    { key: 'flag', type: 'boolean', default: false },
  ],
  ports: [{ port: 8080, proto: 'tcp', bind: 'localhost', optionKey: 'port' }],
  dependsOn: [],
  conflicts: { packages: [], plugins: [] },
  services: ['fuzz.service'],
  risk: 'low',
  actions: ['install', 'verify', 'uninstall'],
  verification: 'checks',
  rollback: 'undo',
} as const;

const SHELLISH = fc
  .string({ minLength: 1, maxLength: 40 })
  .filter((s) => /[\s;$`|&<>'"\\(){}*?!#~\n\r]|^-/.test(s));

describe('P12 manifest schema', () => {
  it('the reference manifest is valid', () => {
    expect(pluginManifestSchema.safeParse(MANIFEST).success).toBe(true);
  });

  it('any extra key at the root or in a nested object is rejected', () => {
    const paths: Array<(m: any) => any> = [
      (m) => m,
      (m) => m.options[0],
      (m) => m.versions[0],
      (m) => m.ports[0],
      (m) => m.conflicts,
      (m) => m.os[0],
    ];
    fc.assert(
      fc.property(
        fc.constantFrom(...paths),
        fc
          .string({ minLength: 1, maxLength: 20 })
          .filter((k) => !(k in MANIFEST) && k !== '__proto__'),
        fc.jsonValue(),
        (at, key, value) => {
          const m = JSON.parse(JSON.stringify(MANIFEST));
          const target = at(m);
          if (key in target) return;
          target[key] = value;
          expect(pluginManifestSchema.safeParse(m).success).toBe(false);
        },
      ),
      { numRuns: NUM_RUNS },
    );
  });

  it('canonical JSON does not depend on key order', () => {
    fc.assert(
      fc.property(
        fc.dictionary(fc.string({ maxLength: 8 }), fc.jsonValue(), { maxKeys: 8 }),
        (o) => {
          const reversed = Object.fromEntries(Object.entries(o).reverse());
          expect(canonicalManifestJson(reversed)).toBe(canonicalManifestJson(o));
        },
      ),
      { numRuns: NUM_RUNS },
    );
  });
});

describe('P12 option validation', () => {
  const m = pluginManifestSchema.parse(MANIFEST);

  it('never accepts shell / option-injection strings for enum or string options', () => {
    fc.assert(
      fc.property(SHELLISH, fc.constantFrom('mode', 'name'), (v, key) => {
        expect(validatePluginOptions(m, { [key]: v }).ok).toBe(false);
      }),
      { numRuns: NUM_RUNS },
    );
  });

  it('accepted values always satisfy SAFE_OPTION_VALUE_RE and stay within the manifest', () => {
    fc.assert(
      fc.property(
        fc.record(
          {
            mode: fc.oneof(fc.string({ maxLength: 10 }), fc.constantFrom('a', 'b-1', 'c.2')),
            name: fc.oneof(fc.string({ maxLength: 25 }), fc.stringMatching(/^[a-z0-9-]{1,20}$/)),
            port: fc.oneof(fc.integer({ min: -10, max: 70000 }), fc.string({ maxLength: 6 })),
            flag: fc.oneof(fc.boolean(), fc.string({ maxLength: 5 })),
          },
          { requiredKeys: [] },
        ),
        (opts) => {
          const r = validatePluginOptions(m, opts);
          if (!r.ok) return;
          for (const v of Object.values(r.values))
            if (typeof v === 'string') expect(SAFE_OPTION_VALUE_RE.test(v)).toBe(true);
          expect(['a', 'b-1', 'c.2']).toContain(r.values.mode);
          if (typeof r.values.port === 'number') {
            expect(r.values.port).toBeGreaterThanOrEqual(1024);
            expect(r.values.port).toBeLessThanOrEqual(65535);
          }
          expect(
            Object.keys(r.values).every((k) => ['mode', 'name', 'port', 'flag'].includes(k)),
          ).toBe(true);
        },
      ),
      { numRuns: NUM_RUNS },
    );
  });

  it('agent job params reject unsafe option values and DB identifiers', () => {
    fc.assert(
      fc.property(SHELLISH, (v) => {
        expect(
          pluginOperationParams.safeParse({
            operationId: '018f0000-0000-7000-8000-000000000001',
            pluginId: 'fail2ban',
            adapter: 'fail2ban',
            versionId: 'archive',
            options: { x: v },
            services: [],
          }).success,
        ).toBe(false);
        expect(
          dbPostgresCreateParams.safeParse({
            operationId: '018f0000-0000-7000-8000-000000000001',
            instanceId: '018f0000-0000-7000-8000-000000000002',
            database: v,
            role: 'ok_role',
            password: 'A'.repeat(43),
          }).success,
        ).toBe(false);
      }),
      { numRuns: NUM_RUNS },
    );
  });
});

describe('P12 heartbeat facts', () => {
  it('malformed adapters / plugins / runtimes / databases never fail the heartbeat', () => {
    fc.assert(
      fc.property(fc.jsonValue(), fc.jsonValue(), fc.jsonValue(), fc.jsonValue(), (a, p, r, d) => {
        const hb = heartbeatSchema.safeParse({
          seq: 1,
          sentAt: new Date().toISOString(),
          agentVersion: '0.1.0',
          adapters: a,
          plugins: p,
          runtimes: r,
          databases: d,
        });
        expect(hb.success).toBe(true);
      }),
      { numRuns: NUM_RUNS },
    );
  });
});
