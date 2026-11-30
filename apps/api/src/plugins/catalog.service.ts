/**
 * P12 catalog loader (§1): reads `<id>.json` + `<id>.json.sig` from PPANEL_CATALOG_DIR, verifies
 * each ed25519 signature over the canonical JSON against PPANEL_CATALOG_TRUSTED_KEYS and parses the
 * manifest with the strict schema. Unsigned / badly signed / unknown-key / schema-invalid entries
 * are listed as `untrusted` and are never installable.
 */
import { Inject, Injectable, type OnModuleInit } from '@nestjs/common';
import {
  canonicalManifestJson,
  type CatalogTrustError,
  isKnownAdapter,
  PLUGIN_ID_RE,
  type PluginManifest,
  pluginManifestSchema,
} from '@ppanel/shared-contracts';
import { createPublicKey, type KeyObject, verify } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { sha256Hex } from '../common/crypto';
import { logger } from '../common/logger';
import { APP_CONFIG, type AppConfig } from '../config/config';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const MAX_MANIFEST_BYTES = 256 * 1024;
const MAX_ENTRIES = 200;

export interface CatalogItem {
  id: string;
  /** parsed manifest (null when unreadable / schema-invalid) */
  manifest: PluginManifest | null;
  /** raw JSON object (best-effort summary for invalid entries) */
  raw: Record<string, unknown> | null;
  manifestSha256: string | null;
  trusted: boolean;
  trustError?: CatalogTrustError;
  trustDetail?: string;
}

export type NotInstallableReason = 'PLUGIN_UNTRUSTED' | 'PLUGIN_UNSUPPORTED' | 'ADAPTER_MISSING';

/** installable = trusted && verified && adapter known (else the reason, in that order). */
export function notInstallableReason(item: CatalogItem): NotInstallableReason | null {
  if (!item.trusted || !item.manifest) return 'PLUGIN_UNTRUSTED';
  if (item.manifest.support !== 'verified') return 'PLUGIN_UNSUPPORTED';
  if (!isKnownAdapter(item.manifest.adapter)) return 'ADAPTER_MISSING';
  return null;
}

export function publicKeyFromRaw(raw: Buffer): KeyObject {
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

/** Pure: verify + parse one manifest (exported for unit tests). */
export function evaluateManifest(
  id: string,
  rawText: string,
  sigText: string | null,
  keys: KeyObject[],
): CatalogItem {
  let raw: unknown;
  try {
    raw = JSON.parse(rawText);
  } catch {
    return {
      id,
      manifest: null,
      raw: null,
      manifestSha256: null,
      trusted: false,
      trustError: 'MANIFEST_UNREADABLE',
      trustDetail: 'not valid JSON',
    };
  }
  const obj =
    raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
  const canonical = canonicalManifestJson(raw);
  const base = { id, raw: obj, manifestSha256: sha256Hex(canonical) };
  const fail = (trustError: CatalogTrustError, trustDetail?: string): CatalogItem => ({
    ...base,
    manifest: null,
    trusted: false,
    trustError,
    ...(trustDetail ? { trustDetail } : {}),
  });
  if (!obj) return fail('MANIFEST_INVALID', 'manifest must be a JSON object');
  if (obj.id !== id) return fail('ID_MISMATCH', 'manifest id does not match the file name');
  const parsed = pluginManifestSchema.safeParse(obj);
  // signature is checked first so the trust error never depends on attacker-chosen content order
  let sigError: CatalogTrustError | null = null;
  if (keys.length === 0) sigError = 'NO_TRUSTED_KEYS';
  else if (sigText === null) sigError = 'SIGNATURE_MISSING';
  else {
    const sig = Buffer.from(sigText.trim(), 'base64');
    const bytes = Buffer.from(canonical, 'utf8');
    const ok =
      sig.length === 64 &&
      keys.some((k) => {
        try {
          return verify(null, bytes, k, sig);
        } catch {
          return false;
        }
      });
    if (!ok) sigError = 'SIGNATURE_INVALID';
  }
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    return {
      ...fail(
        'MANIFEST_INVALID',
        first ? `${first.path.join('.') || '(root)'}: ${first.message}`.slice(0, 300) : undefined,
      ),
    };
  }
  if (sigError) return { ...fail(sigError), manifest: parsed.data };
  return { ...base, manifest: parsed.data, trusted: true };
}

@Injectable()
export class PluginCatalogService implements OnModuleInit {
  private items = new Map<string, CatalogItem>();
  private loadedAt: Date | null = null;
  private readonly keys: KeyObject[];

  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {
    this.keys = config.catalogTrustedKeys.map(publicKeyFromRaw);
  }

  onModuleInit(): void {
    this.reload();
  }

  /** Rescans PPANEL_CATALOG_DIR. Never throws (a broken entry is listed as untrusted). */
  reload(): { total: number; trusted: number; installable: number; loadedAt: string } {
    const dir = this.config.PPANEL_CATALOG_DIR;
    const next = new Map<string, CatalogItem>();
    if (dir) {
      let files: string[] = [];
      try {
        files = readdirSync(dir)
          .filter((f) => f.endsWith('.json'))
          .sort()
          .slice(0, MAX_ENTRIES);
      } catch (err) {
        logger.emit('warn', 'plugin catalog dir unreadable', { dir, err });
      }
      for (const f of files) {
        const id = f.slice(0, -'.json'.length);
        if (!PLUGIN_ID_RE.test(id)) continue;
        next.set(id, this.readOne(dir, id));
      }
    }
    this.items = next;
    this.loadedAt = new Date();
    const all = [...next.values()];
    const out = {
      total: all.length,
      trusted: all.filter((i) => i.trusted).length,
      installable: all.filter((i) => notInstallableReason(i) === null).length,
      loadedAt: this.loadedAt.toISOString(),
    };
    logger.emit('info', 'plugin catalog loaded', { dir: dir || null, ...out });
    return out;
  }

  private readOne(dir: string, id: string): CatalogItem {
    const file = path.join(dir, `${id}.json`);
    const read = (p: string): string | null => {
      try {
        const st = lstatSync(p);
        // regular files only (no symlinks / devices), bounded size
        if (!st.isFile() || st.size > MAX_MANIFEST_BYTES) return null;
        return readFileSync(p, 'utf8');
      } catch {
        return null;
      }
    };
    const text = read(file);
    if (text === null)
      return {
        id,
        manifest: null,
        raw: null,
        manifestSha256: null,
        trusted: false,
        trustError: 'MANIFEST_UNREADABLE',
        trustDetail: 'not a regular file or larger than 256 KiB',
      };
    return evaluateManifest(id, text, read(`${file}.sig`), this.keys);
  }

  list(): CatalogItem[] {
    return [...this.items.values()].sort((a, b) => a.id.localeCompare(b.id));
  }

  get(id: string): CatalogItem | null {
    return this.items.get(id) ?? null;
  }

  get lastLoadedAt(): Date | null {
    return this.loadedAt;
  }
}
