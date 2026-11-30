#!/usr/bin/env node
// pPanel plugin catalog signer (P12, docs/P12_PLUGINS_CONTRACT.md §1). No dependencies.
//
//   node scripts/catalog/sign.mjs --gen-key <out>          # <out> (private, 0600) + <out>.pub
//   node scripts/catalog/sign.mjs --key <private.pem> --out <dir> [--src catalog/plugins] [id ...]
//   node scripts/catalog/sign.mjs --verify <dir> --pub <base64 public key>
//
// Each manifest is parsed, serialised as canonical JSON (keys sorted recursively, no whitespace,
// undefined dropped — identical to canonicalManifestJson in packages/shared-contracts/src/plugins.ts)
// and signed with ed25519. Output: <dir>/<id>.json (the canonical bytes) + <dir>/<id>.json.sig
// (base64 signature over those bytes). NEVER commit a private key (catalog/.gitignore).
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ID_RE = /^[a-z][a-z0-9-]{1,40}$/;
// keys a manifest must never carry (manifests are data; adapters are code)
const FORBIDDEN_KEYS = /^(commands?|script|scripts|exec|shell|run|hooks?|postinst|preinst)$/i;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function stableSort(v) {
  if (Array.isArray(v)) return v.map(stableSort);
  if (v && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      if (v[k] !== undefined) out[k] = stableSort(v[k]);
    }
    return out;
  }
  return v;
}
export function canonicalJson(v) {
  return JSON.stringify(stableSort(v));
}

function forbiddenKeys(v, at = '$') {
  const out = [];
  if (Array.isArray(v)) v.forEach((x, i) => out.push(...forbiddenKeys(x, `${at}[${i}]`)));
  else if (v && typeof v === 'object')
    for (const [k, x] of Object.entries(v)) {
      if (FORBIDDEN_KEYS.test(k)) out.push(`${at}.${k}`);
      out.push(...forbiddenKeys(x, `${at}.${k}`));
    }
  return out;
}

function args(argv) {
  const out = { ids: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--gen-key') out.genKey = argv[++i];
    else if (a === '--key') out.key = argv[++i];
    else if (a === '--out') out.out = argv[++i];
    else if (a === '--src') out.src = argv[++i];
    else if (a === '--verify') out.verify = argv[++i];
    else if (a === '--pub') out.pub = argv[++i];
    else if (a === '-h' || a === '--help') out.help = true;
    else if (a.startsWith('-')) throw new Error(`unknown flag ${a}`);
    else out.ids.push(a);
  }
  return out;
}

function publicKeyB64(keyObject) {
  const pub = keyObject.type === 'public' ? keyObject : createPublicKey(keyObject);
  const der = pub.export({ format: 'der', type: 'spki' });
  return Buffer.from(der).subarray(ED25519_SPKI_PREFIX.length).toString('base64');
}

function genKey(out) {
  if (existsSync(out)) throw new Error(`${out} exists; refusing to overwrite a key`);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  writeFileSync(out, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  chmodSync(out, 0o600);
  const pub = publicKeyB64(publicKey);
  writeFileSync(`${out}.pub`, `${pub}\n`, { mode: 0o644 });
  process.stdout.write(`private key: ${out} (0600, never commit it)\npublic key:  ${pub}\n`);
  process.stdout.write(`PPANEL_CATALOG_TRUSTED_KEYS=${pub}\n`);
}

function loadManifests(src, ids) {
  const files = readdirSync(src)
    .filter((f) => f.endsWith('.json'))
    .sort();
  const out = [];
  for (const f of files) {
    const id = f.slice(0, -'.json'.length);
    if (ids.length && !ids.includes(id)) continue;
    if (!ID_RE.test(id)) throw new Error(`${f}: file name is not a plugin id`);
    const raw = JSON.parse(readFileSync(path.join(src, f), 'utf8'));
    if (!raw || typeof raw !== 'object' || Array.isArray(raw))
      throw new Error(`${f}: not an object`);
    if (raw.id !== id) throw new Error(`${f}: id "${raw.id}" does not match the file name`);
    const bad = forbiddenKeys(raw);
    if (bad.length)
      throw new Error(`${f}: forbidden keys (manifests never contain commands): ${bad.join(', ')}`);
    out.push({ id, raw });
  }
  for (const id of ids)
    if (!out.some((m) => m.id === id)) throw new Error(`no manifest ${id}.json in ${src}`);
  return out;
}

function signAll(o) {
  if (!o.key || !o.out) throw new Error('--key and --out are required');
  const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
  const src = o.src ?? path.join(repo, 'catalog/plugins');
  const key = createPrivateKey(readFileSync(o.key));
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('--key must be an ed25519 private key');
  mkdirSync(o.out, { recursive: true });
  const manifests = loadManifests(src, o.ids);
  for (const { id, raw } of manifests) {
    const bytes = Buffer.from(canonicalJson(raw), 'utf8');
    const sig = sign(null, bytes, key).toString('base64');
    writeFileSync(path.join(o.out, `${id}.json`), bytes);
    writeFileSync(path.join(o.out, `${id}.json.sig`), `${sig}\n`);
  }
  process.stdout.write(
    `signed ${manifests.length} manifest(s) into ${o.out} with key ${publicKeyB64(key)}\n`,
  );
}

function verifyAll(o) {
  if (!o.pub) throw new Error('--pub <base64 ed25519 public key> is required');
  const pub = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(o.pub, 'base64')]),
    format: 'der',
    type: 'spki',
  });
  let bad = 0;
  for (const f of readdirSync(o.verify)
    .filter((x) => x.endsWith('.json'))
    .sort()) {
    const raw = JSON.parse(readFileSync(path.join(o.verify, f), 'utf8'));
    const sigFile = path.join(o.verify, `${f}.sig`);
    const ok =
      existsSync(sigFile) &&
      verify(
        null,
        Buffer.from(canonicalJson(raw), 'utf8'),
        pub,
        Buffer.from(readFileSync(sigFile, 'utf8').trim(), 'base64'),
      );
    if (!ok) bad++;
    process.stdout.write(`${ok ? 'ok     ' : 'INVALID'} ${f}\n`);
  }
  if (bad) process.exitCode = 1;
}

const usage = `usage:
  sign.mjs --gen-key <out>
  sign.mjs --key <private.pem> --out <dir> [--src <manifest dir>] [id ...]
  sign.mjs --verify <dir> --pub <base64 public key>
`;

try {
  const o = args(process.argv.slice(2));
  if (o.help) process.stdout.write(usage);
  else if (o.genKey) genKey(o.genKey);
  else if (o.verify) verifyAll(o);
  else signAll(o);
} catch (e) {
  process.stderr.write(`sign.mjs: ${e.message}\n${usage}`);
  process.exitCode = 2;
}
