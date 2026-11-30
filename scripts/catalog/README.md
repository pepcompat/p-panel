# Plugin catalog signing (P12)

`catalog/plugins/<id>.json` are the source manifests (data only — a manifest never contains
commands; every action runs a built-in agent adapter selected by `adapter`). The Center loads
**signed** manifests from `PPANEL_CATALOG_DIR` and verifies each against
`PPANEL_CATALOG_TRUSTED_KEYS` (comma-separated base64 ed25519 public keys). Anything unsigned,
badly signed, signed by an unknown key or failing the strict manifest schema is listed as
`untrusted` and is never installable.

`sign.mjs` has no dependencies (Node ≥ 20, `node:crypto`).

```sh
# 1. one-time key pair (lab: generated at run time; production: BLOCKED until the maintainer key exists)
node scripts/catalog/sign.mjs --gen-key /secure/place/catalog.key
#    → /secure/place/catalog.key (pkcs8 PEM, 0600) + catalog.key.pub (base64 raw public key)

# 2. sign every manifest (or name ids to sign a subset)
node scripts/catalog/sign.mjs --key /secure/place/catalog.key --out /var/lib/ppanel/catalog

# 3. optional: verify a signed directory
node scripts/catalog/sign.mjs --verify /var/lib/ppanel/catalog --pub "$(cat /secure/place/catalog.key.pub)"

# 4. Center
PPANEL_CATALOG_DIR=/var/lib/ppanel/catalog
PPANEL_CATALOG_TRUSTED_KEYS=<base64 public key>[,<another>]
#    then POST /api/v1/plugins/reload (plugins.install + step-up) or restart the Center
```

## Format

- `<dir>/<id>.json` — the canonical JSON bytes (keys sorted recursively, no whitespace).
- `<dir>/<id>.json.sig` — base64 ed25519 signature over the UTF-8 bytes of
  `canonicalManifestJson(manifest)` (`packages/shared-contracts/src/plugins.ts`; `sign.mjs`
  implements the same function). The Center re-canonicalises what it reads, so whitespace changes
  do not matter but any semantic change invalidates the signature.
- The file name must equal the manifest `id`.

## Rules

- **Never commit a private key.** `catalog/.gitignore` ignores `*.key`, `*.pem` and `signed/`.
- `sign.mjs` refuses manifests whose id does not match the file name or that contain command-like
  keys (`commands`, `script`, `exec`, `shell`, `hooks`, …). The Center's strict Zod schema is the
  authority; `sign.mjs` is only a guard against signing obvious mistakes.
- Node.js tarball checksums (`nodejs-app`) are copied from `https://nodejs.org/dist/<ver>/SHASUMS256.txt`
  and must be re-verified on every version bump.
