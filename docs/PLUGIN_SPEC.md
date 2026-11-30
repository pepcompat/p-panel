# Plugin specification (P12)

How pPanel installs software on managed servers without running downloaded scripts. Contract:
[P12_PLUGINS_CONTRACT.md](P12_PLUGINS_CONTRACT.md). Adapters: [RUNTIME_ADAPTERS.md](RUNTIME_ADAPTERS.md).
Operator guide: [guides/plugins.md](guides/plugins.md).

## Two parts: a signed manifest and a built-in adapter

| Part     | What it is                              | Where it lives                                                 | What it may contain                                                                                                                                   |
| -------- | --------------------------------------- | -------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Manifest | a JSON description, signed with ed25519 | `catalog/plugins/<id>.json` → signed into `PPANEL_CATALOG_DIR` | metadata, versions, typed options, OS support, ports, dependencies, conflicts, services, risk, verification and rollback text, pinned artifact hashes |
| Adapter  | Go code compiled into the agent         | `apps/agent`                                                   | the only code that ever runs on the host for that plugin                                                                                              |

A manifest **cannot contain commands**. It names an adapter, and the agent runs that adapter with typed, validated
options. A manifest that names an adapter the agent doesn't have can't be installed (`ADAPTER_MISSING`).

## Trust

- The Center verifies every manifest signature against `PPANEL_CATALOG_TRUSTED_KEYS`. An unsigned, tampered or
  unknown-key manifest is shown as **untrusted** and can't be installed.
- No signing key is committed. Sign with `scripts/catalog/sign.mjs --key <private key file> --out <catalog dir>`.
  Lab runs generate a throwaway key. A production catalog key is BLOCKED until the maintainer creates one (same
  as the release signing key).
- Packages come only from the Ubuntu archive; the agent checks each package's candidate origin
  (`UNTRUSTED_SOURCE` otherwise). App-scoped Node.js runtimes are `nodejs.org` tarballs whose sha256 is pinned in
  the signed manifest.

## Support levels

`verified` entries have a tested adapter and can be installed. `unsupported` entries are listed so you can see
what is planned, but they have no install button. An entry is installable only when it is trusted **and** verified
**and** the target agent has its adapter.

## Lifecycle

1. **Plan:** pick targets, version and options. The agent runs a read-only **preflight** per target:
   - blocking: unsupported OS/arch, missing adapter or dependency, untrusted source, conflicting package or
     plugin, port in use, low disk, already installed;
   - warnings: existing unit with the same name, public bind.
2. **Approve:** required for production targets or high-risk plugins. A second person approves with step-up,
   bound to the plan hash.
3. **Execute:** the agent records the dpkg state, installs, starts the services and runs the plugin's
   verification checks. Under systemd, package operations run in a transient unit, so the agent's own sandboxed
   unit stays read-only.
4. **Outcome:**
   - `installed`: verification passed.
   - `rolled_back`: verification failed, and the agent removed only the packages it had just installed.
   - `requires_manual_recovery`: the rollback itself failed; the result lists the exact recovery steps.

   An installation is never shown as healthy unless verification passed.

5. **Drift:** a managed package missing or a service inactive shows as drift on the server.

## Writing a new plugin

1. Add an adapter in `apps/agent` with its own package allowlist, typed options, preflight, install, verify and
   rollback, plus hostile-input tests.
2. Add a manifest with `support: "unsupported"` until the adapter is lab-verified, then switch it to
   `verified`.
3. Sign the catalog and reload it (`POST /plugins/reload`, step-up).
