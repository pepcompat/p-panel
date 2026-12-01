# AI approval policy (P13)

What AI clients connected over MCP may do in pPanel, and what always needs a person. Contract:
[P13_MCP_CONTRACT.md](P13_MCP_CONTRACT.md). Auth: [MCP_AUTH.md](MCP_AUTH.md). Tools:
[MCP_TOOL_CATALOG.md](MCP_TOOL_CATALOG.md).

## Rules

1. **MCP is an adapter.** Every AI action goes through the same Center APIs, permissions, approvals and audit as the
   web UI. There is no shell, root, SSH session or raw command tool, and no tool that changes policy.
2. **An AI client is never more powerful than its owner.** Its rights are its scopes, intersected with the
   environments and server groups it is limited to, intersected with its owner's current permissions. Disabling or
   demoting the owner shrinks the client immediately.
3. **AI never approves.** No scope or tool grants approval. The Center refuses approval routes for AI principals
   (`AI_CANNOT_APPROVE`). The requester can't approve their own request, and nor can the owner of the AI client that
   made it.
4. **Production is request-only for AI.** With `deploy:production:request` an AI client can create a production
   deployment that waits for approval. Without that scope it can't touch production at all, even through the
   Center API directly.
5. **Approvals are bound.** An approval covers one exact plan:
   - the target;
   - the artifact (image digest and commit);
   - the expected configuration version;
   - the plan hash.

   It is single-use and expires (60 minutes by default). Any of these invalidates the request, and a new request
   is needed:
   - a configuration change;
   - a newer request for the same application;
   - the artifact resolving to a different digest;
   - the client being revoked.

6. **Data is not instructions.** Repository files, commit messages, logs, web pages and manifests reach the AI only
   inside fields marked `untrusted`. The Center enforces policy independently of anything an AI says or a tool
   description claims.
7. **Policies are human-owned.** Automation policies (which tools a client may use per environment and
   application, and whether it runs `active` or `dry_run`) are changed only by people with `ai.admin` and step-up.
   No policy for an environment means no mutations there.
8. **Duplicates don't double-deploy.**
   - Mutation tools need an idempotency key, and a repeat returns the first result.
   - Webhook deliveries and commits keep their P4 dedupe.

## Risk classes

| Class       | Meaning                                                           | Examples                                        |
| ----------- | ----------------------------------------------------------------- | ----------------------------------------------- |
| READ        | reads only                                                        | server list, deployment status, logs (redacted) |
| LOW         | plans or dry runs, nothing changes                                | firewall plan, plugin install plan              |
| HIGH        | changes a UAT/development system, or requests a production change | UAT deploy, production deploy request           |
| DESTRUCTIVE | not exposed to AI in this release                                 | restore, firewall apply, plugin uninstall       |

## Revocation

Disabling or revoking a client:

- invalidates its tokens immediately, including refresh token families;
- cancels its queued jobs;
- invalidates its pending approval requests.

Jobs already running finish, and the timeline shows the real outcome.

## Audit

Every MCP call is recorded on the Center: client, tool, redacted input, outcome, error code, idempotency key,
correlation id and the resource it touched. Every approval decision records the approver, the plan hash and the
artifact.
