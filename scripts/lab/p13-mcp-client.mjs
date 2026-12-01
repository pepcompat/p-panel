#!/usr/bin/env node
// pPanel P13 lab helper: the official MCP TypeScript SDK client (spec-compatible test MCP client, P13-T6).
// Reads a JSON plan on stdin, prints one JSON report on stdout. Secrets come from the environment only:
//   PPANEL_E2E_CLIENT_ID + PPANEL_E2E_CLIENT_SECRET  → OAuth client_credentials via the SDK's ClientCredentialsProvider
//   PPANEL_E2E_TOKEN                                 → a ready access token (authorization_code + PKCE run)
// Plan: { "url": "http://localhost:4200/mcp", "scope": "fleet:read", "issuer": "...",
//         "steps": [ { "op": "list" }, { "op": "call", "name": "w3_servers_list", "args": {} } ] }
// Lab only. Never prints tokens or secrets.
import { createRequire } from 'node:module';

const require = createRequire(new URL('../../apps/mcp/package.json', import.meta.url));
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const {
  StreamableHTTPClientTransport,
} = require('@modelcontextprotocol/sdk/client/streamableHttp.js');
const {
  ClientCredentialsProvider,
} = require('@modelcontextprotocol/sdk/client/auth-extensions.js');

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
}

function errInfo(e) {
  return {
    name: e?.constructor?.name ?? 'Error',
    code: e?.code ?? null,
    message: String(e?.message ?? e).slice(0, 500),
    data: e?.data ?? null,
  };
}

async function main() {
  const plan = await readStdin();
  const report = {
    ok: true,
    protocolVersion: null,
    serverInfo: null,
    instructions: null,
    steps: [],
  };
  const opts = {};
  if (process.env.PPANEL_E2E_TOKEN) {
    opts.requestInit = { headers: { Authorization: `Bearer ${process.env.PPANEL_E2E_TOKEN}` } };
  } else {
    opts.authProvider = new ClientCredentialsProvider({
      clientId: process.env.PPANEL_E2E_CLIENT_ID,
      clientSecret: process.env.PPANEL_E2E_CLIENT_SECRET,
      scope: plan.scope,
      ...(plan.issuer ? { expectedIssuer: plan.issuer } : {}),
    });
  }
  const transport = new StreamableHTTPClientTransport(new URL(plan.url), opts);
  const client = new Client({ name: 'ppanel-p13-e2e', version: '1.0.0' });
  try {
    await client.connect(transport);
  } catch (e) {
    report.ok = false;
    report.connectError = errInfo(e);
    process.stdout.write(JSON.stringify(report));
    return;
  }
  report.protocolVersion = transport.protocolVersion ?? null;
  report.serverInfo = client.getServerVersion() ?? null;
  report.instructions = client.getInstructions() ?? null;
  for (const step of plan.steps ?? []) {
    const out = { op: step.op, name: step.name ?? null };
    try {
      if (step.op === 'list') {
        const r = await client.listTools();
        out.tools = r.tools.map((t) => ({
          name: t.name,
          annotations: t.annotations ?? null,
          risk: t._meta?.['ppanel/risk'] ?? null,
          hasOutputSchema: Boolean(t.outputSchema),
          description: t.description,
        }));
      } else if (step.op === 'call') {
        const r = await client.callTool({ name: step.name, arguments: step.args ?? {} });
        out.isError = Boolean(r.isError);
        out.result = r.structuredContent ?? null;
      } else if (step.op === 'ping') {
        await client.ping();
        out.pong = true;
      }
    } catch (e) {
      out.error = errInfo(e);
    }
    report.steps.push(out);
  }
  try {
    await transport.terminateSession();
  } catch {
    /* best effort */
  }
  await client.close();
  process.stdout.write(JSON.stringify(report));
}

main().catch((e) => {
  process.stdout.write(JSON.stringify({ ok: false, fatal: errInfo(e) }));
  process.exitCode = 1;
});
