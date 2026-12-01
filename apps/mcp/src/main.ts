import type { Server as HttpServer } from 'node:http';
import { AuthServerMetadataResolver, type FetchLike } from './auth/as-metadata';
import { TokenExchanger } from './auth/token-exchange';
import { TokenVerifier } from './auth/verifier';
import { CenterClient } from './center/client';
import { loadConfig, type McpConfig } from './config';
import { createApp } from './http/app';
import { Logger, type LogSink } from './logger';
import { ToolDispatcher } from './mcp/dispatcher';

export interface BuildOptions {
  fetchImpl?: FetchLike;
  logSink?: LogSink;
}

/** Wires the MCP server (no listening). Exported for tests. */
export function buildMcpServer(config: McpConfig, opts: BuildOptions = {}) {
  const logger = new Logger(config.logLevel, opts.logSink, { service: 'ppanel-mcp' });
  const fetchImpl = opts.fetchImpl ?? fetch;
  const metadata = new AuthServerMetadataResolver(config, fetchImpl);
  const verifier = new TokenVerifier(config, metadata);
  const exchanger = new TokenExchanger(config, metadata, logger, fetchImpl);
  const center = new CenterClient(config, fetchImpl);
  const dispatcher = new ToolDispatcher(exchanger, center, logger);
  const built = createApp({ config, logger, metadata, verifier, exchanger, dispatcher });
  return { ...built, logger, metadata, exchanger };
}

async function main(): Promise<void> {
  let config: McpConfig;
  try {
    config = loadConfig();
  } catch (err) {
    new Logger('info').fatal((err as Error).message);
    process.exit(1);
  }
  const { app, closeAll, logger, metadata } = buildMcpServer(config);
  const server: HttpServer = app.listen(config.port, config.host, () => {
    logger.info('pPanel MCP server listening', {
      host: config.host,
      port: config.port,
      resource: config.resourceUrl,
      center: config.centerUrl,
      version: config.version,
    });
  });
  server.requestTimeout = 120_000;
  server.headersTimeout = 30_000;
  // Warm the authorization server metadata (non-fatal: retried on first request).
  metadata
    .get()
    .catch((e: Error) =>
      logger.warn('authorization server metadata not available yet', { error: e.message }),
    );

  let stopping = false;
  const shutdown = (signal: string) => {
    if (stopping) return;
    stopping = true;
    logger.info('shutting down', { signal });
    const force = setTimeout(() => {
      logger.warn('forced shutdown');
      process.exit(1);
    }, 10_000);
    force.unref();
    server.close(() => {
      logger.info('stopped');
      process.exit(0);
    });
    void closeAll().finally(() => server.closeIdleConnections());
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

if (require.main === module) {
  void main();
}
