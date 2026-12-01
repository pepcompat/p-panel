import { Injectable } from '@nestjs/common';
import {
  ERROR_CODES,
  MCP_IDEMPOTENCY_KEY_RE,
  MCP_IDEMPOTENCY_TTL_SEC,
} from '@ppanel/shared-contracts';
import type { Prisma } from '@prisma/client';
import { AppError } from '../common/app-error';
import { sha256Hex, stableHash } from '../common/crypto';
import { uuidv7 } from '../common/ids';
import { isUniqueViolation, PrismaService } from '../common/prisma.service';

export interface StoredResult {
  status: number;
  result: unknown;
}

/** Key forwarded to the deployments' own Idempotency-Key (unique per app): bound to client + tool. */
export function deploymentIdemKey(clientId: string, tool: string, key: string): string {
  return `mcp-${sha256Hex(`${clientId}\u0000${tool}\u0000${key}`).slice(0, 48)}`;
}

export function requireIdemKey(key: string | undefined): string {
  if (!key)
    throw new AppError(
      400,
      ERROR_CODES.IDEMPOTENCY_KEY_REQUIRED,
      'Idempotency-Key is required for MCP mutations',
    );
  if (!MCP_IDEMPOTENCY_KEY_RE.test(key))
    throw AppError.badRequest('Idempotency-Key must be 8-128 chars of [A-Za-z0-9_.:-]');
  return key;
}

/**
 * (client, tool, key) → result for 24 h. Same key + same input → the stored result (nothing is
 * created again); same key + different input → 409 IDEMPOTENCY_CONFLICT.
 */
@Injectable()
export class McpIdempotencyService {
  constructor(private readonly prisma: PrismaService) {}

  static hash(input: unknown): string {
    return stableHash(input);
  }

  async lookup(
    clientId: string,
    tool: string,
    key: string,
    inputHash: string,
  ): Promise<StoredResult | null> {
    const row = await this.prisma.mcpIdempotency.findUnique({
      where: { clientId_tool_key: { clientId, tool, key } },
    });
    if (!row) return null;
    if (row.expiresAt <= new Date()) {
      await this.prisma.mcpIdempotency.deleteMany({ where: { id: row.id } });
      return null;
    }
    if (row.inputHash !== inputHash)
      throw AppError.conflict(
        'Idempotency key was already used with a different input',
        ERROR_CODES.IDEMPOTENCY_CONFLICT,
      );
    return { status: row.httpStatus, result: row.result };
  }

  /** Store; a concurrent writer of the same key wins and its result is returned. */
  async store(
    clientId: string,
    tool: string,
    key: string,
    inputHash: string,
    value: StoredResult,
  ): Promise<StoredResult> {
    try {
      await this.prisma.mcpIdempotency.create({
        data: {
          id: uuidv7(),
          clientId,
          tool,
          key,
          inputHash,
          httpStatus: value.status,
          result: (value.result ?? null) as Prisma.InputJsonValue,
          expiresAt: new Date(Date.now() + MCP_IDEMPOTENCY_TTL_SEC * 1000),
        },
      });
      return value;
    } catch (e) {
      if (!isUniqueViolation(e)) throw e;
      return (await this.lookup(clientId, tool, key, inputHash)) ?? value;
    }
  }

  async purgeExpired(): Promise<number> {
    const r = await this.prisma.mcpIdempotency.deleteMany({
      where: { expiresAt: { lte: new Date() } },
    });
    return r.count;
  }
}
