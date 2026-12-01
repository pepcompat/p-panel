import { Inject, Injectable } from '@nestjs/common';
import { MCP_SIGNING_ALG } from '@ppanel/shared-contracts';
import type { Prisma } from '@prisma/client';
import {
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  jwtVerify,
  type JWTPayload,
  SignJWT,
  decodeProtectedHeader,
} from 'jose';
import { decryptSecret, encryptSecret, randomToken } from '../common/crypto';
import { PrismaService } from '../common/prisma.service';
import { APP_CONFIG, type AppConfig } from '../config/config';

type KeyLike = Awaited<ReturnType<typeof importJWK>>;
interface LoadedKey {
  kid: string;
  status: string;
  publicJwk: JWK;
  publicKey: KeyLike;
}

const aad = (kid: string) => `mcp-signing-key:${kid}`;

/**
 * Center OAuth signing keys: Ed25519 (EdDSA), private JWK encrypted at rest under PPANEL_MASTER_KEY.
 * JWKS publishes `current` + `previous`; rotation demotes current → previous → retired.
 */
@Injectable()
export class McpKeysService {
  private cache: { at: number; keys: LoadedKey[] } | null = null;
  private signer: { kid: string; key: KeyLike } | null = null;

  constructor(
    private readonly prisma: PrismaService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  get issuer(): string {
    return `${this.config.PPANEL_PUBLIC_API_URL.replace(/\/+$/, '')}/api/v1/oauth`;
  }

  private async create(tx: Prisma.TransactionClient | PrismaService): Promise<void> {
    const { publicKey, privateKey } = await generateKeyPair(MCP_SIGNING_ALG, {
      crv: 'Ed25519',
      extractable: true,
    });
    const kid = `mcp-${new Date().toISOString().slice(0, 10)}-${randomToken(6)}`;
    const pub = { ...(await exportJWK(publicKey)), kid, alg: MCP_SIGNING_ALG, use: 'sig' };
    const priv = await exportJWK(privateKey);
    await tx.mcpSigningKey.create({
      data: {
        kid,
        alg: MCP_SIGNING_ALG,
        status: 'current',
        publicJwk: pub as Prisma.InputJsonValue,
        privateJwkEnc: encryptSecret(this.config.masterKey, JSON.stringify(priv), aad(kid)),
      },
    });
  }

  private async load(force = false): Promise<LoadedKey[]> {
    if (!force && this.cache && Date.now() - this.cache.at < 60_000) return this.cache.keys;
    let rows = await this.prisma.mcpSigningKey.findMany({
      where: { status: { in: ['current', 'previous'] } },
      orderBy: { createdAt: 'desc' },
    });
    if (!rows.some((r) => r.status === 'current')) {
      await this.prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('mcp_signing_keys'))`;
        if (!(await tx.mcpSigningKey.findFirst({ where: { status: 'current' } })))
          await this.create(tx);
      });
      rows = await this.prisma.mcpSigningKey.findMany({
        where: { status: { in: ['current', 'previous'] } },
        orderBy: { createdAt: 'desc' },
      });
    }
    const keys: LoadedKey[] = [];
    for (const r of rows) {
      const jwk = r.publicJwk as JWK;
      keys.push({
        kid: r.kid,
        status: r.status,
        publicJwk: jwk,
        publicKey: await importJWK(jwk, MCP_SIGNING_ALG),
      });
    }
    this.cache = { at: Date.now(), keys };
    const cur = rows.find((r) => r.status === 'current')!;
    if (this.signer?.kid !== cur.kid) {
      const priv = JSON.parse(
        decryptSecret(this.config.masterKey, cur.privateJwkEnc, aad(cur.kid)).toString('utf8'),
      ) as JWK;
      this.signer = { kid: cur.kid, key: await importJWK(priv, MCP_SIGNING_ALG) };
    }
    return keys;
  }

  async jwks(): Promise<{ keys: JWK[] }> {
    const keys = await this.load();
    return { keys: keys.map((k) => k.publicJwk) };
  }

  async sign(claims: JWTPayload, audience: string, ttlSec: number): Promise<string> {
    await this.load();
    const s = this.signer!;
    const now = Math.floor(Date.now() / 1000);
    // iat_ms: millisecond issue time (bulk revocation watermark compares at ms precision)
    return new SignJWT({ ...claims, iat_ms: Date.now() })
      .setProtectedHeader({ alg: MCP_SIGNING_ALG, kid: s.kid, typ: 'at+jwt' })
      .setIssuer(this.issuer)
      .setAudience(audience)
      .setIssuedAt(now)
      .setExpirationTime(now + ttlSec)
      .sign(s.key);
  }

  /**
   * Verify an EdDSA token signed by a current/previous key: alg pinned (no `none`, no HS*), `typ`
   * at+jwt, issuer and audience exact. Returns null on any failure.
   */
  async verify<T extends object>(token: string, audience: string): Promise<T | null> {
    let kid: string | undefined;
    try {
      const h = decodeProtectedHeader(token);
      if (h.alg !== MCP_SIGNING_ALG || h.typ !== 'at+jwt' || typeof h.kid !== 'string') return null;
      kid = h.kid;
    } catch {
      return null;
    }
    let key = (await this.load()).find((k) => k.kid === kid);
    if (!key) key = (await this.load(true)).find((k) => k.kid === kid);
    if (!key) return null;
    try {
      const { payload } = await jwtVerify(token, key.publicKey, {
        algorithms: [MCP_SIGNING_ALG],
        issuer: this.issuer,
        audience,
        typ: 'at+jwt',
        requiredClaims: ['exp', 'iat', 'jti', 'sub'],
      });
      return payload as unknown as T;
    } catch {
      return null;
    }
  }

  async list() {
    const rows = await this.prisma.mcpSigningKey.findMany({ orderBy: { createdAt: 'desc' } });
    return rows.map((r) => ({
      kid: r.kid,
      alg: r.alg,
      status: r.status,
      createdAt: r.createdAt.toISOString(),
      rotatedAt: r.rotatedAt?.toISOString() ?? null,
    }));
  }

  /** current → previous, previous → retired, new current. Tokens of the old key stay valid (≤ 10 min). */
  async rotate(): Promise<{ kid: string }> {
    await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('mcp_signing_keys'))`;
      const now = new Date();
      await tx.mcpSigningKey.updateMany({
        where: { status: 'previous' },
        data: { status: 'retired', rotatedAt: now },
      });
      await tx.mcpSigningKey.updateMany({
        where: { status: 'current' },
        data: { status: 'previous', rotatedAt: now },
      });
      await this.create(tx);
    });
    const keys = await this.load(true);
    return { kid: keys.find((k) => k.status === 'current')!.kid };
  }
}
