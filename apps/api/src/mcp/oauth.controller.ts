import {
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  Param,
  ParseUUIDPipe,
  Post,
  Req,
  Res,
} from '@nestjs/common';
import {
  STEP_UP_HEADER,
  oauthDecisionSchema,
  type OAuthDecisionInput,
} from '@ppanel/shared-contracts';
import type { Request, Response } from 'express';
import { AppError } from '../common/app-error';
import { CurrentUser, Public } from '../common/decorators';
import { logger } from '../common/logger';
import type { AuthUser } from '../common/principal';
import { ZodPipe } from '../common/zod.pipe';
import { McpKeysService } from './mcp-keys.service';
import { OAuthError, OAuthService } from './oauth.service';

const uuid = new ParseUUIDPipe();
const STEP_UP = STEP_UP_HEADER.toLowerCase();

/** Only string-valued form/query fields (repeated parameters are rejected per RFC 6749 §3.1). */
function params(src: unknown): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  if (!src || typeof src !== 'object') return out;
  for (const [k, v] of Object.entries(src as Record<string, unknown>)) {
    if (typeof v === 'string') out[k] = v;
    else if (v !== undefined)
      throw new OAuthError(400, 'invalid_request', `parameter ${k} repeated`);
  }
  return out;
}

function sendOAuthError(res: Response, err: unknown): void {
  if (err instanceof OAuthError) {
    for (const [k, v] of Object.entries(err.headers)) res.setHeader(k, v);
    res.status(err.status).json({
      error: err.error,
      error_description: err.description,
      ...err.extra,
    });
    return;
  }
  if (err instanceof AppError && err.status === 429) {
    for (const [k, v] of Object.entries(err.headers ?? {})) res.setHeader(k, v);
    res.status(429).json({ error: 'slow_down', error_description: 'Too many requests' });
    return;
  }
  // never log the request (it carries secrets/tokens): only the error class
  logger.emit('error', 'oauth endpoint failed', { err: (err as Error)?.name ?? 'Error' });
  res.status(500).json({ error: 'server_error', error_description: 'Internal error' });
}

/**
 * OAuth 2.1 protocol endpoints (RFC formats, not COMPATTANA envelopes) + the consent API used by the
 * web page `/oauth/consent` (envelopes, logged-in owner).
 */
@Controller('oauth')
export class OAuthController {
  constructor(
    private readonly oauth: OAuthService,
    private readonly keys: McpKeysService,
  ) {}

  @Public()
  @Get('.well-known/oauth-authorization-server')
  metadata(@Res() res: Response): void {
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.status(200).json(this.oauth.metadata());
  }

  @Public()
  @Get('jwks')
  async jwks(@Res() res: Response): Promise<void> {
    res.setHeader('Cache-Control', 'public, max-age=60');
    res.status(200).json(await this.keys.jwks());
  }

  @Public()
  @Get('authorize')
  async authorize(@Req() req: Request, @Res() res: Response): Promise<void> {
    try {
      const { redirect } = await this.oauth.authorize(params(req.query));
      res.redirect(302, redirect);
    } catch (e) {
      sendOAuthError(res, e);
    }
  }

  @Public()
  @Post('token')
  async token(@Req() req: Request, @Res() res: Response): Promise<void> {
    try {
      if (!req.is('application/x-www-form-urlencoded'))
        throw new OAuthError(400, 'invalid_request', 'Use application/x-www-form-urlencoded');
      const out = await this.oauth.token(params(req.body), req.header('authorization'), req.ip);
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      res.status(200).json(out);
    } catch (e) {
      sendOAuthError(res, e);
    }
  }

  @Public()
  @Post('revoke')
  async revoke(@Req() req: Request, @Res() res: Response): Promise<void> {
    try {
      if (!req.is('application/x-www-form-urlencoded'))
        throw new OAuthError(400, 'invalid_request', 'Use application/x-www-form-urlencoded');
      await this.oauth.revoke(params(req.body), req.header('authorization'));
      res.status(200).json({});
    } catch (e) {
      sendOAuthError(res, e);
    }
  }

  /** Consent page data (owner only). */
  @Get('authorize/requests/:id')
  consent(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.oauth.consentView(user, id);
  }

  /** Consent decision: same-origin, `state`, step-up for deploy:* scopes → `{ redirectTo }`. */
  @Post('authorize/decision')
  @HttpCode(200)
  decide(
    @CurrentUser() user: AuthUser,
    @Body(new ZodPipe(oauthDecisionSchema)) body: OAuthDecisionInput,
    @Headers('origin') origin: string | undefined,
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.oauth.decide(user, body, origin, stepUp);
  }
}
