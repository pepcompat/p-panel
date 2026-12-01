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
  approvalListQuerySchema,
  approveApprovalSchema,
  createApprovalRequestSchema,
  rejectApprovalSchema,
  type CreateApprovalRequestInput,
} from '@ppanel/shared-contracts';
import type { Request, Response } from 'express';
import { AppError } from '../common/app-error';
import { CurrentUser, RequirePermission } from '../common/decorators';
import type { AuthUser } from '../common/principal';
import { parseQuery } from '../common/query-builder';
import { ZodPipe } from '../common/zod.pipe';
import { ApprovalsService } from './approvals.service';

const uuid = new ParseUUIDPipe();
const STEP_UP = STEP_UP_HEADER.toLowerCase();

/** P13 approval engine (§4): inbox for humans; MCP clients see / request only their own. */
@Controller('approvals')
export class ApprovalsController {
  constructor(private readonly approvals: ApprovalsService) {}

  @Get()
  @RequirePermission('apps.read')
  list(@CurrentUser() user: AuthUser, @Req() req: Request) {
    const f = approvalListQuerySchema.safeParse(req.query);
    if (!f.success) throw AppError.badRequest('Invalid approval filters');
    return this.approvals.list(
      user,
      { status: f.data.status, subjectType: f.data.subject_type, environment: f.data.environment },
      parseQuery(req.originalUrl.replace(/([?&])(status|subject_type|environment)=[^&]*/g, '$1'), {
        sortable: ['createdAt', 'expiresAt'],
        defaultSort: 'createdAt',
      }),
    );
  }

  @Post()
  @RequirePermission('apps.read')
  async request(
    @CurrentUser() user: AuthUser,
    @Body(new ZodPipe(createApprovalRequestSchema)) body: CreateApprovalRequestInput,
    @Headers('idempotency-key') idem: string | undefined,
    @Res({ passthrough: true }) res: Response,
  ) {
    const r = await this.approvals.request(user, body, idem);
    res.status(r.status);
    return r.body;
  }

  @Get(':id')
  @RequirePermission('apps.read')
  get(@CurrentUser() user: AuthUser, @Param('id', uuid) id: string) {
    return this.approvals.get(user, id);
  }

  @Post(':id/approve')
  @HttpCode(200)
  @RequirePermission('approvals.decide')
  approve(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(approveApprovalSchema)) body: { planHash: string },
    @Headers(STEP_UP) stepUp: string | undefined,
  ) {
    return this.approvals.approve(user, id, body.planHash, stepUp);
  }

  @Post(':id/reject')
  @HttpCode(200)
  @RequirePermission('approvals.decide')
  reject(
    @CurrentUser() user: AuthUser,
    @Param('id', uuid) id: string,
    @Body(new ZodPipe(rejectApprovalSchema)) body: { reason: string },
  ) {
    return this.approvals.reject(user, id, body.reason);
  }
}
