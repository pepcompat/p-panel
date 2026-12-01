import { Injectable } from '@nestjs/common';
import {
  APPROVAL_REQUEST_TTL_MIN,
  ERROR_CODES,
  type ApprovalInvalidationReason,
  type ApprovalStatus,
} from '@ppanel/shared-contracts';
import type { ApprovalRequest, Prisma } from '@prisma/client';
import { AppError } from '../common/app-error';
import { uuidv7 } from '../common/ids';
import { PrismaService, type Tx } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';

export type RequesterKind = 'user' | 'mcp_client' | 'system';

export interface NewApprovalRequest {
  subjectType: 'deployment';
  subjectId: string;
  requester: { kind: RequesterKind; id: string | null };
  environment: string;
  serverId: string;
  applicationId: string;
  action: string;
  artifact: { image: string; commitSha: string | null; composeVersion: number | null };
  expectedVersion: string | null;
  planHash: string;
  risk: string;
  reason?: string | null;
  ttlMin?: number;
}

/**
 * Pure approval state machine (unit-tested). Given a request, the approver and `now`, returns the
 * error the approval must fail with, or null when approvable.
 */
export function approvalBlocker(
  r: Pick<ApprovalRequest, 'status' | 'expiresAt' | 'requestedByKind' | 'requestedById'>,
  approver: { id: string; isAi: boolean },
  requesterOwnerId: string | null,
  now: Date = new Date(),
): AppError | null {
  if (approver.isAi)
    return AppError.forbidden('AI clients can never approve', ERROR_CODES.AI_CANNOT_APPROVE);
  if (r.status === 'invalidated')
    return AppError.conflict(
      'This approval request was invalidated',
      ERROR_CODES.APPROVAL_INVALIDATED,
    );
  if (r.status === 'expired' || (r.status === 'pending' && r.expiresAt <= now))
    return AppError.conflict('This approval request expired', ERROR_CODES.APPROVAL_EXPIRED);
  if (r.status !== 'pending')
    return AppError.conflict(`Approval request is ${r.status}`, ERROR_CODES.CONFLICT);
  if (r.requestedById && r.requestedById === approver.id)
    return AppError.forbidden(
      'The requester cannot approve their own request',
      ERROR_CODES.SELF_APPROVAL_FORBIDDEN,
    );
  if (r.requestedByKind === 'mcp_client' && requesterOwnerId === approver.id)
    return AppError.forbidden(
      "The owner of an AI client cannot approve that client's request",
      ERROR_CODES.SELF_APPROVAL_FORBIDDEN,
    );
  return null;
}

/** Status transitions allowed by the engine. */
export const APPROVAL_TRANSITIONS: Record<ApprovalStatus, readonly ApprovalStatus[]> = {
  pending: ['approved', 'rejected', 'expired', 'invalidated', 'consumed'],
  approved: ['consumed', 'invalidated'],
  rejected: [],
  expired: [],
  invalidated: [],
  consumed: [],
};

/**
 * Approval engine storage (ApprovalRequest). Wraps OperationApproval: deployments still record their
 * single-use OperationApproval; the request is the inbox item + the human/AI separation rules.
 */
@Injectable()
export class ApprovalRequestsStore {
  constructor(private readonly prisma: PrismaService) {}

  static requesterOf(user: AuthUser | null, actorId: string | null) {
    if (user?.mcp) return { kind: 'mcp_client' as const, id: user.mcp.clientId };
    if (actorId) return { kind: 'user' as const, id: actorId };
    return { kind: 'system' as const, id: null };
  }

  /** Create a pending request (inside the subject's transaction). Supersedes pending requests of the app. */
  async createInTx(tx: Tx, n: NewApprovalRequest): Promise<ApprovalRequest> {
    const now = new Date();
    await tx.approvalRequest.updateMany({
      where: {
        status: 'pending',
        OR: [
          { subjectType: n.subjectType, subjectId: n.subjectId },
          { applicationId: n.applicationId },
        ],
      },
      data: { status: 'invalidated', invalidatedReason: 'superseded', decidedAt: now },
    });
    return tx.approvalRequest.create({
      data: {
        id: uuidv7(),
        subjectType: n.subjectType,
        subjectId: n.subjectId,
        requestedByKind: n.requester.kind,
        requestedById: n.requester.id,
        environment: n.environment,
        serverId: n.serverId,
        applicationId: n.applicationId,
        action: n.action,
        artifact: n.artifact as Prisma.InputJsonValue,
        expectedVersion: n.expectedVersion,
        planHash: n.planHash,
        risk: n.risk,
        status: 'pending',
        reason: n.reason ?? null,
        expiresAt: new Date(now.getTime() + (n.ttlMin ?? APPROVAL_REQUEST_TTL_MIN) * 60_000),
      },
    });
  }

  /** Pending requests past their expiry → `expired` (lazy; called before reads/decisions). */
  async expireStale(): Promise<void> {
    await this.prisma.approvalRequest.updateMany({
      where: { status: 'pending', expiresAt: { lte: new Date() } },
      data: { status: 'expired' },
    });
  }

  /** Latest request of a subject (null for legacy deployments created before P13). */
  async latestFor(subjectType: string, subjectId: string): Promise<ApprovalRequest | null> {
    await this.expireStale();
    return this.prisma.approvalRequest.findFirst({
      where: { subjectType, subjectId },
      orderBy: { createdAt: 'desc' },
    });
  }

  async invalidate(
    where: Prisma.ApprovalRequestWhereInput,
    reason: ApprovalInvalidationReason,
    tx?: Tx,
  ): Promise<number> {
    const r = await (tx ?? this.prisma).approvalRequest.updateMany({
      where: { AND: [where, { status: { in: ['pending', 'approved'] } }] },
      data: { status: 'invalidated', invalidatedReason: reason, decidedAt: new Date() },
    });
    return r.count;
  }

  /** CAS pending → consumed by the job the approval started (single use). */
  async consumeInTx(tx: Tx, id: string, approverId: string, jobId: string | null): Promise<void> {
    const now = new Date();
    const r = await tx.approvalRequest.updateMany({
      where: { id, status: 'pending', expiresAt: { gt: now } },
      data: { status: 'consumed', decidedBy: approverId, decidedAt: now, consumedByJobId: jobId },
    });
    if (r.count !== 1)
      throw AppError.conflict(
        'The approval request is no longer pending',
        ERROR_CODES.APPROVAL_INVALIDATED,
      );
  }

  async reject(id: string, userId: string, reason: string): Promise<void> {
    const r = await this.prisma.approvalRequest.updateMany({
      where: { id, status: 'pending' },
      data: { status: 'rejected', decidedBy: userId, decidedAt: new Date(), reason },
    });
    if (r.count !== 1)
      throw AppError.conflict('The approval request is no longer pending', ERROR_CODES.CONFLICT);
  }
}
