import { performance } from 'node:perf_hooks';
import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
} from '../db/postgres-repository';
import {
	buildCloudEventEnvelope,
	buildSes2ErrorEnvelope,
	type CloudEventEnvelope,
	type Ses2ErrorEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../shared/resilience-and-crypto';

export const HITL_APPROVAL_FEATURE_ID = 'R03-F03' as const;
export const HITL_APPROVAL_EVENT_TYPE =
	'com.kestrel.r03.human_in_the_loop_approval_nodes.v1' as const;
const HITL_APPROVAL_EVENT_SOURCE = '/kestrel/core/r03-f03-hitl-approvals';

export const CreateHitlApprovalSchema = z.object({
	workflowId: z.string().min(1),
	nodeId: z.string().min(1),
	title: z.string().min(1),
	requiredQuorum: z.number().int().min(1).max(20).default(1),
	approvers: z.array(z.string().min(1)).min(1),
	expiresInSeconds: z.number().int().min(60).max(604800).default(3600),
	metadata: z.record(z.string(), z.unknown()).optional(),
});

export const UpdateHitlApprovalSchema = z.object({
	version: z.number().int().min(1),
	decision: z.enum(['approve', 'reject', 'escalate']),
	actorId: z.string().min(1).optional(),
	comment: z.string().optional(),
	lamportClock: z.number().int().min(0),
});

export type CreateHitlApprovalInput = z.infer<typeof CreateHitlApprovalSchema>;
export type UpdateHitlApprovalInput = z.infer<typeof UpdateHitlApprovalSchema>;
export type HitlDecisionAction = 'approve' | 'reject' | 'escalate';
export type HitlApprovalStatus = 'pending' | 'approved' | 'rejected' | 'escalated';

export interface HitlApprovalDecision {
	readonly actorId: string;
	readonly decision: HitlDecisionAction;
	readonly comment?: string;
	readonly lamportClock: number;
	readonly decidedAt: string;
}

export interface HitlApprovalPayload {
	readonly workflowId: string;
	readonly nodeId: string;
	readonly title: string;
	readonly requiredQuorum: number;
	readonly approvers: readonly string[];
	readonly decisions: readonly HitlApprovalDecision[];
	readonly lamportClock: number;
	readonly quorumMet: boolean;
	readonly rejected: boolean;
	readonly expiresAt: string;
	readonly metadata?: Record<string, unknown>;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export interface HitlPrincipal {
	readonly tenantId: string;
	readonly actorId: string;
}

export interface HitlApprovalServiceOptions {
	readonly repo: PostgresFeatureStateRepository<HitlApprovalPayload>;
	readonly ledger: PostgresUsageLedgerRepository;
	readonly circuitBreaker?: SlidingWindowCircuitBreaker;
	readonly downstreamNotifier?: (event: CloudEventEnvelope<unknown>) => Promise<void>;
}

export interface CreateHitlApprovalResult {
	readonly record: FeatureStateRow<HitlApprovalPayload>;
	readonly deduplicated: boolean;
	readonly degradedFallbackUsed: boolean;
}

export class HitlApprovalError extends Error {
	public readonly code: string;
	public readonly statusCode: number;

	constructor(code: string, message: string, statusCode: number) {
		super(message);
		this.name = 'HitlApprovalError';
		this.code = code;
		this.statusCode = statusCode;
	}
}

export class HitlApprovalService {
	private readonly repo: PostgresFeatureStateRepository<HitlApprovalPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly downstreamNotifier?: (event: CloudEventEnvelope<unknown>) => Promise<void>;

	constructor(options: HitlApprovalServiceOptions) {
		this.repo = options.repo;
		this.ledger = options.ledger;
		this.circuitBreaker = options.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.downstreamNotifier = options.downstreamNotifier;
	}

	public async create(
		principal: HitlPrincipal,
		idempotencyKey: string,
		input: z.infer<typeof CreateHitlApprovalSchema>,
	): Promise<CreateHitlApprovalResult> {
		const startedAt = performance.now();
		const parsed = CreateHitlApprovalSchema.parse(input);
		const uniqueApprovers = Array.from(new Set(parsed.approvers));

		if (parsed.requiredQuorum > uniqueApprovers.length) {
			throw new HitlApprovalError(
				'INVALID_QUORUM',
				`Required quorum (${parsed.requiredQuorum}) cannot exceed unique approver count (${uniqueApprovers.length}).`,
				400,
			);
		}

		const nowMs = Date.now();
		const nowIso = new Date(nowMs).toISOString();
		const expiresAt = new Date(nowMs + parsed.expiresInSeconds * 1000).toISOString();

		const cloudEvent = buildCloudEventEnvelope<Record<string, unknown>>({
			type: HITL_APPROVAL_EVENT_TYPE,
			source: HITL_APPROVAL_EVENT_SOURCE,
			subject: `${parsed.workflowId}:${parsed.nodeId}`,
			tenantId: principal.tenantId,
			nowIso,
			data: {
				workflowId: parsed.workflowId,
				nodeId: parsed.nodeId,
				title: parsed.title,
				requiredQuorum: parsed.requiredQuorum,
				approvers: uniqueApprovers,
				expiresAt,
				actorId: principal.actorId,
				idempotencyKey,
			},
		});

		let degradedFallbackUsed = false;
		if (this.downstreamNotifier) {
			const notifier = this.downstreamNotifier;
			const dispatchOutcome = await this.circuitBreaker.execute<{
				delivered: boolean;
				errorEnvelope?: Ses2ErrorEnvelope;
			}>(
				async () => {
					await notifier(cloudEvent);
					return { delivered: true as const };
				},
				(reason: Error) => ({
					delivered: false as const,
					errorEnvelope: buildSes2ErrorEnvelope({
						code: 'HITL_NOTIFIER_DEGRADED_FALLBACK',
						message: `Downstream HITL notification degraded; approval persisted for retry (${reason.message}).`,
						retryable: true,
						degradedFallbackUsed: true,
						correlationId: cloudEvent.id,
					}),
				}),
			);
			degradedFallbackUsed = dispatchOutcome.degradedFallbackUsed;
		}

		const payload: HitlApprovalPayload = {
			workflowId: parsed.workflowId,
			nodeId: parsed.nodeId,
			title: parsed.title,
			requiredQuorum: parsed.requiredQuorum,
			approvers: uniqueApprovers,
			decisions: [],
			lamportClock: 0,
			quorumMet: false,
			rejected: false,
			expiresAt,
			...(parsed.metadata !== undefined ? { metadata: parsed.metadata } : {}),
			cloudEvent,
			degradedFallbackUsed,
		};

		const status: HitlApprovalStatus = 'pending';
		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			status,
			payload,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status,
			payload,
			auditChecksum,
		});

		const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: HITL_APPROVAL_FEATURE_ID,
			entityId: record.id,
			action: deduplicated ? 'hitl_approval.create_deduplicated' : 'hitl_approval.create',
			latencyMs,
		});

		return {
			record,
			deduplicated,
			degradedFallbackUsed,
		};
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<HitlApprovalPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<HitlApprovalPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async decide(
		principal: HitlPrincipal,
		id: string,
		input: z.infer<typeof UpdateHitlApprovalSchema>,
	): Promise<FeatureStateRow<HitlApprovalPayload>> {
		const startedAt = performance.now();
		const parsed = UpdateHitlApprovalSchema.parse(input);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			throw new HitlApprovalError(
				'HITL_APPROVAL_NOT_FOUND',
				`HITL approval record ${id} not found for tenant ${principal.tenantId}.`,
				404,
			);
		}

		const effectiveActorId = parsed.actorId ?? principal.actorId;
		const alreadyDecided = existing.payload.decisions.some(
			(entry) => entry.actorId === effectiveActorId,
		);
		if (alreadyDecided) {
			throw new HitlApprovalError(
				'DUPLICATE_APPROVER_DECISION',
				`Actor ${effectiveActorId} has already recorded a decision on HITL approval ${id}.`,
				409,
			);
		}

		const nextClock = Math.max(existing.payload.lamportClock, parsed.lamportClock) + 1;
		const decidedAt = new Date().toISOString();

		const newDecision: HitlApprovalDecision = {
			actorId: effectiveActorId,
			decision: parsed.decision,
			...(parsed.comment !== undefined ? { comment: parsed.comment } : {}),
			lamportClock: nextClock,
			decidedAt,
		};

		const updatedDecisions: readonly HitlApprovalDecision[] = [
			...existing.payload.decisions,
			newDecision,
		];

		const approvalCount = updatedDecisions.filter((entry) => entry.decision === 'approve').length;
		const rejected =
			existing.payload.rejected || updatedDecisions.some((entry) => entry.decision === 'reject');
		const escalated = updatedDecisions.some((entry) => entry.decision === 'escalate');
		const quorumMet = !rejected && approvalCount >= existing.payload.requiredQuorum;

		let nextStatus: HitlApprovalStatus;
		if (rejected) {
			nextStatus = 'rejected';
		} else if (quorumMet) {
			nextStatus = 'approved';
		} else if (parsed.decision === 'escalate' || escalated) {
			nextStatus = 'escalated';
		} else {
			nextStatus = 'pending';
		}

		const updatedPayload: HitlApprovalPayload = {
			...existing.payload,
			decisions: updatedDecisions,
			lamportClock: nextClock,
			quorumMet,
			rejected,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			id,
			version: parsed.version + 1,
			status: nextStatus,
			payload: updatedPayload,
		});

		const updatedRecord = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: parsed.version,
			status: nextStatus,
			payload: updatedPayload,
			auditChecksum,
		});

		const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: effectiveActorId,
			featureId: HITL_APPROVAL_FEATURE_ID,
			entityId: updatedRecord.id,
			action: `hitl_approval.decide.${parsed.decision}`,
			latencyMs,
		});

		return updatedRecord;
	}

	public async remove(principal: HitlPrincipal, id: string): Promise<boolean> {
		const startedAt = performance.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);

		const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: HITL_APPROVAL_FEATURE_ID,
			entityId: id,
			action: deleted ? 'hitl_approval.delete' : 'hitl_approval.delete_noop',
			latencyMs,
		});

		return deleted;
	}
}
