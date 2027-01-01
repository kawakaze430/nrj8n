import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch16FeatureRepository } from '../db/batch16-postgres-repository';

export const LIVE_CANVAS_CRDT_EVENT_TYPE =
	'com.kestrel.r03.live_canvas_collaborative_editing_review_comments.v1';

export class LiveCanvasCrdtError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'LiveCanvasCrdtError';
	}
}

export const CreateLiveCanvasCrdtSchema = z.object({
	workflowId: z.string().min(3).max(128),
	crdtClockVector: z.record(z.string(), z.number().int().min(0)),
	activeEditorIds: z.array(z.string().min(1).max(64)).min(1).max(20),
	lockedNodeIds: z.array(z.string().min(1).max(64)).default([]),
	reviewComments: z
		.array(
			z.object({
				commentId: z.string().min(2).max(64),
				nodeId: z.string().min(1).max(64),
				authorId: z.string().min(1).max(64),
				body: z.string().min(1).max(1000),
				resolved: z.boolean().default(false),
			}),
		)
		.default([]),
	syncLatencyTargetMs: z.number().int().min(1).max(200).default(50),
});

export const UpdateLiveCanvasCrdtSchema = z.object({
	version: z.number().int().min(1),
	lockedNodeIds: z.array(z.string().min(1).max(64)),
	resolvedCommentIds: z.array(z.string().min(2).max(64)).default([]),
	sessionStatus: z.enum(['active', 'locked', 'merged', 'archived']),
});

export type CreateLiveCanvasCrdtInput = z.infer<typeof CreateLiveCanvasCrdtSchema>;
export type UpdateLiveCanvasCrdtInput = z.infer<typeof UpdateLiveCanvasCrdtSchema>;

export interface LiveCanvasCrdtPayload {
	workflowId: string;
	crdtClockVector: Record<string, number>;
	activeEditorIds: string[];
	lockedNodeIds: string[];
	reviewComments: Array<{
		commentId: string;
		nodeId: string;
		authorId: string;
		body: string;
		resolved: boolean;
	}>;
	syncLatencyTargetMs: number;
	stateVectorDigestSha256: string;
	sessionStatus: 'active' | 'locked' | 'merged' | 'archived';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class LiveCanvasCrdtService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch16FeatureRepository<LiveCanvasCrdtPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateLiveCanvasCrdtInput,
	): Promise<{
		record: FeatureStateRow<LiveCanvasCrdtPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateLiveCanvasCrdtSchema.parse(rawInput);

		if (input.syncLatencyTargetMs > 50) {
			throw new LiveCanvasCrdtError(
				400,
				'CRDT_LATENCY_SLA_EXCEEDED',
				'Live canvas CRDT sync target must be <= 50ms for multiplayer editing.',
			);
		}

		const degraded = this.circuitBreaker.getState() === 'OPEN';
		const digest = sha256Canonical({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			crdtClockVector: input.crdtClockVector,
			lockedNodeIds: input.lockedNodeIds,
		});

		const payload: LiveCanvasCrdtPayload = {
			workflowId: input.workflowId,
			crdtClockVector: input.crdtClockVector,
			activeEditorIds: Array.from(new Set(input.activeEditorIds)),
			lockedNodeIds: Array.from(new Set(input.lockedNodeIds)),
			reviewComments: input.reviewComments,
			syncLatencyTargetMs: input.syncLatencyTargetMs,
			stateVectorDigestSha256: digest,
			sessionStatus: degraded ? 'locked' : 'active',
			degradedFallbackUsed: degraded,
			cloudEvent: buildCloudEventEnvelope({
				type: LIVE_CANVAS_CRDT_EVENT_TYPE,
				source: `/nrj8n/tenants/${principal.tenantId}/live-canvas-crdt`,
				subject: input.workflowId,
				tenantId: principal.tenantId,
				data: {
					workflowId: input.workflowId,
					editorCount: input.activeEditorIds.length,
					commentCount: input.reviewComments.length,
				},
			}),
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F77',
				entityId: row.id,
				action: 'crdt_canvas_session_create',
				latencyMs: Math.max(1, Date.now() - startedAt),
			});
		}

		return { record: row, deduplicated, latencyMs: Math.max(1, Date.now() - startedAt) };
	}

	async list(tenantId: string, limit = 50): Promise<Array<FeatureStateRow<LiveCanvasCrdtPayload>>> {
		return await this.repo.listByTenant(tenantId, limit);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<LiveCanvasCrdtPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateLiveCanvasCrdtInput,
	): Promise<FeatureStateRow<LiveCanvasCrdtPayload>> {
		const input = UpdateLiveCanvasCrdtSchema.parse(rawInput);
		const current = await this.repo.findById(principal.tenantId, id);
		if (!current) {
			throw new LiveCanvasCrdtError(404, 'CRDT_SESSION_NOT_FOUND', `Session ${id} not found`);
		}
		const resolvedSet = new Set(input.resolvedCommentIds);
		const updatedComments = current.payload.reviewComments.map((c) => ({
			...c,
			resolved: c.resolved || resolvedSet.has(c.commentId),
		}));

		return await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current.payload,
				lockedNodeIds: Array.from(new Set(input.lockedNodeIds)),
				reviewComments: updatedComments,
				sessionStatus: input.sessionStatus,
			},
		});
	}

	async remove(tenantId: string, id: string): Promise<boolean> {
		return await this.repo.deleteById(tenantId, id);
	}
}
