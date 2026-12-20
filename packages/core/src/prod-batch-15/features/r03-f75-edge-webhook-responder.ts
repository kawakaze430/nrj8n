import { createHmac, timingSafeEqual } from 'node:crypto';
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
import type { PostgresBatch15FeatureRepository } from '../db/batch15-postgres-repository';

export const EDGE_WEBHOOK_RESPONDER_EVENT_TYPE =
	'com.kestrel.r03.visual_edge_function_trigger_sub20ms_webhook_responder.v1';

export class EdgeWebhookResponderError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'EdgeWebhookResponderError';
	}
}

export const CreateEdgeWebhookResponderSchema = z.object({
	provider: z.enum(['slack', 'stripe', 'twilio', 'generic_hmac']),
	edgePop: z.string().min(3).max(64).default('bom-01'),
	rawBody: z.string().min(2).max(16384),
	hmacSignatureHex: z.string().min(32).max(128).optional(),
	targetJetstreamStream: z.string().min(3).max(128).default('nrj8n.webhooks.regional'),
});

export const UpdateEdgeWebhookResponderSchema = z.object({
	version: z.number().int().min(1),
	enqueueStatus: z.enum(['accepted_202', 'dispatched', 'dead_lettered', 'archived']),
	verifySignatureHex: z.string().min(32).max(128).optional(),
});

export type CreateEdgeWebhookResponderInput = z.infer<typeof CreateEdgeWebhookResponderSchema>;
export type UpdateEdgeWebhookResponderInput = z.infer<typeof UpdateEdgeWebhookResponderSchema>;

export interface EdgeWebhookResponderPayload {
	provider: 'slack' | 'stripe' | 'twilio' | 'generic_hmac';
	edgePop: string;
	bodyDigestSha256: string;
	expectedHmacHex: string;
	hmacVerified: boolean;
	targetJetstreamStream: string;
	ackStatusCode: 202;
	ackLatencyBudgetMs: 20;
	enqueueStatus: 'accepted_202' | 'dispatched' | 'dead_lettered' | 'archived';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function safeEqualHex(expected: string, provided: string): boolean {
	const a = Buffer.from(expected, 'utf8');
	const b = Buffer.from(provided, 'utf8');
	return a.length === b.length && timingSafeEqual(a, b);
}

export class EdgeWebhookResponderService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch15FeatureRepository<EdgeWebhookResponderPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
	) {
		if (!signingSecret || signingSecret.length < 16) {
			throw new EdgeWebhookResponderError(
				500,
				'EDGE_WEBHOOK_SIGNING_SECRET_INVALID',
				'signingSecret must be at least 16 characters.',
			);
		}
	}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateEdgeWebhookResponderInput,
	): Promise<{
		record: FeatureStateRow<EdgeWebhookResponderPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateEdgeWebhookResponderSchema.parse(rawInput);

		const expectedHmacHex = createHmac('sha256', this.signingSecret)
			.update(input.rawBody)
			.digest('hex');

		if (
			input.hmacSignatureHex !== undefined &&
			!safeEqualHex(expectedHmacHex, input.hmacSignatureHex)
		) {
			throw new EdgeWebhookResponderError(
				403,
				'EDGE_WEBHOOK_HMAC_INVALID',
				'Edge webhook HMAC-SHA256 verification failed.',
			);
		}

		const bodyDigestSha256 = sha256Canonical({ rawBody: input.rawBody });

		const cloudEvent = buildCloudEventEnvelope({
			type: EDGE_WEBHOOK_RESPONDER_EVENT_TYPE,
			source: `urn:nrj8n:batch15:r03-f75:${input.edgePop}`,
			subject: input.provider,
			tenantId: principal.tenantId,
			data: {
				provider: input.provider,
				edgePop: input.edgePop,
				bodyDigestSha256,
				ackStatusCode: 202,
				targetJetstreamStream: input.targetJetstreamStream,
			},
		});

		const payload: EdgeWebhookResponderPayload = {
			provider: input.provider,
			edgePop: input.edgePop,
			bodyDigestSha256,
			expectedHmacHex,
			hmacVerified: input.hmacSignatureHex !== undefined,
			targetJetstreamStream: input.targetJetstreamStream,
			ackStatusCode: 202,
			ackLatencyBudgetMs: 20,
			enqueueStatus: 'accepted_202',
			degradedFallbackUsed: this.circuitBreaker.getState() === 'OPEN',
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F75',
			entityId: row.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs,
		});

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		principal: { tenantId: string },
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<EdgeWebhookResponderPayload>[]> {
		return await this.repo.listByTenant(principal.tenantId, limit, offset);
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<FeatureStateRow<EdgeWebhookResponderPayload> | null> {
		return await this.repo.findById(principal.tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateEdgeWebhookResponderInput,
	): Promise<{
		record: FeatureStateRow<EdgeWebhookResponderPayload> | null;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = UpdateEdgeWebhookResponderSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(0, Date.now() - startedAt) };
		}

		const current = existing.payload;
		if (
			input.verifySignatureHex !== undefined &&
			!safeEqualHex(current.expectedHmacHex, input.verifySignatureHex)
		) {
			throw new EdgeWebhookResponderError(
				403,
				'EDGE_WEBHOOK_HMAC_INVALID',
				'Edge webhook HMAC-SHA256 verification failed on update.',
			);
		}

		const cloudEvent = buildCloudEventEnvelope({
			type: EDGE_WEBHOOK_RESPONDER_EVENT_TYPE,
			source: `urn:nrj8n:batch15:r03-f75:${current.edgePop}`,
			subject: current.provider,
			tenantId: principal.tenantId,
			data: {
				provider: current.provider,
				enqueueStatus: input.enqueueStatus,
			},
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current,
				enqueueStatus: input.enqueueStatus,
				hmacVerified: current.hmacVerified || input.verifySignatureHex !== undefined,
				cloudEvent,
			},
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F75',
				entityId: id,
				action: 'update',
				latencyMs,
			});
		}

		return { record: updated, latencyMs };
	}

	async delete(principal: { tenantId: string; actorId: string }, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F75',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}
