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

export const WEBHOOK_FUZZER_EVENT_TYPE =
	'com.kestrel.r03.webhook_mock_capture_contract_fuzzing_sandbox.v1';

const PII_KEYS = new Set(['email', 'phone', 'ssn', 'cardNumber', 'password', 'apiKey', 'token']);

export class WebhookFuzzerError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'WebhookFuzzerError';
	}
}

export const CreateWebhookFuzzerSchema = z.object({
	webhookId: z.string().min(3).max(128),
	capturedPayload: z.record(z.string(), z.unknown()),
	fuzzCaseCount: z.number().int().min(1).max(200).default(50),
	maskPiiViaF56: z.boolean().default(true),
});

export const UpdateWebhookFuzzerSchema = z.object({
	version: z.number().int().min(1),
	sandboxStatus: z.enum(['ready', 'running', 'passed', 'failed', 'archived']),
	crashesFlagged: z.number().int().min(0).max(200).default(0),
});

export type CreateWebhookFuzzerInput = z.infer<typeof CreateWebhookFuzzerSchema>;
export type UpdateWebhookFuzzerInput = z.infer<typeof UpdateWebhookFuzzerSchema>;

export interface WebhookFuzzerPayload {
	webhookId: string;
	sanitizedFixture: Record<string, unknown>;
	piiFieldsMasked: number;
	fuzzCaseCount: number;
	fuzzCategories: readonly string[];
	crashesFlagged: number;
	fixtureDigestSha256: string;
	sandboxStatus: 'ready' | 'running' | 'passed' | 'failed' | 'archived';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function scrubPii(value: unknown): { cleaned: unknown; maskedCount: number } {
	if (Array.isArray(value)) {
		let total = 0;
		const cleaned = value.map((item) => {
			const res = scrubPii(item);
			total += res.maskedCount;
			return res.cleaned;
		});
		return { cleaned, maskedCount: total };
	}
	if (value !== null && typeof value === 'object') {
		let total = 0;
		const cleaned: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
			if (PII_KEYS.has(k)) {
				cleaned[k] = '[MASKED_F56]';
				total += 1;
			} else {
				const res = scrubPii(v);
				cleaned[k] = res.cleaned;
				total += res.maskedCount;
			}
		}
		return { cleaned, maskedCount: total };
	}
	return { cleaned: value, maskedCount: 0 };
}

export class WebhookFuzzerService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch15FeatureRepository<WebhookFuzzerPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateWebhookFuzzerInput,
	): Promise<{
		record: FeatureStateRow<WebhookFuzzerPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateWebhookFuzzerSchema.parse(rawInput);

		if (!input.maskPiiViaF56) {
			throw new WebhookFuzzerError(
				403,
				'FUZZER_UNMASKED_PII_FORBIDDEN',
				'Live webhook fixtures must enable F56 PII masking before entering dev sandboxes.',
			);
		}

		const { cleaned, maskedCount } = scrubPii(input.capturedPayload);
		const sanitizedFixture = cleaned as Record<string, unknown>;
		const fixtureDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			webhookId: input.webhookId,
			sanitizedFixture,
			fuzzCaseCount: input.fuzzCaseCount,
		});

		const fuzzCategories = ['nulls', 'unicode_overflow', 'array_10x', 'malformed_dates'] as const;

		const cloudEvent = buildCloudEventEnvelope({
			type: WEBHOOK_FUZZER_EVENT_TYPE,
			source: 'urn:nrj8n:batch15:r03-f71',
			subject: input.webhookId,
			tenantId: principal.tenantId,
			data: {
				webhookId: input.webhookId,
				fuzzCaseCount: input.fuzzCaseCount,
				piiFieldsMasked: maskedCount,
				fixtureDigestSha256,
			},
		});

		const payload: WebhookFuzzerPayload = {
			webhookId: input.webhookId,
			sanitizedFixture,
			piiFieldsMasked: maskedCount,
			fuzzCaseCount: input.fuzzCaseCount,
			fuzzCategories,
			crashesFlagged: 0,
			fixtureDigestSha256,
			sandboxStatus: 'ready',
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
			featureId: 'R03-F71',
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
	): Promise<readonly FeatureStateRow<WebhookFuzzerPayload>[]> {
		return await this.repo.listByTenant(principal.tenantId, limit, offset);
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<FeatureStateRow<WebhookFuzzerPayload> | null> {
		return await this.repo.findById(principal.tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateWebhookFuzzerInput,
	): Promise<{
		record: FeatureStateRow<WebhookFuzzerPayload> | null;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = UpdateWebhookFuzzerSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(0, Date.now() - startedAt) };
		}

		const current = existing.payload;
		const cloudEvent = buildCloudEventEnvelope({
			type: WEBHOOK_FUZZER_EVENT_TYPE,
			source: 'urn:nrj8n:batch15:r03-f71',
			subject: current.webhookId,
			tenantId: principal.tenantId,
			data: {
				webhookId: current.webhookId,
				sandboxStatus: input.sandboxStatus,
				crashesFlagged: input.crashesFlagged,
			},
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current,
				sandboxStatus: input.sandboxStatus,
				crashesFlagged: input.crashesFlagged,
				cloudEvent,
			},
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F71',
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
				featureId: 'R03-F71',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}
