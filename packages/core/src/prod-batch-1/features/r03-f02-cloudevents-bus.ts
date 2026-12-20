import { z } from 'zod';
import { constantTimeEqualUtf8 } from '../../security/nrj8n-auth-guard';
import type {
	FeatureStateRow,
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
} from '../db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	canonicalJson,
	hmacSha256Hex,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../shared/resilience-and-crypto';

export const CreateCloudEventPublishSchema = z.object({
	eventType: z.string().min(3).max(200),
	source: z.string().min(1).max(256),
	subject: z.string().min(1).max(256),
	targetChannel: z
		.enum(['internal-bus', 'webhook', 'grpc-stream', 'dead-letter'])
		.default('internal-bus'),
	data: z.record(z.unknown()),
});

export const UpdateCloudEventSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['published', 'delivered', 'retrying', 'dead_lettered', 'acknowledged']),
	deliveryAttempt: z.number().int().min(0).optional(),
});

export interface CloudEventsBusPayload {
	readonly targetChannel: string;
	readonly envelope: CloudEventEnvelope<Record<string, unknown>>;
	readonly hmacSignatureHex: string;
	readonly deliveryAttempts: number;
	readonly degradedFallbackUsed: boolean;
}

export class CloudEventsBusService {
	private readonly repo: PostgresFeatureStateRepository<CloudEventsBusPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly signingSecret: string;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly transportPublishFn?: (
		envelope: CloudEventEnvelope<Record<string, unknown>>,
		signatureHex: string,
	) => Promise<void>;

	constructor(params: {
		repo: PostgresFeatureStateRepository<CloudEventsBusPayload>;
		ledger: PostgresUsageLedgerRepository;
		signingSecret: string;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		transportPublishFn?: (
			envelope: CloudEventEnvelope<Record<string, unknown>>,
			signatureHex: string,
		) => Promise<void>;
	}) {
		if (!params.signingSecret || params.signingSecret.trim().length < 32) {
			throw new Error('NRJ8N_SIGNING_SECRET must be at least 32 characters (fail-closed).');
		}
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.signingSecret = params.signingSecret;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.transportPublishFn = params.transportPublishFn;
	}

	public signEnvelope(envelope: CloudEventEnvelope<Record<string, unknown>>): string {
		return hmacSha256Hex(canonicalJson(envelope), this.signingSecret);
	}

	public verifyEnvelopeSignature(
		envelope: CloudEventEnvelope<Record<string, unknown>>,
		signatureHex: string,
	): boolean {
		const expected = this.signEnvelope(envelope);
		return constantTimeEqualUtf8(expected, signatureHex);
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: z.infer<typeof CreateCloudEventPublishSchema>,
	): Promise<{
		record: FeatureStateRow<CloudEventsBusPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startMs = Date.now();
		const input = CreateCloudEventPublishSchema.parse(rawInput);

		const envelope = buildCloudEventEnvelope({
			type: input.eventType || 'com.kestrel.r03.cloudevents_cross_platform_bus.v1',
			source: input.source,
			subject: input.subject,
			tenantId: principal.tenantId,
			data: input.data,
		});
		const hmacSignatureHex = this.signEnvelope(envelope);

		const { degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				if (this.transportPublishFn) {
					await this.transportPublishFn(envelope, hmacSignatureHex);
				}
				return 'published';
			},
			() => 'dead_lettered',
		);

		const payload: CloudEventsBusPayload = {
			targetChannel: degradedFallbackUsed ? 'dead-letter' : input.targetChannel,
			envelope,
			hmacSignatureHex,
			deliveryAttempts: 1,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			eventId: envelope.id,
			hmacSignatureHex,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: degradedFallbackUsed ? 'dead_lettered' : 'published',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F02',
			entityId: record.id,
			action: deduplicated ? 'publish_deduplicated' : 'publish',
			latencyMs: Date.now() - startMs,
		});

		return { record, deduplicated, degradedFallbackUsed };
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<CloudEventsBusPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<CloudEventsBusPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: z.infer<typeof UpdateCloudEventSchema>,
	): Promise<FeatureStateRow<CloudEventsBusPayload> | null> {
		const startMs = Date.now();
		const input = UpdateCloudEventSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;

		const nextPayload: CloudEventsBusPayload = {
			...existing.payload,
			deliveryAttempts: input.deliveryAttempt ?? existing.payload.deliveryAttempts + 1,
		};

		const auditChecksum = sha256Canonical({
			id,
			tenantId: principal.tenantId,
			status: input.status,
			deliveryAttempts: nextPayload.deliveryAttempts,
			version: input.version + 1,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: input.status,
			payload: nextPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F02',
			entityId: id,
			action: 'update',
			latencyMs: Date.now() - startMs,
		});

		return updated;
	}

	public async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<boolean> {
		const startMs = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F02',
				entityId: id,
				action: 'delete',
				latencyMs: Date.now() - startMs,
			});
		}
		return deleted;
	}
}
