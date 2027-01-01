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
import type { PostgresBatch6FeatureRepository } from '../db/batch6-postgres-repository';

export const BRANDED_EMAIL_EVENT_TYPE =
	'com.kestrel.r03.r25_branded_email_edge_inbound_reply_pipe.v1';

export class BrandedEmailError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'BrandedEmailError';
	}
}

export const CreateBrandedEmailSchema = z.object({
	senderDomain: z
		.string()
		.min(3)
		.max(253)
		.regex(/^[a-z0-9.-]+\.[a-z]{2,}$/i, 'Invalid sender domain'),
	dkimSelector: z
		.string()
		.min(2)
		.max(63)
		.regex(/^[a-z0-9_-]+$/i)
		.default('kestrel1'),
	fromAddress: z.string().email(),
	toAddress: z.string().email(),
	subject: z.string().min(1).max(240),
	bodyText: z.string().min(1).max(16384),
	mtaStsMode: z.enum(['enforce', 'testing']).default('enforce'),
	threadId: z.string().min(2).max(128).optional(),
	simulatedEnqueueMs: z.number().min(0).max(5000).default(35),
});

export const UpdateBrandedEmailSchema = z.object({
	version: z.number().int().min(1),
	deliveryStatus: z.enum(['enqueued', 'delivered', 'bounced', 'replied']).optional(),
	inboundReplyToken: z.string().min(16).max(256).optional(),
	inboundReplyBody: z.string().min(1).max(8192).optional(),
});

export type CreateBrandedEmailInput = z.infer<typeof CreateBrandedEmailSchema>;
export type UpdateBrandedEmailInput = z.infer<typeof UpdateBrandedEmailSchema>;

export interface BrandedEmailPayload {
	senderDomain: string;
	dkimSelector: string;
	fromAddress: string;
	toAddress: string;
	subject: string;
	bodySha256: string;
	mtaStsMode: 'enforce' | 'testing';
	dkimSignature: string;
	replyToAddress: string;
	replyTokenMac: string;
	deliveryStatus: 'enqueued' | 'delivered' | 'bounced' | 'replied' | 'queued-fallback';
	enqueueLatencyMs: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	inboundReplyCount: number;
	lastInboundReplySha256: string | null;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type RelayDispatchFn = (params: {
	fromAddress: string;
	toAddress: string;
	dkimSignature: string;
}) => Promise<{ enqueueLatencyMs: number }>;

export function computeDkimSignature(params: {
	tenantId: string;
	senderDomain: string;
	dkimSelector: string;
	fromAddress: string;
	toAddress: string;
	subject: string;
	bodySha256: string;
	signingSecret: string;
}): string {
	const canonical = `${params.tenantId}|${params.senderDomain}|${params.dkimSelector}|${params.fromAddress}|${params.toAddress}|${params.subject}|${params.bodySha256}`;
	return createHmac('sha256', params.signingSecret).update(canonical, 'utf8').digest('base64url');
}

export function computeInboundReplyMac(
	tenantId: string,
	threadKey: string,
	signingSecret: string,
): string {
	return createHmac('sha256', signingSecret)
		.update(`reply:${tenantId}:${threadKey}`, 'utf8')
		.digest('hex')
		.slice(0, 32);
}

export function verifyInboundReplyMac(
	tenantId: string,
	threadKey: string,
	providedMac: string,
	signingSecret: string,
): boolean {
	const expected = computeInboundReplyMac(tenantId, threadKey, signingSecret);
	const expectedBuf = Buffer.from(expected, 'utf8');
	const providedBuf = Buffer.from(providedMac, 'utf8');
	if (expectedBuf.length !== providedBuf.length) {
		return false;
	}
	return timingSafeEqual(expectedBuf, providedBuf);
}

export class BrandedEmailService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch6FeatureRepository<BrandedEmailPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly relayDispatchFn?: RelayDispatchFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateBrandedEmailInput,
	): Promise<{
		record: FeatureStateRow<BrandedEmailPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateBrandedEmailSchema.parse(rawInput);

		const fromDomain = input.fromAddress.split('@')[1]?.toLowerCase() ?? '';
		if (fromDomain !== input.senderDomain.toLowerCase()) {
			throw new BrandedEmailError(
				400,
				'DKIM_DOMAIN_MISMATCH',
				`fromAddress domain '${fromDomain}' must match senderDomain '${input.senderDomain}' for DMARC/DKIM alignment.`,
			);
		}

		const bodySha256 = sha256Canonical({
			subject: input.subject,
			bodyText: input.bodyText,
		});

		const dkimSignature = computeDkimSignature({
			tenantId: principal.tenantId,
			senderDomain: input.senderDomain.toLowerCase(),
			dkimSelector: input.dkimSelector,
			fromAddress: input.fromAddress,
			toAddress: input.toAddress,
			subject: input.subject,
			bodySha256,
			signingSecret: this.signingSecret,
		});

		const threadKey = input.threadId ?? bodySha256.slice(0, 16);
		const replyTokenMac = computeInboundReplyMac(principal.tenantId, threadKey, this.signingSecret);
		const replyToAddress = `reply+${threadKey}.${replyTokenMac}@${input.senderDomain.toLowerCase()}`;

		const { result: relayOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			enqueueLatencyMs: number;
			status: 'enqueued' | 'queued-fallback';
		}>(
			async () => {
				if (this.relayDispatchFn) {
					const dispatched = await this.relayDispatchFn({
						fromAddress: input.fromAddress,
						toAddress: input.toAddress,
						dkimSignature,
					});
					return { enqueueLatencyMs: dispatched.enqueueLatencyMs, status: 'enqueued' };
				}
				return { enqueueLatencyMs: input.simulatedEnqueueMs, status: 'enqueued' };
			},
			() => ({
				enqueueLatencyMs: Math.max(1, Date.now() - startedAt),
				status: 'queued-fallback',
			}),
		);

		const slaTargetMet = relayOutcome.enqueueLatencyMs < 120;
		const cloudEvent = buildCloudEventEnvelope({
			type: BRANDED_EMAIL_EVENT_TYPE,
			source: '/nrj8n/comms/email-edge',
			subject: `${input.senderDomain}:${threadKey}`,
			tenantId: principal.tenantId,
			data: {
				senderDomain: input.senderDomain.toLowerCase(),
				dkimSelector: input.dkimSelector,
				mtaStsMode: input.mtaStsMode,
				deliveryStatus: relayOutcome.status,
				enqueueLatencyMs: relayOutcome.enqueueLatencyMs,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: BrandedEmailPayload = {
			senderDomain: input.senderDomain.toLowerCase(),
			dkimSelector: input.dkimSelector,
			fromAddress: input.fromAddress,
			toAddress: input.toAddress,
			subject: input.subject,
			bodySha256,
			mtaStsMode: input.mtaStsMode,
			dkimSignature,
			replyToAddress,
			replyTokenMac,
			deliveryStatus: relayOutcome.status,
			enqueueLatencyMs: relayOutcome.enqueueLatencyMs,
			slaTargetMet,
			degradedFallbackUsed,
			inboundReplyCount: 0,
			lastInboundReplySha256: null,
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F26',
				entityId: row.id,
				action: 'create',
				latencyMs,
			});
		}

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<BrandedEmailPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<BrandedEmailPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateBrandedEmailInput,
	): Promise<{ record: FeatureStateRow<BrandedEmailPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateBrandedEmailSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		let inboundReplyCount = existing.payload.inboundReplyCount;
		let lastInboundReplySha256 = existing.payload.lastInboundReplySha256;
		let deliveryStatus = input.deliveryStatus ?? existing.payload.deliveryStatus;

		if (input.inboundReplyBody !== undefined) {
			const threadKey = existing.payload.replyToAddress.split('+')[1]?.split('.')[0] ?? '';
			if (
				!input.inboundReplyToken ||
				!verifyInboundReplyMac(
					principal.tenantId,
					threadKey,
					input.inboundReplyToken,
					this.signingSecret,
				)
			) {
				throw new BrandedEmailError(
					403,
					'INVALID_INBOUND_REPLY_TOKEN',
					'Inbound reply HMAC token verification failed.',
				);
			}
			inboundReplyCount += 1;
			lastInboundReplySha256 = sha256Canonical({
				id,
				inboundReplyCount,
				body: input.inboundReplyBody,
			});
			deliveryStatus = 'replied';
		}

		const nextPayload: BrandedEmailPayload = {
			...existing.payload,
			deliveryStatus,
			inboundReplyCount,
			lastInboundReplySha256,
			cloudEvent: buildCloudEventEnvelope({
				type: BRANDED_EMAIL_EVENT_TYPE,
				source: '/nrj8n/comms/email-edge',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					deliveryStatus,
					inboundReplyCount,
				},
			}),
		};

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});
		if (!updated) {
			return null;
		}

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F26',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async delete(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F26',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
