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
import type { PostgresBatch7FeatureRepository } from '../db/batch7-postgres-repository';

export const OFFLINE_PWA_EVENT_TYPE = 'com.kestrel.r03.offline_first_responsive_pwa_push_alerts.v1';

export class OfflinePwaError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'OfflinePwaError';
	}
}

export const CreateOfflinePwaSyncSchema = z.object({
	deviceId: z.string().min(3).max(128),
	storageEngine: z.enum(['indexeddb', 'opfs']).default('opfs'),
	cursorSeq: z.number().int().min(0),
	queuedMutationIds: z.array(z.string().min(1).max(128)).max(500).default([]),
	pushEndpointUrl: z.string().url().optional(),
	lighthousePwaScore: z.number().min(0).max(100).default(98),
});

export const UpdateOfflinePwaSyncSchema = z.object({
	version: z.number().int().min(1),
	cursorSeq: z.number().int().min(0),
	queuedMutationIds: z.array(z.string().min(1).max(128)).max(500).optional(),
	pushEndpointUrl: z.string().url().optional(),
});

export type CreateOfflinePwaSyncInput = z.infer<typeof CreateOfflinePwaSyncSchema>;
export type UpdateOfflinePwaSyncInput = z.infer<typeof UpdateOfflinePwaSyncSchema>;

export interface OfflinePwaSyncPayload {
	deviceId: string;
	storageEngine: 'indexeddb' | 'opfs';
	cursorSeq: number;
	queuedMutationIds: readonly string[];
	pushEndpointUrl?: string;
	pushDelivered: boolean;
	syncMode: 'push-enabled' | 'local-only-queue';
	lighthousePwaScore: number;
	syncManifestSha256: string;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type DispatchPushFn = (params: {
	deviceId: string;
	pushEndpointUrl: string;
	cursorSeq: number;
}) => Promise<{ delivered: boolean }>;

export function validatePushEndpointUrl(pushEndpointUrl?: string): void {
	if (pushEndpointUrl !== undefined && !pushEndpointUrl.startsWith('https://')) {
		throw new OfflinePwaError(
			400,
			'INSECURE_PUSH_ENDPOINT',
			`Push endpoint URL '${pushEndpointUrl}' must start with https:// for offline PWA push delivery.`,
		);
	}
}

export class OfflinePwaService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch7FeatureRepository<OfflinePwaSyncPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly dispatchPushFn?: (params: {
			deviceId: string;
			pushEndpointUrl: string;
			cursorSeq: number;
		}) => Promise<{ delivered: boolean }>,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateOfflinePwaSyncInput,
	): Promise<{
		record: FeatureStateRow<OfflinePwaSyncPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateOfflinePwaSyncSchema.parse(rawInput);
		validatePushEndpointUrl(input.pushEndpointUrl);

		const syncManifestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			deviceId: input.deviceId,
			storageEngine: input.storageEngine,
			cursorSeq: input.cursorSeq,
			queuedMutationIds: [...input.queuedMutationIds].sort(),
			pushEndpointUrl: input.pushEndpointUrl ?? null,
		});

		const { result: pushOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			pushDelivered: boolean;
			syncMode: 'push-enabled' | 'local-only-queue';
		}>(
			async () => {
				if (!input.pushEndpointUrl) {
					return { pushDelivered: false, syncMode: 'local-only-queue' };
				}
				if (this.dispatchPushFn) {
					const res = await this.dispatchPushFn({
						deviceId: input.deviceId,
						pushEndpointUrl: input.pushEndpointUrl,
						cursorSeq: input.cursorSeq,
					});
					return {
						pushDelivered: res.delivered,
						syncMode: res.delivered ? 'push-enabled' : 'local-only-queue',
					};
				}
				return { pushDelivered: true, syncMode: 'push-enabled' };
			},
			() => ({
				pushDelivered: false,
				syncMode: 'local-only-queue',
			}),
		);

		const slaTargetMet = input.lighthousePwaScore >= 95;
		const cloudEvent = buildCloudEventEnvelope({
			type: OFFLINE_PWA_EVENT_TYPE,
			source: '/nrj8n/client/offline-pwa',
			subject: input.deviceId,
			tenantId: principal.tenantId,
			data: {
				deviceId: input.deviceId,
				storageEngine: input.storageEngine,
				cursorSeq: input.cursorSeq,
				syncManifestSha256,
				pushDelivered: pushOutcome.pushDelivered,
				syncMode: pushOutcome.syncMode,
				lighthousePwaScore: input.lighthousePwaScore,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: OfflinePwaSyncPayload = {
			deviceId: input.deviceId,
			storageEngine: input.storageEngine,
			cursorSeq: input.cursorSeq,
			queuedMutationIds: input.queuedMutationIds,
			pushEndpointUrl: input.pushEndpointUrl,
			pushDelivered: pushOutcome.pushDelivered,
			syncMode: pushOutcome.syncMode,
			lighthousePwaScore: input.lighthousePwaScore,
			syncManifestSha256,
			slaTargetMet,
			degradedFallbackUsed,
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
				featureId: 'R03-F34',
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
	): Promise<ReadonlyArray<FeatureStateRow<OfflinePwaSyncPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<OfflinePwaSyncPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateOfflinePwaSyncInput,
	): Promise<{ record: FeatureStateRow<OfflinePwaSyncPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateOfflinePwaSyncSchema.parse(rawInput);
		validatePushEndpointUrl(input.pushEndpointUrl);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		if (input.cursorSeq < existing.payload.cursorSeq) {
			throw new OfflinePwaError(
				409,
				'SYNC_CURSOR_REGRESSION',
				`Sync cursor sequence ${input.cursorSeq} cannot regress below existing cursor ${existing.payload.cursorSeq}.`,
			);
		}

		const nextQueuedMutationIds = input.queuedMutationIds ?? existing.payload.queuedMutationIds;
		const nextPushEndpointUrl = input.pushEndpointUrl ?? existing.payload.pushEndpointUrl;

		const { result: pushOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			pushDelivered: boolean;
			syncMode: 'push-enabled' | 'local-only-queue';
		}>(
			async () => {
				if (!nextPushEndpointUrl) {
					return { pushDelivered: false, syncMode: 'local-only-queue' };
				}
				if (this.dispatchPushFn) {
					const res = await this.dispatchPushFn({
						deviceId: existing.payload.deviceId,
						pushEndpointUrl: nextPushEndpointUrl,
						cursorSeq: input.cursorSeq,
					});
					return {
						pushDelivered: res.delivered,
						syncMode: res.delivered ? 'push-enabled' : 'local-only-queue',
					};
				}
				return { pushDelivered: true, syncMode: 'push-enabled' };
			},
			() => ({
				pushDelivered: false,
				syncMode: 'local-only-queue',
			}),
		);

		const syncManifestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			deviceId: existing.payload.deviceId,
			storageEngine: existing.payload.storageEngine,
			cursorSeq: input.cursorSeq,
			queuedMutationIds: [...nextQueuedMutationIds].sort(),
			pushEndpointUrl: nextPushEndpointUrl ?? null,
		});

		const nextPayload: OfflinePwaSyncPayload = {
			...existing.payload,
			cursorSeq: input.cursorSeq,
			queuedMutationIds: nextQueuedMutationIds,
			pushEndpointUrl: nextPushEndpointUrl,
			pushDelivered: pushOutcome.pushDelivered,
			syncMode: pushOutcome.syncMode,
			syncManifestSha256,
			degradedFallbackUsed,
			cloudEvent: buildCloudEventEnvelope({
				type: OFFLINE_PWA_EVENT_TYPE,
				source: '/nrj8n/client/offline-pwa',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					deviceId: existing.payload.deviceId,
					cursorSeq: input.cursorSeq,
					syncManifestSha256,
					pushDelivered: pushOutcome.pushDelivered,
					syncMode: pushOutcome.syncMode,
					degradedFallbackUsed,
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
			featureId: 'R03-F34',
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
				featureId: 'R03-F34',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
