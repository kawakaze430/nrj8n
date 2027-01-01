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
import type { PostgresBatch13FeatureRepository } from '../db/batch13-postgres-repository';

export const SCHEMA_DRIFT_EVENT_TYPE =
	'com.kestrel.r03.automated_schema_drift_detector_self_healing_field_mapper.v1';

export class SchemaDriftError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'SchemaDriftError';
	}
}

export const CreateSchemaDriftSchema = z.object({
	workflowId: z.string().min(3).max(128),
	triggerSource: z.string().min(2).max(128),
	expectedSchemaFields: z.array(z.string().min(1).max(128)).min(1).max(100),
	observedPayloadFields: z.array(z.string().min(1).max(128)).min(1).max(100),
});

export const UpdateSchemaDriftSchema = z.object({
	version: z.number().int().min(1),
	patchApprovalToken: z.string().min(32).max(256),
	humanApproved: z.boolean(),
	applyAction: z.enum(['apply_live_mapping', 'dismiss']),
});

export type CreateSchemaDriftInput = z.infer<typeof CreateSchemaDriftSchema>;
export type UpdateSchemaDriftInput = z.infer<typeof UpdateSchemaDriftSchema>;

export interface SchemaDriftPayload {
	workflowId: string;
	triggerSource: string;
	expectedSchemaFields: string[];
	observedPayloadFields: string[];
	missingFields: string[];
	unexpectedFields: string[];
	proposedMappings: Array<{ fromObserved: string; toExpected: string }>;
	breakingDriftDetected: boolean;
	status: 'healthy' | 'paused_dlq' | 'healed' | 'dismissed';
	humanApproved: boolean;
	driftDigestSha256: string;
	patchApprovalToken: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function computePatchApprovalToken(params: {
	tenantId: string;
	workflowId: string;
	driftDigestSha256: string;
	signingSecret: string;
}): string {
	const material = `${params.tenantId}:${params.workflowId}:${params.driftDigestSha256}`;
	return createHmac('sha256', params.signingSecret).update(material).digest('hex');
}

function verifyPatchApprovalToken(expectedToken: string, providedToken: string): void {
	const expectedBuf = Buffer.from(expectedToken, 'utf8');
	const providedBuf = Buffer.from(providedToken, 'utf8');
	if (expectedBuf.length !== providedBuf.length || !timingSafeEqual(expectedBuf, providedBuf)) {
		throw new SchemaDriftError(
			403,
			'SCHEMA_DRIFT_TOKEN_INVALID',
			'Patch approval token verification failed.',
		);
	}
}

export class SchemaDriftService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch13FeatureRepository<SchemaDriftPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
	) {
		if (!signingSecret || signingSecret.length < 16) {
			throw new SchemaDriftError(
				500,
				'SCHEMA_DRIFT_SIGNING_SECRET_INVALID',
				'signingSecret must be at least 16 characters.',
			);
		}
	}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateSchemaDriftInput,
	): Promise<{
		record: FeatureStateRow<SchemaDriftPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateSchemaDriftSchema.parse(rawInput);

		const expectedSet = new Set(input.expectedSchemaFields);
		const observedSet = new Set(input.observedPayloadFields);
		const missingFields = [...expectedSet].filter((field) => !observedSet.has(field)).sort();
		const unexpectedFields = [...observedSet].filter((field) => !expectedSet.has(field)).sort();
		const breakingDriftDetected = missingFields.length > 0;

		const pairCount = Math.min(missingFields.length, unexpectedFields.length);
		const proposedMappings: Array<{ fromObserved: string; toExpected: string }> = [];
		for (let i = 0; i < pairCount; i += 1) {
			const fromObserved = unexpectedFields[i];
			const toExpected = missingFields[i];
			if (fromObserved !== undefined && toExpected !== undefined) {
				proposedMappings.push({ fromObserved, toExpected });
			}
		}

		const status: SchemaDriftPayload['status'] = breakingDriftDetected ? 'paused_dlq' : 'healthy';

		const driftDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			triggerSource: input.triggerSource,
			missingFields,
			unexpectedFields,
			proposedMappings,
		});

		const patchApprovalToken = computePatchApprovalToken({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			driftDigestSha256,
			signingSecret: this.signingSecret,
		});

		const { result: createResult, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				const cloudEvent = buildCloudEventEnvelope({
					type: SCHEMA_DRIFT_EVENT_TYPE,
					source: `/nrj8n/r03-schema-drift/${input.workflowId}`,
					subject: input.workflowId,
					tenantId: principal.tenantId,
					data: {
						workflowId: input.workflowId,
						triggerSource: input.triggerSource,
						missingFields,
						unexpectedFields,
						proposedMappings,
						breakingDriftDetected,
						status,
						driftDigestSha256,
					},
				});

				const payload: SchemaDriftPayload = {
					workflowId: input.workflowId,
					triggerSource: input.triggerSource,
					expectedSchemaFields: [...expectedSet],
					observedPayloadFields: [...observedSet],
					missingFields,
					unexpectedFields,
					proposedMappings,
					breakingDriftDetected,
					status,
					humanApproved: false,
					driftDigestSha256,
					patchApprovalToken,
					degradedFallbackUsed: false,
					cloudEvent,
				};

				return await this.repo.createIdempotent({
					tenantId: principal.tenantId,
					idempotencyKey,
					payload,
					createdBy: principal.actorId,
				});
			},
			async () => {
				throw new SchemaDriftError(
					503,
					'SCHEMA_DRIFT_CIRCUIT_OPEN',
					'Schema drift repository is temporarily unavailable.',
				);
			},
		);

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (!createResult.deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F65',
				entityId: createResult.row.id,
				action: 'create',
				latencyMs,
			});
		}

		const record = degradedFallbackUsed
			? {
					...createResult.row,
					payload: { ...createResult.row.payload, degradedFallbackUsed: true },
				}
			: createResult.row;

		return { record, deduplicated: createResult.deduplicated, latencyMs };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<SchemaDriftPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<SchemaDriftPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateSchemaDriftInput,
	): Promise<{ record: FeatureStateRow<SchemaDriftPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateSchemaDriftSchema.parse(rawInput);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const expectedToken = computePatchApprovalToken({
			tenantId: principal.tenantId,
			workflowId: existing.payload.workflowId,
			driftDigestSha256: existing.payload.driftDigestSha256,
			signingSecret: this.signingSecret,
		});
		verifyPatchApprovalToken(expectedToken, input.patchApprovalToken);

		if (input.applyAction === 'apply_live_mapping' && !input.humanApproved) {
			throw new SchemaDriftError(
				409,
				'SCHEMA_DRIFT_APPROVAL_REQUIRED',
				'Human approval is required before applying a live schema mapping patch.',
			);
		}

		const nextStatus: SchemaDriftPayload['status'] =
			input.applyAction === 'apply_live_mapping' ? 'healed' : 'dismissed';

		const { result: updated } = await this.circuitBreaker.execute(
			async () => {
				const nextPayload: SchemaDriftPayload = {
					...existing.payload,
					status: nextStatus,
					humanApproved: input.humanApproved,
					cloudEvent: buildCloudEventEnvelope({
						type: SCHEMA_DRIFT_EVENT_TYPE,
						source: `/nrj8n/r03-schema-drift/${existing.payload.workflowId}`,
						subject: id,
						tenantId: principal.tenantId,
						data: {
							workflowId: existing.payload.workflowId,
							triggerSource: existing.payload.triggerSource,
							applyAction: input.applyAction,
							humanApproved: input.humanApproved,
							status: nextStatus,
							proposedMappings: existing.payload.proposedMappings,
							driftDigestSha256: existing.payload.driftDigestSha256,
						},
					}),
				};

				return await this.repo.updateWithOptimisticLock({
					tenantId: principal.tenantId,
					id,
					expectedVersion: input.version,
					payload: nextPayload,
				});
			},
			async () => {
				throw new SchemaDriftError(
					503,
					'SCHEMA_DRIFT_CIRCUIT_OPEN',
					'Schema drift repository is temporarily unavailable.',
				);
			},
		);

		if (!updated) {
			return null;
		}

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F65',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async remove(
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
				featureId: 'R03-F65',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}

	formatSseSnapshot(records: ReadonlyArray<FeatureStateRow<SchemaDriftPayload>>): string {
		const snapshot = {
			count: records.length,
			items: records.map((row) => ({
				id: row.id,
				tenantId: row.tenantId,
				version: row.version,
				workflowId: row.payload.workflowId,
				triggerSource: row.payload.triggerSource,
				breakingDriftDetected: row.payload.breakingDriftDetected,
				missingFields: row.payload.missingFields,
				unexpectedFields: row.payload.unexpectedFields,
				proposedMappings: row.payload.proposedMappings,
				status: row.payload.status,
				humanApproved: row.payload.humanApproved,
				driftDigestSha256: row.payload.driftDigestSha256,
				updatedAt: row.updatedAt,
			})),
		};
		return `event: schema-drift-snapshot\ndata: ${JSON.stringify(snapshot)}\n\n`;
	}
}
