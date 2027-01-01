import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	canonicalJson,
	formatSseFrame,
	hmacSha256Hex,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch8FeatureRepository } from '../db/batch8-postgres-repository';

export const PLATFORM_INTEGRATION_EVENT_TYPE =
	'com.kestrel.r03.final_platform_integration_p3_kestrel_agentic_os.v1';

export class PlatformIntegrationError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'PlatformIntegrationError';
	}
}

export const ParticipatingRepoSchema = z.enum(['R03', 'R08', 'R11', 'R15', 'R38', 'R40']);

export type ParticipatingRepo = z.infer<typeof ParticipatingRepoSchema>;

export const PipelineStageSchema = z.object({
	repo: ParticipatingRepoSchema,
	dependsOn: z.array(ParticipatingRepoSchema).max(6).default([]),
});

export type PipelineStage = z.infer<typeof PipelineStageSchema>;

export const CreatePlatformBindingSchema = z.object({
	platformId: z.literal('P3-KESTREL-AGENTIC-OS').default('P3-KESTREL-AGENTIC-OS'),
	zedToken: z.string().min(8).max(256),
	pipelineStages: z.array(PipelineStageSchema).min(1).max(6),
	standaloneGuaranteeVerified: z.boolean().default(true),
	simulatedHopOverheadMs: z.number().min(0).max(500).default(11),
});

export const UpdatePlatformBindingSchema = z.object({
	version: z.number().int().min(1),
	bindingStatus: z.enum(['bound', 'standalone-local-fallback', 'detached']).optional(),
	zedToken: z.string().min(8).max(256).optional(),
});

export type CreatePlatformBindingInput = z.infer<typeof CreatePlatformBindingSchema>;
export type UpdatePlatformBindingInput = z.infer<typeof UpdatePlatformBindingSchema>;

export type BindingStatus = 'bound' | 'standalone-local-fallback' | 'detached';

export interface PlatformBindingPayload {
	platformId: 'P3-KESTREL-AGENTIC-OS';
	bindingStatus: BindingStatus;
	zedTokenSha256: string;
	pipelineStages: ReadonlyArray<PipelineStage>;
	topologicalOrder: readonly string[];
	standaloneGuaranteeVerified: boolean;
	bindingAttestationHmac: string;
	hopOverheadMs: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	fallbackCode?: 'OWNxx_PROVIDER_UNAVAILABLE';
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type BridgeDispatchFn = (params: {
	platformId: string;
	topologicalOrder: readonly string[];
}) => Promise<{ hopOverheadMs: number }>;

export function validateIntegrationPipelineDag(
	stages: ReadonlyArray<{ repo: string; dependsOn: readonly string[] }>,
): { topologicalOrder: string[]; isAcyclic: boolean } {
	const knownRepos = new Set<string>(stages.map((stage) => stage.repo));
	const inDegree = new Map<string, number>();
	const adjacency = new Map<string, string[]>();

	for (const repo of knownRepos) {
		inDegree.set(repo, 0);
		adjacency.set(repo, []);
	}

	for (const stage of stages) {
		const uniqueDeps = new Set<string>(stage.dependsOn);
		for (const dep of uniqueDeps) {
			if (!knownRepos.has(dep)) {
				throw new PlatformIntegrationError(
					400,
					'UNKNOWN_PIPELINE_DEPENDENCY',
					`Pipeline stage '${stage.repo}' depends on unknown repo '${dep}'.`,
				);
			}
			const dependents = adjacency.get(dep);
			if (dependents) {
				dependents.push(stage.repo);
			}
			inDegree.set(stage.repo, (inDegree.get(stage.repo) ?? 0) + 1);
		}
	}

	const queue: string[] = [];
	for (const [repo, degree] of inDegree.entries()) {
		if (degree === 0) {
			queue.push(repo);
		}
	}

	const topologicalOrder: string[] = [];
	let head = 0;
	while (head < queue.length) {
		const current = queue[head++];
		topologicalOrder.push(current);
		const dependents = adjacency.get(current) ?? [];
		for (const next of dependents) {
			const updatedDegree = (inDegree.get(next) ?? 0) - 1;
			inDegree.set(next, updatedDegree);
			if (updatedDegree === 0) {
				queue.push(next);
			}
		}
	}

	return {
		topologicalOrder,
		isAcyclic: topologicalOrder.length === knownRepos.size,
	};
}

export function formatIntegrationSseFrame(
	eventName: string,
	data: Record<string, unknown>,
): string {
	return formatSseFrame(eventName, data);
}

export class PlatformIntegrationService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch8FeatureRepository<PlatformBindingPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly bridgeDispatchFn?: BridgeDispatchFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreatePlatformBindingInput,
	): Promise<{
		record: FeatureStateRow<PlatformBindingPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreatePlatformBindingSchema.parse(rawInput);
		const dagResult = validateIntegrationPipelineDag(input.pipelineStages);
		if (!dagResult.isAcyclic) {
			throw new PlatformIntegrationError(
				400,
				'CYCLIC_INTEGRATION_PIPELINE',
				'Integration pipeline stages must form a directed acyclic graph (DAG).',
			);
		}

		const { result: dispatchOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			hopOverheadMs: number;
			bindingStatus: BindingStatus;
			fallbackCode?: 'OWNxx_PROVIDER_UNAVAILABLE';
		}>(
			async () => {
				if (this.bridgeDispatchFn) {
					const res = await this.bridgeDispatchFn({
						platformId: input.platformId,
						topologicalOrder: dagResult.topologicalOrder,
					});
					return { hopOverheadMs: res.hopOverheadMs, bindingStatus: 'bound' };
				}
				return { hopOverheadMs: input.simulatedHopOverheadMs, bindingStatus: 'bound' };
			},
			() => ({
				hopOverheadMs: 0,
				bindingStatus: 'standalone-local-fallback',
				fallbackCode: 'OWNxx_PROVIDER_UNAVAILABLE',
			}),
		);

		const zedTokenSha256 = sha256Canonical({ zedToken: input.zedToken });
		const bindingAttestationHmac = hmacSha256Hex(
			canonicalJson({
				tenantId: principal.tenantId,
				platformId: input.platformId,
				bindingStatus: dispatchOutcome.bindingStatus,
				topologicalOrder: dagResult.topologicalOrder,
				zedTokenSha256,
				standaloneGuaranteeVerified: input.standaloneGuaranteeVerified,
			}),
			this.signingSecret,
		);

		const slaTargetMet = dispatchOutcome.hopOverheadMs < 25;
		const cloudEvent = buildCloudEventEnvelope({
			type: PLATFORM_INTEGRATION_EVENT_TYPE,
			source: '/nrj8n/platform/p3-kestrel-agentic-os',
			subject: `${input.platformId}:${dispatchOutcome.bindingStatus}`,
			tenantId: principal.tenantId,
			data: {
				platformId: input.platformId,
				bindingStatus: dispatchOutcome.bindingStatus,
				topologicalOrder: dagResult.topologicalOrder,
				hopOverheadMs: dispatchOutcome.hopOverheadMs,
				slaTargetMet,
				degradedFallbackUsed,
				fallbackCode: dispatchOutcome.fallbackCode,
			},
		});

		const payload: PlatformBindingPayload = {
			platformId: input.platformId,
			bindingStatus: dispatchOutcome.bindingStatus,
			zedTokenSha256,
			pipelineStages: input.pipelineStages,
			topologicalOrder: dagResult.topologicalOrder,
			standaloneGuaranteeVerified: input.standaloneGuaranteeVerified,
			bindingAttestationHmac,
			hopOverheadMs: dispatchOutcome.hopOverheadMs,
			slaTargetMet,
			degradedFallbackUsed,
			...(dispatchOutcome.fallbackCode ? { fallbackCode: dispatchOutcome.fallbackCode } : {}),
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
				featureId: 'R03-F40',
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
	): Promise<ReadonlyArray<FeatureStateRow<PlatformBindingPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<PlatformBindingPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdatePlatformBindingInput,
	): Promise<{ record: FeatureStateRow<PlatformBindingPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdatePlatformBindingSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextBindingStatus = input.bindingStatus ?? existing.payload.bindingStatus;
		const nextZedTokenSha256 = input.zedToken
			? sha256Canonical({ zedToken: input.zedToken })
			: existing.payload.zedTokenSha256;

		const nextAttestationHmac = hmacSha256Hex(
			canonicalJson({
				tenantId: principal.tenantId,
				platformId: existing.payload.platformId,
				bindingStatus: nextBindingStatus,
				topologicalOrder: existing.payload.topologicalOrder,
				zedTokenSha256: nextZedTokenSha256,
				standaloneGuaranteeVerified: existing.payload.standaloneGuaranteeVerified,
			}),
			this.signingSecret,
		);

		const nextPayload: PlatformBindingPayload = {
			...existing.payload,
			bindingStatus: nextBindingStatus,
			zedTokenSha256: nextZedTokenSha256,
			bindingAttestationHmac: nextAttestationHmac,
			cloudEvent: buildCloudEventEnvelope({
				type: PLATFORM_INTEGRATION_EVENT_TYPE,
				source: '/nrj8n/platform/p3-kestrel-agentic-os',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					platformId: existing.payload.platformId,
					bindingStatus: nextBindingStatus,
					topologicalOrder: existing.payload.topologicalOrder,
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
			featureId: 'R03-F40',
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
				featureId: 'R03-F40',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
