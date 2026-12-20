import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
} from '../db/postgres-repository';
import {
	aes256GcmDecrypt,
	aes256GcmEncrypt,
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	type EncryptedBlob,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../shared/resilience-and-crypto';

/**
 * R03-F01 — Durable DAG Workflow Runtime
 * - Kahn's algorithm DAG cycle validation & deterministic topological sort
 * - AES-256-GCM encrypted durable checkpoint state
 * - SHA-256 canonical audit checksums & CloudEvents 1.0 envelopes
 * - [SES-2] sliding-window circuit breaker with deterministic fallback
 */

export const DagNodeSchema = z.object({
	id: z.string().min(1).max(128),
	type: z.string().min(1).max(128),
	dependsOn: z.array(z.string().min(1)).default([]),
	config: z.record(z.unknown()).default({}),
});

export const CreateDurableDagSchema = z.object({
	workflowName: z.string().min(1).max(200),
	nodes: z.array(DagNodeSchema).min(1).max(250),
	initialContext: z.record(z.unknown()).default({}),
});

export const UpdateDurableDagSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['queued', 'running', 'checkpointed', 'completed', 'failed', 'cancelled']),
	completedNodeId: z.string().min(1).optional(),
	checkpointState: z.record(z.unknown()).optional(),
});

export interface DurableDagPayload {
	readonly workflowName: string;
	readonly topologicalOrder: readonly string[];
	readonly completedNodes: readonly string[];
	readonly encryptedCheckpoint: EncryptedBlob;
	readonly cloudEvent: CloudEventEnvelope<{ workflowName: string; nodeCount: number }>;
	readonly degradedFallbackUsed: boolean;
}

export class DagValidationError extends Error {
	public readonly statusCode = 400 as const;
	public readonly code = 'DAG_VALIDATION_FAILED' as const;

	constructor(message: string) {
		super(message);
		this.name = 'DagValidationError';
	}
}

/**
 * Kahn's algorithm topological sort + cycle & missing-dependency detector.
 */
export function validateAndSortDag(nodes: readonly z.infer<typeof DagNodeSchema>[]): string[] {
	const ids = new Set<string>();
	const inDegree = new Map<string, number>();
	const adjacency = new Map<string, string[]>();

	for (const node of nodes) {
		if (ids.has(node.id)) {
			throw new DagValidationError(`Duplicate DAG node id: ${node.id}`);
		}
		ids.add(node.id);
		inDegree.set(node.id, 0);
		adjacency.set(node.id, []);
	}

	for (const node of nodes) {
		for (const dep of node.dependsOn) {
			if (!ids.has(dep)) {
				throw new DagValidationError(`Node '${node.id}' references unknown dependency '${dep}'.`);
			}
			adjacency.get(dep)?.push(node.id);
			inDegree.set(node.id, (inDegree.get(node.id) ?? 0) + 1);
		}
	}

	const queue: string[] = [];
	for (const [id, deg] of inDegree.entries()) {
		if (deg === 0) queue.push(id);
	}
	queue.sort();

	const order: string[] = [];
	while (queue.length > 0) {
		const current = queue.shift();
		if (!current) break;
		order.push(current);
		const neighbors = [...(adjacency.get(current) ?? [])].sort();
		for (const next of neighbors) {
			const nextDeg = (inDegree.get(next) ?? 0) - 1;
			inDegree.set(next, nextDeg);
			if (nextDeg === 0) {
				queue.push(next);
				queue.sort();
			}
		}
	}

	if (order.length !== nodes.length) {
		throw new DagValidationError('Workflow DAG contains a cycle; execution rejected.');
	}

	return order;
}

export class DurableDagWorkflowService {
	private readonly repo: PostgresFeatureStateRepository<DurableDagPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly encryptionKeyHex: string;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly poolDispatchFn?: (order: readonly string[]) => Promise<void>;

	constructor(params: {
		repo: PostgresFeatureStateRepository<DurableDagPayload>;
		ledger: PostgresUsageLedgerRepository;
		encryptionKeyHex: string;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		poolDispatchFn?: (order: readonly string[]) => Promise<void>;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.encryptionKeyHex = params.encryptionKeyHex;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.poolDispatchFn = params.poolDispatchFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: z.infer<typeof CreateDurableDagSchema>,
	): Promise<{
		record: FeatureStateRow<DurableDagPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startMs = Date.now();
		const input = CreateDurableDagSchema.parse(rawInput);
		const topologicalOrder = validateAndSortDag(input.nodes);

		const { degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				if (this.poolDispatchFn) {
					await this.poolDispatchFn(topologicalOrder);
				}
				return 'dispatched';
			},
			() => 'local-deterministic-checkpoint',
		);

		const encryptedCheckpoint = aes256GcmEncrypt(
			JSON.stringify(input.initialContext),
			this.encryptionKeyHex,
		);

		const cloudEvent = buildCloudEventEnvelope({
			type: 'com.kestrel.r03.durable_dag_workflow_runtime.v1',
			source: '/nrj8n/core/durable',
			subject: input.workflowName,
			tenantId: principal.tenantId,
			data: { workflowName: input.workflowName, nodeCount: topologicalOrder.length },
		});

		const payload: DurableDagPayload = {
			workflowName: input.workflowName,
			topologicalOrder,
			completedNodes: [],
			encryptedCheckpoint,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			workflowName: input.workflowName,
			topologicalOrder,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: degradedFallbackUsed ? 'checkpointed' : 'queued',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F01',
			entityId: record.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Date.now() - startMs,
		});

		return { record, deduplicated, degradedFallbackUsed };
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<DurableDagPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<DurableDagPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public decryptCheckpoint(record: FeatureStateRow<DurableDagPayload>): Record<string, unknown> {
		const raw = aes256GcmDecrypt(record.payload.encryptedCheckpoint, this.encryptionKeyHex);
		return JSON.parse(raw) as Record<string, unknown>;
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: z.infer<typeof UpdateDurableDagSchema>,
	): Promise<FeatureStateRow<DurableDagPayload> | null> {
		const startMs = Date.now();
		const input = UpdateDurableDagSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;

		const completedNodes = [...existing.payload.completedNodes];
		if (input.completedNodeId && !completedNodes.includes(input.completedNodeId)) {
			if (!existing.payload.topologicalOrder.includes(input.completedNodeId)) {
				throw new DagValidationError(`Node '${input.completedNodeId}' does not exist in DAG.`);
			}
			completedNodes.push(input.completedNodeId);
		}

		const encryptedCheckpoint = input.checkpointState
			? aes256GcmEncrypt(JSON.stringify(input.checkpointState), this.encryptionKeyHex)
			: existing.payload.encryptedCheckpoint;

		const nextPayload: DurableDagPayload = {
			...existing.payload,
			completedNodes,
			encryptedCheckpoint,
		};

		const auditChecksum = sha256Canonical({
			id,
			tenantId: principal.tenantId,
			status: input.status,
			completedNodes,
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
			featureId: 'R03-F01',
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
				featureId: 'R03-F01',
				entityId: id,
				action: 'delete',
				latencyMs: Date.now() - startMs,
			});
		}
		return deleted;
	}
}
