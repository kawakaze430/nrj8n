import { createHmac } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../db/nrj8n-mutation';
import {
	type FeatureStateRow,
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

export const DagNodeSchema = z.strictObject({
	id: z.string().min(1).max(128),
	type: z.string().min(1).max(128),
	dependsOn: z.array(z.string().min(1).max(128)).max(249).default([]),
	config: z.record(z.string(), z.unknown()).default({}),
});

export const DagExecutionTargetSchema = z.strictObject({
	workflowId: z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	revisionDigest: z.string().regex(/^[a-f0-9]{64}$/),
});
export type DagExecutionTarget = z.infer<typeof DagExecutionTargetSchema>;

export const CreateDurableDagSchema = z.strictObject({
	workflowName: z.string().min(1).max(200),
	nodes: z.array(DagNodeSchema).min(1).max(250),
	initialContext: z.record(z.string(), z.unknown()).default({}),
	executionTarget: DagExecutionTargetSchema.optional(),
});

export const UpdateDurableDagSchema = z.strictObject({
	version: z.number().int().min(1),
	status: z.enum(['queued', 'running', 'checkpointed', 'completed', 'failed', 'cancelled']),
	completedNodeId: z.string().min(1).optional(),
	checkpointState: z.record(z.string(), z.unknown()).optional(),
});

export interface CanonicalDagProjection {
	readonly runId: string;
	readonly planDigest: string;
	readonly sequence: number;
	readonly tailHash: string;
	readonly status: 'running' | 'paused_hitl' | 'completed' | 'failed';
}
export interface DurableDagPayload {
	readonly workflowName: string;
	readonly requestedBy?: string;
	readonly executionTarget?: DagExecutionTarget;
	readonly canonicalRun?: CanonicalDagProjection;
	readonly topologicalOrder: readonly string[];
	readonly dependencies: Readonly<Record<string, readonly string[]>>;
	readonly encryptedDefinition: EncryptedBlob;
	readonly requestDigest: string;
	readonly completedNodes: readonly string[];
	readonly encryptedCheckpoint: EncryptedBlob;
	readonly cloudEvent: CloudEventEnvelope<{ workflowName: string; nodeCount: number }>;
	readonly degradedFallbackUsed: boolean;
}

export class DagValidationError extends Error {
	readonly statusCode = 400 as const;
	readonly code = 'DAG_VALIDATION_FAILED' as const;

	constructor(message: string) {
		super(message);
		this.name = 'DagValidationError';
	}
}

/**
 * Kahn's algorithm topological sort + cycle & missing-dependency detector.
 */
export function validateAndSortDag(nodes: ReadonlyArray<z.infer<typeof DagNodeSchema>>): string[] {
	if (nodes.length < 1 || nodes.length > 250) {
		throw new DagValidationError('A workflow must contain between 1 and 250 nodes.');
	}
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

	let edgeCount = 0;
	for (const node of nodes) {
		if (new Set(node.dependsOn).size !== node.dependsOn.length) {
			throw new DagValidationError(`Node '${node.id}' has duplicate dependencies.`);
		}
		edgeCount += node.dependsOn.length;
		if (edgeCount > 5000) throw new DagValidationError('Workflow exceeds the DAG edge limit.');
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

export function normalizeDagNodes(nodes: ReadonlyArray<z.infer<typeof DagNodeSchema>>) {
	validateAndSortDag(nodes);
	return [...nodes]
		.sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0))
		.map((node) => ({ ...node, dependsOn: [...node.dependsOn].sort() }));
}

type DagStatus = z.infer<typeof UpdateDurableDagSchema>['status'];
type DispatchContext = { tenantId: string; executionId: string; idempotencyKey: string };

const VALID_TRANSITIONS: Readonly<Record<DagStatus, readonly DagStatus[]>> = {
	queued: ['queued', 'running', 'checkpointed', 'failed', 'cancelled'],
	running: ['running', 'checkpointed', 'completed', 'failed', 'cancelled'],
	checkpointed: ['checkpointed', 'queued', 'running', 'completed', 'failed', 'cancelled'],
	completed: [],
	failed: [],
	cancelled: [],
};

function requireJson(value: unknown): string {
	let canonical: string;
	try {
		canonical = canonicalNrj8nJson(value);
	} catch {
		throw new DagValidationError('Workflow definition and checkpoint must be finite JSON.');
	}
	if (Buffer.byteLength(canonical, 'utf8') > 1_048_576) {
		throw new DagValidationError('Workflow definition or checkpoint exceeds the 1 MiB limit.');
	}
	return canonical;
}

export class DagConflictError extends Error {
	readonly statusCode = 409 as const;
	readonly code: string;

	constructor(code: string, message: string) {
		super(message);
		this.code = code;
		this.name = 'DagConflictError';
	}
}

export class DurableDagWorkflowService {
	private readonly repo: PostgresFeatureStateRepository<DurableDagPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly encryptionKeyHex: string;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly poolDispatchFn?: (
		order: readonly string[],
		context: DispatchContext,
	) => Promise<void>;

	constructor(params: {
		repo: PostgresFeatureStateRepository<DurableDagPayload>;
		ledger: PostgresUsageLedgerRepository;
		encryptionKeyHex: string;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		poolDispatchFn?: (order: readonly string[], context: DispatchContext) => Promise<void>;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		if (!/^[0-9a-fA-F]{64}$/.test(params.encryptionKeyHex)) {
			throw new Error('NRJ8N DAG encryption requires a 32-byte hex key.');
		}
		this.encryptionKeyHex = params.encryptionKeyHex;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.poolDispatchFn = params.poolDispatchFn;
	}

	private scopedKey(tenantId: string, idempotencyKey: string, purpose: string): string {
		return createHmac('sha256', Buffer.from(this.encryptionKeyHex, 'hex'))
			.update(canonicalNrj8nJson([tenantId, idempotencyKey, purpose]))
			.digest('hex');
	}

	private checkReplay(record: FeatureStateRow<DurableDagPayload>, digest: string): void {
		if (record.payload.requestDigest !== digest) {
			throw new DagConflictError(
				'IDEMPOTENCY_PAYLOAD_CONFLICT',
				'The idempotency key already identifies another request.',
			);
		}
	}

	async create(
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

		if (
			!principal.tenantId.trim() ||
			!principal.actorId.trim() ||
			!idempotencyKey.trim() ||
			idempotencyKey.length > 256
		) {
			throw new DagValidationError('Tenant, actor and idempotency key are required.');
		}
		const nodes = normalizeDagNodes(input.nodes);
		const definition = requireJson(nodes);
		const checkpoint = requireJson(input.initialContext);
		const requestDigest = createHmac(
			'sha256',
			Buffer.from(this.scopedKey(principal.tenantId, idempotencyKey, 'request'), 'hex'),
		)
			.update(
				requireJson({
					actorId: principal.actorId,
					workflowName: input.workflowName,
					definition,
					checkpoint,
					...(input.executionTarget ? { executionTarget: input.executionTarget } : {}),
				}),
			)
			.digest('hex');
		const previous = await this.repo.findByIdempotencyKey(principal.tenantId, idempotencyKey);
		if (previous) {
			this.checkReplay(previous, requestDigest);
			return {
				record: previous,
				deduplicated: true,
				degradedFallbackUsed: previous.payload.degradedFallbackUsed,
			};
		}
		const encryptedCheckpoint = aes256GcmEncrypt(
			checkpoint,
			this.scopedKey(principal.tenantId, idempotencyKey, 'checkpoint'),
		);
		const encryptedDefinition = aes256GcmEncrypt(
			definition,
			this.scopedKey(principal.tenantId, idempotencyKey, 'definition'),
		);
		const dependencies = Object.fromEntries(nodes.map((node) => [node.id, node.dependsOn]));

		const cloudEvent = buildCloudEventEnvelope({
			type: 'com.kestrel.r03.durable_dag_workflow_runtime.v1',
			source: '/nrj8n/core/durable',
			subject: input.workflowName,
			tenantId: principal.tenantId,
			data: { workflowName: input.workflowName, nodeCount: topologicalOrder.length },
		});

		const payload: DurableDagPayload = {
			workflowName: input.workflowName,
			requestedBy: principal.actorId,
			...(input.executionTarget ? { executionTarget: input.executionTarget } : {}),
			topologicalOrder,
			dependencies,
			encryptedDefinition,
			requestDigest,
			completedNodes: [],
			encryptedCheckpoint,
			cloudEvent,
			degradedFallbackUsed: true,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			requestedBy: principal.actorId,
			...(input.executionTarget ? { executionTarget: input.executionTarget } : {}),
			workflowName: input.workflowName,
			topologicalOrder,
			requestDigest,
			encryptedCheckpoint,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: 'checkpointed',
			payload,
			auditChecksum,
		});

		if (deduplicated) {
			this.checkReplay(record, requestDigest);
			return {
				record,
				deduplicated,
				degradedFallbackUsed: record.payload.degradedFallbackUsed,
			};
		}

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F01',
			entityId: record.id,
			action: 'create',
			latencyMs: Date.now() - startMs,
		});

		const dispatch = this.poolDispatchFn;
		// Canonical-target executions are dispatched only through the durable F41
		// handoff; the legacy callback must never run a second execution.
		if (input.executionTarget || !dispatch)
			return { record, deduplicated: false, degradedFallbackUsed: true };
		const outcome = await this.circuitBreaker.execute(
			async () => {
				await dispatch(topologicalOrder, {
					tenantId: principal.tenantId,
					executionId: record.id,
					idempotencyKey,
				});
				return true;
			},
			() => false,
		);
		if (outcome.degradedFallbackUsed) {
			return { record, deduplicated: false, degradedFallbackUsed: true };
		}
		const queued = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id: record.id,
			expectedVersion: record.version,
			status: 'queued',
			payload: { ...record.payload, degradedFallbackUsed: false },
			auditChecksum: sha256Canonical({
				requestDigest,
				status: 'queued',
				version: record.version + 1,
			}),
		});
		return { record: queued, deduplicated: false, degradedFallbackUsed: false };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<DurableDagPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<DurableDagPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	decryptCheckpoint(record: FeatureStateRow<DurableDagPayload>): Record<string, unknown> {
		const raw = aes256GcmDecrypt(
			record.payload.encryptedCheckpoint,
			this.scopedKey(record.tenantId, record.idempotencyKey, 'checkpoint'),
		);
		return JSON.parse(raw) as Record<string, unknown>;
	}

	decryptDefinition(
		record: FeatureStateRow<DurableDagPayload>,
	): Array<z.infer<typeof DagNodeSchema>> {
		const raw = aes256GcmDecrypt(
			record.payload.encryptedDefinition,
			this.scopedKey(record.tenantId, record.idempotencyKey, 'definition'),
		);
		return z.array(DagNodeSchema).parse(JSON.parse(raw));
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: z.infer<typeof UpdateDurableDagSchema>,
	): Promise<FeatureStateRow<DurableDagPayload> | null> {
		const startMs = Date.now();
		const input = UpdateDurableDagSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;
		if (existing.payload.executionTarget)
			throw new DagConflictError(
				'CANONICAL_RUNTIME_OWNS_STATE',
				'Canonical F41 runtime owns this execution state.',
			);

		const currentStatus = UpdateDurableDagSchema.shape.status.safeParse(existing.status);
		if (!currentStatus.success || !VALID_TRANSITIONS[currentStatus.data].includes(input.status)) {
			throw new DagConflictError(
				'INVALID_STATE_TRANSITION',
				'Workflow state transition is not allowed.',
			);
		}
		if (
			input.completedNodeId &&
			input.status !== 'running' &&
			input.status !== 'checkpointed' &&
			input.status !== 'completed'
		) {
			throw new DagConflictError(
				'INVALID_NODE_COMPLETION',
				'Node completion requires an active workflow.',
			);
		}
		const completedNodes = [...existing.payload.completedNodes];
		if (input.completedNodeId && !completedNodes.includes(input.completedNodeId)) {
			if (!existing.payload.topologicalOrder.includes(input.completedNodeId)) {
				throw new DagValidationError(`Node '${input.completedNodeId}' does not exist in DAG.`);
			}
			const dependencies = existing.payload.dependencies[input.completedNodeId];
			if (!dependencies || !dependencies.every((node) => completedNodes.includes(node))) {
				throw new DagConflictError(
					'NODE_DEPENDENCIES_INCOMPLETE',
					'All dependencies must complete before this node.',
				);
			}
			completedNodes.push(input.completedNodeId);
		}

		if (
			input.status === 'completed' &&
			completedNodes.length !== existing.payload.topologicalOrder.length
		) {
			throw new DagConflictError('WORKFLOW_INCOMPLETE', 'All DAG nodes must complete first.');
		}
		const encryptedCheckpoint = input.checkpointState
			? aes256GcmEncrypt(
					requireJson(input.checkpointState),
					this.scopedKey(existing.tenantId, existing.idempotencyKey, 'checkpoint'),
				)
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
			encryptedCheckpoint,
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

	async remove(principal: { tenantId: string; actorId: string }, id: string): Promise<boolean> {
		const startMs = Date.now();
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return false;
		if (existing.payload.executionTarget)
			throw new DagConflictError(
				'CANONICAL_HISTORY_IMMUTABLE',
				'Preserve canonical execution history.',
			);
		if (!['completed', 'failed', 'cancelled'].includes(existing.status)) {
			throw new DagConflictError(
				'WORKFLOW_ACTIVE',
				'Cancel or complete the workflow before deleting.',
			);
		}
		const deleted = await this.repo.deleteVersioned(principal.tenantId, id, existing.version);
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

/**
 * Host-facing transactional creation. Commit durable execution, audit, replay result
 * and dispatch intent together. An outbox consumer must perform the actual worker
 * dispatch; the transactional callback never calls an external provider.
 */
export async function createDurableDagExecution(
	coordinator: Nrj8nMutationCoordinator,
	principal: { tenantId: string; actorId: string },
	idempotencyKey: string,
	rawInput: z.infer<typeof CreateDurableDagSchema>,
	encryptionKeyHex: string,
) {
	if (!/^[0-9a-fA-F]{64}$/.test(encryptionKeyHex)) {
		throw new Error('NRJ8N DAG encryption requires a 32-byte hex key.');
	}
	const request = requireJson(CreateDurableDagSchema.parse(rawInput));
	const requestDigest = createHmac('sha256', Buffer.from(encryptionKeyHex, 'hex'))
		.update(canonicalNrj8nJson([principal.tenantId, principal.actorId, idempotencyKey, request]))
		.digest('hex');
	return await coordinator.execute(
		{
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			operation: 'nrj8n.dag.create',
			idempotencyKey,
			request: { requestDigest },
		},
		async (db) => {
			const service = new DurableDagWorkflowService({
				repo: new PostgresFeatureStateRepository<DurableDagPayload>(db, 'nrj8n_core_f01_state_f01'),
				ledger: new PostgresUsageLedgerRepository(db),
				encryptionKeyHex,
			});
			const execution = await service.create(principal, idempotencyKey, rawInput);
			const outbox = new PostgresNrj8nOutbox(db);
			await outbox.enqueue({
				tenantId: principal.tenantId,
				eventKey: `dag-dispatch:${execution.record.id}`,
				topic: 'nrj8n.dag.dispatch',
				payload: {
					executionId: execution.record.id,
					requestDigest: execution.record.payload.requestDigest,
				},
			});
			return {
				executionId: execution.record.id,
				status: execution.record.status,
				version: execution.record.version,
			};
		},
	);
}
