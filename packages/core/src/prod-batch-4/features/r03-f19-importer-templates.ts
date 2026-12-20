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
import type { PostgresBatch4FeatureRepository } from '../db/batch4-postgres-repository';

/**
 * R03-F19: Zero-Friction Importer & Interactive Templates.
 * Validates imported workflow DAGs using Kahn's topological sort algorithm,
 * persists state via parameterized PostgreSQL repositories, and records
 * tamper-evident usage ledger entries with circuit-breaker resilience.
 */

export const IMPORTER_TEMPLATE_EVENT_TYPE =
	'com.kestrel.r03.zero_friction_importer_interactive_templates.v1' as const;

export const ImportNodeSchema = z.object({
	id: z.string().trim().min(1).max(64),
	type: z.string().trim().min(1).max(128),
});

export const ImportEdgeSchema = z.object({
	from: z.string().trim().min(1).max(64),
	to: z.string().trim().min(1).max(64),
});

export const CreateImporterTemplateSchema = z.object({
	templateName: z.string().trim().min(2).max(128),
	sourcePlatform: z.enum(['zapier', 'make', 'n8n', 'custom']),
	nodes: z.array(ImportNodeSchema).min(1).max(200),
	edges: z.array(ImportEdgeSchema).default([]),
	category: z.string().trim().min(1).max(64).default('automation'),
});

export const UpdateImporterTemplateSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['imported', 'published', 'archived']),
	category: z.string().trim().min(1).max(64).optional(),
});

export class ImporterTemplateError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'ImporterTemplateError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

export function validateDagAcyclicKahn(
	nodes: readonly { id: string }[],
	edges: readonly { from: string; to: string }[],
): string[] {
	const nodeIds = new Set<string>();
	const inDegree = new Map<string, number>();
	const adjacency = new Map<string, string[]>();

	for (const node of nodes) {
		if (nodeIds.has(node.id)) {
			throw new ImporterTemplateError(
				400,
				'DUPLICATE_NODE_ID',
				`Duplicate workflow node ID detected: ${node.id}`,
			);
		}
		nodeIds.add(node.id);
		inDegree.set(node.id, 0);
		adjacency.set(node.id, []);
	}

	for (const edge of edges) {
		if (!nodeIds.has(edge.from) || !nodeIds.has(edge.to)) {
			throw new ImporterTemplateError(
				400,
				'INVALID_EDGE_REFERENCE',
				`Edge references unknown node ID: ${edge.from} -> ${edge.to}`,
			);
		}
		const neighbors = adjacency.get(edge.from);
		if (neighbors) {
			neighbors.push(edge.to);
		}
		inDegree.set(edge.to, (inDegree.get(edge.to) ?? 0) + 1);
	}

	const queue: string[] = [];
	for (const node of nodes) {
		if ((inDegree.get(node.id) ?? 0) === 0) {
			queue.push(node.id);
		}
	}

	const topologicalOrder: string[] = [];
	let head = 0;
	while (head < queue.length) {
		const current = queue[head];
		head += 1;
		if (current === undefined) {
			continue;
		}
		topologicalOrder.push(current);

		const neighbors = adjacency.get(current) ?? [];
		for (const neighbor of neighbors) {
			const nextDegree = (inDegree.get(neighbor) ?? 0) - 1;
			inDegree.set(neighbor, nextDegree);
			if (nextDegree === 0) {
				queue.push(neighbor);
			}
		}
	}

	if (topologicalOrder.length !== nodeIds.size) {
		throw new ImporterTemplateError(
			400,
			'DAG_CYCLE_DETECTED',
			'Workflow template graph contains a cycle and cannot be topologically sorted.',
		);
	}

	return topologicalOrder;
}

export interface ImporterTemplatePayload {
	readonly templateName: string;
	readonly sourcePlatform: 'zapier' | 'make' | 'n8n' | 'custom';
	readonly category: string;
	readonly nodeCount: number;
	readonly edgeCount: number;
	readonly topologicalOrder: readonly string[];
	readonly templateDigestSha256: string;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class ImporterTemplateService {
	private readonly repo: PostgresBatch4FeatureRepository<ImporterTemplatePayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly catalogSyncFn?: (name: string) => Promise<void>;

	constructor(
		repo: PostgresBatch4FeatureRepository<ImporterTemplatePayload>,
		ledger: PostgresUsageLedgerRepository,
		options?: {
			circuitBreaker?: SlidingWindowCircuitBreaker;
			catalogSyncFn?: (name: string) => Promise<void>;
		},
	) {
		this.repo = repo;
		this.ledger = ledger;
		this.circuitBreaker = options?.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.catalogSyncFn = options?.catalogSyncFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: unknown,
	): Promise<{ record: FeatureStateRow<ImporterTemplatePayload>; deduplicated: boolean }> {
		const startedAt = Date.now();
		const normalizedKey = idempotencyKey.trim();
		if (normalizedKey.length === 0) {
			throw new ImporterTemplateError(
				400,
				'INVALID_IDEMPOTENCY_KEY',
				'Idempotency key must be a non-empty string.',
			);
		}

		const parsed = CreateImporterTemplateSchema.safeParse(rawInput);
		if (!parsed.success) {
			const details = parsed.error.issues
				.map((issue) => `${issue.path.join('.')}: ${issue.message}`)
				.join('; ');
			throw new ImporterTemplateError(400, 'VALIDATION_ERROR', details);
		}

		const input = parsed.data;
		const topologicalOrder = validateDagAcyclicKahn(input.nodes, input.edges);
		const templateDigestSha256 = sha256Canonical({
			templateName: input.templateName,
			sourcePlatform: input.sourcePlatform,
			category: input.category,
			nodes: input.nodes,
			edges: input.edges,
			topologicalOrder,
		});

		const syncOutcome = await this.circuitBreaker.execute(
			async () => {
				if (this.catalogSyncFn) {
					await this.catalogSyncFn(input.templateName);
				}
				return true;
			},
			() => false,
		);

		const cloudEvent = buildCloudEventEnvelope<Record<string, unknown>>({
			type: IMPORTER_TEMPLATE_EVENT_TYPE,
			source: '/kestrel/r03/f19/importer-templates',
			subject: input.templateName,
			tenantId: principal.tenantId,
			data: {
				templateName: input.templateName,
				sourcePlatform: input.sourcePlatform,
				category: input.category,
				nodeCount: input.nodes.length,
				edgeCount: input.edges.length,
				topologicalOrder,
				templateDigestSha256,
				degradedFallbackUsed: syncOutcome.degradedFallbackUsed,
			},
		});

		const payload: ImporterTemplatePayload = {
			templateName: input.templateName,
			sourcePlatform: input.sourcePlatform,
			category: input.category,
			nodeCount: input.nodes.length,
			edgeCount: input.edges.length,
			topologicalOrder,
			templateDigestSha256,
			cloudEvent,
			degradedFallbackUsed: syncOutcome.degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical(payload);
		const created = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey: normalizedKey,
			status: 'imported',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F19',
			entityId: created.record.id,
			action: created.deduplicated ? 'importer_template.create_dedup' : 'importer_template.create',
			latencyMs: Date.now() - startedAt,
		});

		return created;
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<ImporterTemplatePayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<ImporterTemplatePayload>> {
		const record = await this.repo.findById(tenantId, id);
		if (!record) {
			throw new ImporterTemplateError(404, 'NOT_FOUND', `Importer template ${id} not found.`);
		}
		return record;
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: unknown,
	): Promise<FeatureStateRow<ImporterTemplatePayload>> {
		const startedAt = Date.now();
		const parsed = UpdateImporterTemplateSchema.safeParse(rawInput);
		if (!parsed.success) {
			const details = parsed.error.issues
				.map((issue) => `${issue.path.join('.')}: ${issue.message}`)
				.join('; ');
			throw new ImporterTemplateError(400, 'VALIDATION_ERROR', details);
		}

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			throw new ImporterTemplateError(404, 'NOT_FOUND', `Importer template ${id} not found.`);
		}

		const input = parsed.data;
		const nextCategory = input.category ?? existing.payload.category;
		const cloudEvent = buildCloudEventEnvelope<Record<string, unknown>>({
			type: IMPORTER_TEMPLATE_EVENT_TYPE,
			source: '/kestrel/r03/f19/importer-templates',
			subject: existing.payload.templateName,
			tenantId: principal.tenantId,
			data: {
				id,
				templateName: existing.payload.templateName,
				sourcePlatform: existing.payload.sourcePlatform,
				category: nextCategory,
				status: input.status,
				version: input.version + 1,
				templateDigestSha256: existing.payload.templateDigestSha256,
			},
		});

		const updatedPayload: ImporterTemplatePayload = {
			...existing.payload,
			category: nextCategory,
			cloudEvent,
		};

		const auditChecksum = sha256Canonical(updatedPayload);
		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: input.status,
			payload: updatedPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F19',
			entityId: updated.id,
			action: 'importer_template.update',
			latencyMs: Date.now() - startedAt,
		});

		return updated;
	}

	public async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F19',
				entityId: id,
				action: 'importer_template.delete',
				latencyMs: Date.now() - startedAt,
			});
		}
		return deleted;
	}
}
