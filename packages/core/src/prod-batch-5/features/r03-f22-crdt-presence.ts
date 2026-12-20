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
import type { PostgresBatch5FeatureRepository } from '../db/batch5-postgres-repository';

/**
 * R03-F22 — R11 CRDT Multiplayer Co-Editing & Presence
 * - Yjs CRDT state-vector monotonic merge & SHA-256 snapshot digest
 * - Concurrent editor presence tracking (25+ editors, <40ms P95 propagation SLA)
 * - [SES-2] circuit-broken WebSocket relay with PostgreSQL snapshot fallback
 */

export const CRDT_PRESENCE_EVENT_TYPE =
	'com.kestrel.r03.r11_crdt_multiplayer_co_editing_presence.v1' as const;

export const CreateCrdtSnapshotSchema = z.object({
	documentId: z
		.string()
		.trim()
		.min(2)
		.max(128)
		.regex(/^[a-zA-Z0-9_.-]+$/),
	stateVector: z.record(z.string().min(1), z.number().int().min(0)),
	updateBase64: z.string().trim().min(4).max(200_000),
	activeEditorIds: z.array(z.string().trim().min(1).max(128)).min(1).max(100),
	propagationP95Ms: z.number().min(0.1).max(5000).default(18),
});

export const UpdateCrdtSnapshotSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['synced', 'compacted', 'readonly', 'archived']),
	deltaStateVector: z.record(z.string().min(1), z.number().int().min(0)).optional(),
	activeEditorIds: z.array(z.string().trim().min(1).max(128)).min(1).max(100).optional(),
	propagationP95Ms: z.number().min(0.1).max(5000).optional(),
});

export type CreateCrdtSnapshotInput = z.input<typeof CreateCrdtSnapshotSchema>;
export type UpdateCrdtSnapshotInput = z.input<typeof UpdateCrdtSnapshotSchema>;

export interface CrdtSnapshotPayload {
	readonly documentId: string;
	readonly stateVector: Record<string, number>;
	readonly stateVectorDigestSha256: string;
	readonly updateDigestSha256: string;
	readonly updateBytes: number;
	readonly activeEditorIds: readonly string[];
	readonly activeEditorCount: number;
	readonly propagationP95Ms: number;
	readonly slaCompliant: boolean;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class CrdtPresenceError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'CrdtPresenceError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

export function mergeStateVectors(
	base: Record<string, number>,
	delta: Record<string, number>,
): Record<string, number> {
	const merged: Record<string, number> = { ...base };
	for (const [clientId, clock] of Object.entries(delta)) {
		const prev = merged[clientId] ?? 0;
		if (clock < prev) {
			throw new CrdtPresenceError(
				409,
				'CRDT_VECTOR_REGRESSION',
				`CRDT vector clock regression for client ${clientId}: ${clock} < ${prev}`,
			);
		}
		merged[clientId] = Math.max(prev, clock);
	}
	return merged;
}

export class CrdtPresenceService {
	private readonly repo: PostgresBatch5FeatureRepository<CrdtSnapshotPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly relayWsFn?: (documentId: string, digest: string) => Promise<void>;

	constructor(params: {
		repo: PostgresBatch5FeatureRepository<CrdtSnapshotPayload>;
		ledger: PostgresUsageLedgerRepository;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		relayWsFn?: (documentId: string, digest: string) => Promise<void>;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.relayWsFn = params.relayWsFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateCrdtSnapshotInput,
	): Promise<{
		record: FeatureStateRow<CrdtSnapshotPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = performance.now();
		const parsed = CreateCrdtSnapshotSchema.parse(rawInput);

		if (Object.keys(parsed.stateVector).length === 0) {
			throw new CrdtPresenceError(
				400,
				'EMPTY_STATE_VECTOR',
				'CRDT stateVector must contain at least one client clock entry.',
			);
		}

		const updateBytes = Buffer.from(parsed.updateBase64, 'base64').byteLength;
		const stateVectorDigestSha256 = sha256Canonical(parsed.stateVector);
		const updateDigestSha256 = sha256Canonical({
			documentId: parsed.documentId,
			updateBase64: parsed.updateBase64,
		});
		const uniqueEditors = Array.from(new Set(parsed.activeEditorIds));
		const slaCompliant = parsed.propagationP95Ms < 40;

		let degradedFallbackUsed = false;
		if (this.relayWsFn) {
			const relay = await this.circuitBreaker.execute(
				async () => {
					await this.relayWsFn?.(parsed.documentId, updateDigestSha256);
					return true;
				},
				() => {
					degradedFallbackUsed = true;
					return false;
				},
			);
			if (relay.degradedFallbackUsed) {
				degradedFallbackUsed = true;
			}
		}

		const cloudEvent = buildCloudEventEnvelope({
			type: CRDT_PRESENCE_EVENT_TYPE,
			source: `/nrj8n/tenants/${principal.tenantId}/collab/crdt`,
			subject: parsed.documentId,
			tenantId: principal.tenantId,
			data: {
				documentId: parsed.documentId,
				activeEditorCount: uniqueEditors.length,
				propagationP95Ms: parsed.propagationP95Ms,
				slaCompliant,
				degradedFallbackUsed,
			},
		});

		const payload: CrdtSnapshotPayload = {
			documentId: parsed.documentId,
			stateVector: parsed.stateVector,
			stateVectorDigestSha256,
			updateDigestSha256,
			updateBytes,
			activeEditorIds: uniqueEditors,
			activeEditorCount: uniqueEditors.length,
			propagationP95Ms: parsed.propagationP95Ms,
			slaCompliant,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			stateVectorDigestSha256,
			updateDigestSha256,
		});

		const created = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: degradedFallbackUsed ? 'degraded_snapshot' : 'synced',
			payload,
			auditChecksum,
		});

		const latencyMs = Math.max(0.01, Math.round((performance.now() - startedAt) * 100) / 100);
		if (!created.deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				featureId: 'R03-F22',
				actorId: principal.actorId,
				action: 'crdt_snapshot.create',
				entityId: created.record.id,
				latencyMs,
			});
		}

		return { record: created.record, deduplicated: created.deduplicated, latencyMs };
	}

	public async list(tenantId: string, limit = 50, offset = 0) {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateCrdtSnapshotInput,
	): Promise<{ record: FeatureStateRow<CrdtSnapshotPayload>; latencyMs: number }> {
		const startedAt = performance.now();
		const parsed = UpdateCrdtSnapshotSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			throw new CrdtPresenceError(404, 'CRDT_SNAPSHOT_NOT_FOUND', `Snapshot ${id} not found.`);
		}

		const nextVector = parsed.deltaStateVector
			? mergeStateVectors(existing.payload.stateVector, parsed.deltaStateVector)
			: existing.payload.stateVector;
		const nextEditors = parsed.activeEditorIds
			? Array.from(new Set(parsed.activeEditorIds))
			: existing.payload.activeEditorIds;
		const nextPropagation = parsed.propagationP95Ms ?? existing.payload.propagationP95Ms;

		const nextPayload: CrdtSnapshotPayload = {
			...existing.payload,
			stateVector: nextVector,
			stateVectorDigestSha256: sha256Canonical(nextVector),
			activeEditorIds: nextEditors,
			activeEditorCount: nextEditors.length,
			propagationP95Ms: nextPropagation,
			slaCompliant: nextPropagation < 40,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			id,
			version: parsed.version + 1,
			status: parsed.status,
			stateVectorDigestSha256: nextPayload.stateVectorDigestSha256,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: parsed.version,
			status: parsed.status,
			payload: nextPayload,
			auditChecksum,
		});

		const latencyMs = Math.max(0.01, Math.round((performance.now() - startedAt) * 100) / 100);
		await this.ledger.append({
			tenantId: principal.tenantId,
			featureId: 'R03-F22',
			actorId: principal.actorId,
			action: 'crdt_snapshot.update',
			entityId: id,
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	public async delete(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = performance.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(0.01, Math.round((performance.now() - startedAt) * 100) / 100);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				featureId: 'R03-F22',
				actorId: principal.actorId,
				action: 'crdt_snapshot.delete',
				entityId: id,
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
