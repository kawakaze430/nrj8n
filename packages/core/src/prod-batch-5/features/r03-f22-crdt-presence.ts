import { randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	applyCausalOperation,
	causalStateDigest,
	emptyCausalState,
	mergeStateVectors,
	operationDigest,
	readRegister,
	type CausalOperation,
	type CausalState,
	type CrdtValue,
} from './r03-f22-causal-register';

export const CRDT_PRESENCE_EVENT_TYPE =
	'com.kestrel.r03.r11_crdt_multiplayer_co_editing_presence.v1';
const identifier = z
	.string()
	.regex(/^[a-zA-Z0-9_.:-]{1,128}$/)
	.refine((value) => !['__proto__', 'prototype', 'constructor'].includes(value));
const clock = z.number().int().min(0).max(1_000_000_000);
export const CreateCrdtSnapshotSchema = z.object({ documentId: identifier }).strict();
export const UpdateCrdtSnapshotSchema = z
	.object({
		version: z.number().int().min(1).max(2_147_483_646),
		status: z.enum(['active', 'readonly', 'archived']),
	})
	.strict();
export const CrdtOperationSchema = z
	.object({
		seq: clock.min(1),
		deps: z.record(identifier, clock),
		nodeId: identifier,
		field: identifier,
		kind: z.enum(['set', 'delete']),
		value: z.unknown(),
	})
	.strict();
export const PresenceCursorSchema = z
	.object({
		x: z.number().finite().min(-1_000_000).max(1_000_000),
		y: z.number().finite().min(-1_000_000).max(1_000_000),
		nodeId: identifier.optional(),
	})
	.strict();
export type CreateCrdtSnapshotInput = z.infer<typeof CreateCrdtSnapshotSchema>;
export type UpdateCrdtSnapshotInput = z.infer<typeof UpdateCrdtSnapshotSchema>;
export type CrdtPrincipal = { tenantId: string; actorId: string; clientId: string };
type Action = 'create' | 'read' | 'join' | 'edit' | 'presence' | 'manage';
export type CrdtAuthorizer = (
	p: CrdtPrincipal,
	documentId: string,
	action: Action,
	nodeId?: string,
	field?: string,
) => Promise<boolean>;
export type CrdtContentValidator = (
	p: CrdtPrincipal,
	documentId: string,
	operation: CausalOperation,
) => Promise<boolean>;
type DocumentStatus = 'active' | 'readonly' | 'archived';
export interface CrdtSnapshotPayload {
	documentId: string;
	state: CausalState;
	stateDigest: string;
}
interface DocumentRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: DocumentStatus;
	version: number;
	payload_json: CrdtSnapshotPayload;
}
interface JournalRow extends Record<string, unknown> {
	operation_digest: string;
	revision: number;
	operation_json: CausalOperation;
}
export class CrdtPresenceError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CrdtPresenceError';
	}
}
const docs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_collab_crdt_snapshots_f22');
const journal = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_collab_operations_f22');
const clients = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_collab_clients_f22');
async function find(db: SqlQueryExecutor, p: CrdtPrincipal, id: string, lock = false) {
	const result = await db.query<DocumentRow>(
		`SELECT id,tenant_id,status,version,payload_json FROM ${docs(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	return result.rows[0] ?? null;
}
function summary(row: DocumentRow) {
	return {
		id: row.id,
		documentId: row.payload_json.documentId,
		status: row.status,
		version: row.version,
		stateDigest: row.payload_json.stateDigest,
		vector: { ...row.payload_json.state.vector },
	};
}
async function record(
	db: SqlQueryExecutor,
	p: CrdtPrincipal,
	row: DocumentRow,
	action: string,
	opDigest: string | null,
	started: number,
) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F22',
		entityId: row.id,
		action,
		latencyMs: Math.max(0, Math.round(performance.now() - started)),
	});
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f22:' + row.id + ':' + row.version,
		topic: CRDT_PRESENCE_EVENT_TYPE,
		payload: {
			documentId: row.payload_json.documentId,
			snapshotId: row.id,
			version: row.version,
			stateDigest: row.payload_json.stateDigest,
			operationDigest: opDigest,
		},
	});
}

/** Durable causal multi-value document register. Host must derive clientId
 * from authenticated session/device ownership and enforce R11/R22 document
 * and field permissions. Conflicting concurrent values remain visible until
 * explicitly resolved causally. No fake WebSocket relay or latency claims. */
export class CrdtPresenceService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: CrdtAuthorizer,
		private readonly validateContent: CrdtContentValidator,
	) {}
	private async requireAccess(
		p: CrdtPrincipal,
		documentId: string,
		action: Action,
		nodeId?: string,
		field?: string,
	) {
		if (
			!p.tenantId ||
			!p.actorId ||
			!identifier.safeParse(p.clientId).success ||
			!(await this.authorize(p, documentId, action, nodeId, field))
		) {
			throw new CrdtPresenceError(403, 'CRDT_ACCESS_DENIED', 'Document access denied.');
		}
	}
	async create(p: CrdtPrincipal, idempotencyKey: string, raw: unknown) {
		const started = performance.now();
		const input = CreateCrdtSnapshotSchema.parse(raw);
		await this.requireAccess(p, input.documentId, 'create');
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f22.create',
				idempotencyKey,
				request: { ...input },
			},
			async (db) => {
				await this.requireAccess(p, input.documentId, 'create');
				const id = randomUUID(),
					state = emptyCausalState(),
					payload = { documentId: input.documentId, state, stateDigest: causalStateDigest(state) };
				const result = await db.query<DocumentRow>(
					`INSERT INTO ${docs(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum)
			 VALUES($1,$2,$3,'active',$4::jsonb,$5) ON CONFLICT(tenant_id,document_id) DO NOTHING RETURNING id,tenant_id,status,version,payload_json`,
					[id, p.tenantId, id, canonicalNrj8nJson(payload), payload.stateDigest],
				);
				if (!result.rows[0])
					throw new CrdtPresenceError(409, 'CRDT_DOCUMENT_EXISTS', 'Document already exists.');
				await record(db, p, result.rows[0], 'crdt_document_created', null, started);
				return summary(result.rows[0]);
			},
		);
	}
	async getByDocument(p: CrdtPrincipal, documentId: string) {
		const input = CreateCrdtSnapshotSchema.parse({ documentId });
		await this.requireAccess(p, input.documentId, 'read');
		const result = await this.db.query<DocumentRow>(
			`SELECT id,tenant_id,status,version,payload_json FROM ${docs(this.db)} WHERE tenant_id=$1 AND document_id=$2`,
			[p.tenantId, input.documentId],
		);
		const row = result.rows[0];
		return row ? await this.getById(p, row.id) : null;
	}
	async getById(p: CrdtPrincipal, id: string) {
		const row = await find(this.db, p, id);
		if (!row) return null;
		await this.requireAccess(p, row.payload_json.documentId, 'read');
		if (causalStateDigest(row.payload_json.state) !== row.payload_json.stateDigest)
			throw new CrdtPresenceError(503, 'CRDT_STATE_CORRUPT', 'Document digest mismatch.');
		return { ...summary(row), state: row.payload_json.state };
	}
	/** Bounded durable client registration; clocks survive reconnect. Client
	 * identity is never supplied by the edit DTO. Presence is server TTL only. */
	async join(p: CrdtPrincipal, id: string, idempotencyKey: string) {
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.requireAccess(p, visible.payload_json.documentId, 'join');
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f22.join',
				idempotencyKey,
				request: { id, clientId: p.clientId },
			},
			async (db) => {
				const row = await find(db, p, id, true);
				if (!row || row.status === 'archived')
					throw new CrdtPresenceError(409, 'CRDT_DOCUMENT_ARCHIVED', 'Document archived.');
				await this.requireAccess(p, row.payload_json.documentId, 'join');
				const existing = await db.query<{ actor_id: string }>(
					`SELECT actor_id FROM ${clients(db)} WHERE tenant_id=$1 AND snapshot_id=$2 AND client_id=$3`,
					[p.tenantId, id, p.clientId],
				);
				if (existing.rows[0] && existing.rows[0].actor_id !== p.actorId)
					throw new CrdtPresenceError(
						403,
						'CRDT_CLIENT_OWNERSHIP',
						'Client identity already belongs to another actor.',
					);
				if (!existing.rows[0]) {
					const registered = await db.query(
						`SELECT client_id FROM ${clients(db)} WHERE tenant_id=$1 AND snapshot_id=$2 LIMIT 100`,
						[p.tenantId, id],
					);
					if (registered.rowCount >= 100)
						throw new CrdtPresenceError(
							409,
							'CRDT_CLIENT_LIMIT',
							'Document registration limit reached.',
						);
				}
				await db.query(
					`INSERT INTO ${clients(db)} AS existing_client(tenant_id,snapshot_id,client_id,actor_id,expires_at)
			 VALUES($1,$2,$3,$4,clock_timestamp()+interval '30 seconds') ON CONFLICT(tenant_id,snapshot_id,client_id)
			 DO UPDATE SET expires_at=EXCLUDED.expires_at WHERE existing_client.actor_id=EXCLUDED.actor_id`,
					[p.tenantId, id, p.clientId, p.actorId],
				);
				return { id, clientId: p.clientId, registered: true };
			},
		);
	}
	async apply(p: CrdtPrincipal, id: string, idempotencyKey: string, raw: unknown) {
		const started = performance.now();
		const input = CrdtOperationSchema.parse(raw),
			op: CausalOperation = { ...input, clientId: p.clientId, value: input.value as CrdtValue };
		const digest = operationDigest(op);
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.requireAccess(p, visible.payload_json.documentId, 'edit', op.nodeId, op.field);
		if (!(await this.validateContent(p, visible.payload_json.documentId, op)))
			throw new CrdtPresenceError(403, 'CRDT_CONTENT_DENIED', 'Operation content is not allowed.');
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f22.apply',
				idempotencyKey,
				request: { id, clientId: p.clientId, seq: op.seq, operationDigest: digest },
			},
			async (db) => {
				const row = await find(db, p, id, true);
				if (!row || row.status !== 'active')
					throw new CrdtPresenceError(409, 'CRDT_DOCUMENT_READONLY', 'Document is not editable.');
				await this.requireAccess(p, row.payload_json.documentId, 'edit', op.nodeId, op.field);
				if (!(await this.validateContent(p, row.payload_json.documentId, op)))
					throw new CrdtPresenceError(
						403,
						'CRDT_CONTENT_DENIED',
						'Operation content is not allowed.',
					);
				const membership = await db.query(
					`SELECT client_id FROM ${clients(db)} WHERE tenant_id=$1 AND snapshot_id=$2 AND client_id=$3 AND actor_id=$4`,
					[p.tenantId, id, p.clientId, p.actorId],
				);
				if (membership.rowCount !== 1)
					throw new CrdtPresenceError(
						403,
						'CRDT_CLIENT_NOT_REGISTERED',
						'Join document before editing.',
					);
				const previous = await db.query<JournalRow>(
					`SELECT operation_digest,revision,operation_json FROM ${journal(db)}
			 WHERE tenant_id=$1 AND snapshot_id=$2 AND client_id=$3 AND seq=$4`,
					[p.tenantId, id, p.clientId, op.seq],
				);
				if (previous.rows[0]) {
					if (
						operationDigest(previous.rows[0].operation_json) !== previous.rows[0].operation_digest
					)
						throw new CrdtPresenceError(503, 'CRDT_JOURNAL_CORRUPT', 'Operation digest mismatch.');
					if (previous.rows[0].operation_digest !== digest)
						throw new CrdtPresenceError(
							409,
							'CRDT_OPERATION_CONFLICT',
							'Client sequence already contains different content.',
						);
					return {
						...summary(row),
						operationRevision: previous.rows[0].revision,
						operationDeduplicated: true,
					};
				}
				if (causalStateDigest(row.payload_json.state) !== row.payload_json.stateDigest)
					throw new CrdtPresenceError(503, 'CRDT_STATE_CORRUPT', 'Document digest mismatch.');
				const dependencyCount = Object.values(op.deps).filter((seq) => seq > 0).length;
				const prerequisites = await db.query<JournalRow>(
					`SELECT j.operation_digest,j.revision,j.operation_json FROM jsonb_each_text($3::jsonb) d
			 JOIN ${journal(db)} j ON j.tenant_id=$1 AND j.snapshot_id=$2 AND j.client_id=d.key AND j.seq=d.value::integer WHERE d.value::integer>0`,
					[p.tenantId, id, canonicalNrj8nJson(op.deps)],
				);
				if (
					prerequisites.rowCount !== dependencyCount ||
					prerequisites.rows.some(
						(previous) =>
							operationDigest(previous.operation_json) !== previous.operation_digest ||
							Object.entries(previous.operation_json.deps).some(
								([client, seq]) => (op.deps[client] ?? 0) < seq,
							),
					)
				) {
					throw new CrdtPresenceError(
						409,
						'CRDT_CAUSAL_CONFLICT',
						'Causal dependency is missing or not transitively observed.',
					);
				}
				let state: CausalState;
				try {
					state = applyCausalOperation(row.payload_json.state, op);
				} catch {
					throw new CrdtPresenceError(
						409,
						'CRDT_CAUSAL_CONFLICT',
						'Missing dependencies, sequence gap or document limit; fetch current operations and retry.',
					);
				}
				const payload = { ...row.payload_json, state, stateDigest: causalStateDigest(state) };
				const revision = row.version + 1;
				await db.query(
					`INSERT INTO ${journal(db)}(tenant_id,snapshot_id,client_id,actor_id,seq,revision,operation_json,operation_digest)
			 VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8)`,
					[p.tenantId, id, p.clientId, p.actorId, op.seq, revision, canonicalNrj8nJson(op), digest],
				);
				const changed = await db.query<DocumentRow>(
					`UPDATE ${docs(db)} SET payload_json=$3::jsonb,audit_checksum=$4,version=version+1,updated_at=clock_timestamp()
			 WHERE tenant_id=$1 AND id=$2 AND version=$5 RETURNING id,tenant_id,status,version,payload_json`,
					[p.tenantId, id, canonicalNrj8nJson(payload), payload.stateDigest, row.version],
				);
				if (!changed.rows[0])
					throw new CrdtPresenceError(409, 'VERSION_CONFLICT', 'Document version changed.');
				await record(db, p, changed.rows[0], 'crdt_operation_committed', digest, started);
				return {
					...summary(changed.rows[0]),
					operationRevision: revision,
					operationDeduplicated: false,
				};
			},
		);
	}
	async readOperations(p: CrdtPrincipal, id: string, afterRevision = 0, limit = 100) {
		const row = await find(this.db, p, id);
		if (!row) return null;
		await this.requireAccess(p, row.payload_json.documentId, 'read');
		if (
			!Number.isSafeInteger(afterRevision) ||
			afterRevision < 0 ||
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100
		)
			throw new CrdtPresenceError(400, 'CRDT_PAGE_INVALID', 'Invalid operation page.');
		const result = await this.db.query<JournalRow>(
			`SELECT operation_digest,revision,operation_json FROM ${journal(this.db)} WHERE tenant_id=$1 AND snapshot_id=$2 AND revision>$3 AND revision<=$4 ORDER BY revision LIMIT $5`,
			[p.tenantId, id, afterRevision, row.version, limit],
		);
		for (const entry of result.rows) {
			if (operationDigest(entry.operation_json) !== entry.operation_digest)
				throw new CrdtPresenceError(503, 'CRDT_JOURNAL_CORRUPT', 'Operation digest mismatch.');
		}
		await this.requireAccess(p, row.payload_json.documentId, 'read');
		return {
			snapshotVersion: row.version,
			operations: result.rows.map((r) => ({
				revision: r.revision,
				digest: r.operation_digest,
				operation: r.operation_json,
			})),
		};
	}
	async heartbeat(p: CrdtPrincipal, id: string, rawCursor: unknown) {
		const cursor = PresenceCursorSchema.parse(rawCursor);
		const row = await find(this.db, p, id);
		if (!row || row.status === 'archived') return false;
		await this.requireAccess(p, row.payload_json.documentId, 'presence', cursor.nodeId);
		const result = await this.db.query(
			`UPDATE ${clients(this.db)} SET cursor_json=$5::jsonb,expires_at=clock_timestamp()+interval '30 seconds'
		 WHERE tenant_id=$1 AND snapshot_id=$2 AND client_id=$3 AND actor_id=$4 AND EXISTS(
		 SELECT 1 FROM ${docs(this.db)} d WHERE d.tenant_id=$1 AND d.id=$2 AND d.status<>'archived') RETURNING client_id`,
			[p.tenantId, id, p.clientId, p.actorId, canonicalNrj8nJson(cursor)],
		);
		return result.rowCount === 1;
	}
	async presence(p: CrdtPrincipal, id: string) {
		const row = await find(this.db, p, id);
		if (!row || row.status === 'archived') return [];
		await this.requireAccess(p, row.payload_json.documentId, 'read');
		const result = await this.db.query(
			`SELECT actor_id,client_id,cursor_json,expires_at FROM ${clients(this.db)} WHERE tenant_id=$1 AND snapshot_id=$2 AND expires_at>clock_timestamp() ORDER BY client_id`,
			[p.tenantId, id],
		);
		return result.rows;
	}
	async update(p: CrdtPrincipal, id: string, idempotencyKey: string, raw: unknown) {
		const started = performance.now();
		const input = UpdateCrdtSnapshotSchema.parse(raw),
			visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.requireAccess(p, visible.payload_json.documentId, 'manage');
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f22.manage',
				idempotencyKey,
				request: { id, ...input },
			},
			async (db) => {
				const row = await find(db, p, id, true);
				if (!row || row.version !== input.version || row.status === 'archived')
					throw new CrdtPresenceError(409, 'VERSION_CONFLICT', 'Document changed or archived.');
				await this.requireAccess(p, row.payload_json.documentId, 'manage');
				const result = await db.query<DocumentRow>(
					`UPDATE ${docs(db)} SET status=$3,version=version+1,updated_at=clock_timestamp()
			 WHERE tenant_id=$1 AND id=$2 AND version=$4 RETURNING id,tenant_id,status,version,payload_json`,
					[p.tenantId, id, input.status, row.version],
				);
				if (!result.rows[0])
					throw new CrdtPresenceError(409, 'VERSION_CONFLICT', 'Document changed.');
				await record(db, p, result.rows[0], 'crdt_document_' + input.status, null, started);
				return summary(result.rows[0]);
			},
		);
	}
	async delete(p: CrdtPrincipal, id: string, idempotencyKey: string, version: number) {
		return await this.update(p, id, idempotencyKey, { version, status: 'archived' });
	}
}
export {
	mergeStateVectors,
	applyCausalOperation,
	emptyCausalState,
	causalStateDigest,
	operationDigest,
	readRegister,
};
export type { CausalOperation, CausalState };
