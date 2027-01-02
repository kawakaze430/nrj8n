import { randomUUID, createHash } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	type Nrj8nJson,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	validateCanvasSnapshot,
	canUseCanvasLock,
	resolveThreadParent,
	type CanvasPrincipal,
	type CanvasSnapshot,
} from './r03-f77-canvas-review';

export const LIVE_CANVAS_CRDT_EVENT_TYPE =
	'com.kestrel.r03.live_canvas_collaborative_editing_review_comments.v1';
const idSchema = z.string().regex(/^[a-zA-Z0-9_.:-]{1,128}$/);
const token = z.string().uuid();
export const CreateLiveCanvasCrdtSchema = z.object({ workflowId: idSchema }).strict();
export const UpdateLiveCanvasCrdtSchema = z.discriminatedUnion('action', [
	z.object({ action: z.literal('acquire'), nodeId: idSchema }).strict(),
	z.object({ action: z.enum(['renew', 'release']), nodeId: idSchema, leaseToken: token }).strict(),
	z
		.object({
			action: z.literal('comment'),
			nodeId: idSchema,
			parentId: idSchema.nullable(),
			body: z.string().trim().min(1).max(1000),
		})
		.strict(),
	z.object({ action: z.literal('resolve'), rootId: idSchema }).strict(),
	z
		.object({ action: z.literal('archive'), version: z.number().int().min(1).max(2_147_483_646) })
		.strict(),
]);
export type CreateLiveCanvasCrdtInput = z.infer<typeof CreateLiveCanvasCrdtSchema>;
export type UpdateLiveCanvasCrdtInput = z.infer<typeof UpdateLiveCanvasCrdtSchema>;
type Action =
	| 'create'
	| 'read'
	| 'acquire'
	| 'renew'
	| 'release'
	| 'comment'
	| 'resolve'
	| 'archive';
export type CanvasAuthorizer = (
	p: CanvasPrincipal,
	workflowId: string,
	action: Action,
	nodeId?: string,
) => Promise<boolean>;
export type CanvasDocumentProvider = (
	p: CanvasPrincipal,
	workflowId: string,
) => Promise<CanvasSnapshot | null>;
export type CanvasCommentValidator = (
	p: CanvasPrincipal,
	workflowId: string,
	nodeId: string,
	body: string,
) => Promise<boolean>;
export interface LiveCanvasCrdtPayload {
	workflowId: string;
	documentId: string;
	createdBy: string;
}
interface SessionRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: 'active' | 'archived';
	version: number;
	payload_json: LiveCanvasCrdtPayload;
}
interface CommentRow extends Record<string, unknown> {
	id: string;
	node_id: string;
	root_id: string;
	parent_id: string | null;
	author_id: string;
	body: string;
	resolved_at: Date | string | null;
}
export class LiveCanvasCrdtError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'LiveCanvasCrdtError';
	}
}
const sessions = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_live_canvas_crdt_f77');
const locks = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_canvas_locks_f77');
const comments = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_canvas_comments_f77');
async function find(db: SqlQueryExecutor, p: CanvasPrincipal, id: string, lock = false) {
	const result = await db.query<SessionRow>(
		`SELECT id,tenant_id,status,version,payload_json FROM ${sessions(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	return result.rows[0] ?? null;
}
const asComment = (r: CommentRow) => ({
	id: r.id,
	nodeId: r.node_id,
	rootId: r.root_id,
	parentId: r.parent_id,
	resolved: r.resolved_at !== null,
});
const checksum = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
async function record(db: SqlQueryExecutor, p: CanvasPrincipal, row: SessionRow, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F77',
		entityId: row.id,
		action,
		latencyMs: 0,
	});
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f77:' + row.id + ':' + row.version,
		topic: LIVE_CANVAS_CRDT_EVENT_TYPE,
		payload: {
			sessionId: row.id,
			workflowId: row.payload_json.workflowId,
			version: row.version,
			action,
		},
	});
}

/** Lock the lease row in the same host transaction as a canonical R11/F22
 * node mutation. Separate R22 authorizer still required. Never use a stale
 * client-side lease as sufficient authorization. */
export async function assertCanvasEditLock(
	db: SqlQueryExecutor,
	p: CanvasPrincipal,
	sessionId: string,
	documentId: string,
	nodeId: string,
	leaseToken: string,
) {
	const result = await db.query(
		`SELECT l.node_id FROM ${locks(db)} l JOIN ${sessions(db)} s ON s.tenant_id=l.tenant_id AND s.id=l.session_id
	 WHERE l.tenant_id=$1 AND l.session_id=$2 AND l.node_id=$3 AND l.actor_id=$4 AND l.client_id=$5 AND l.lease_token=$6
	 AND l.expires_at>clock_timestamp() AND s.status='active' AND s.payload_json->>'documentId'=$7 FOR UPDATE OF s,l`,
		[p.tenantId, sessionId, nodeId, p.actorId, p.clientId, leaseToken, documentId],
	);
	if (result.rowCount !== 1)
		throw new LiveCanvasCrdtError(409, 'CANVAS_LOCK_REQUIRED', 'Current node edit lease required.');
}

/** Review/canvas overlay is a consumer of canonical F22/R11 document state;
 * it never accepts or invents caller state vectors or active editor IDs. */
export class LiveCanvasCrdtService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: CanvasAuthorizer,
		private readonly readDocument: CanvasDocumentProvider,
		private readonly validateComment: CanvasCommentValidator,
	) {}
	private async requireAccess(
		p: CanvasPrincipal,
		workflowId: string,
		action: Action,
		nodeId?: string,
	) {
		if (
			!p.tenantId ||
			!p.actorId ||
			!p.clientId ||
			!(await this.authorize(p, workflowId, action, nodeId))
		)
			throw new LiveCanvasCrdtError(403, 'CANVAS_ACCESS_DENIED', 'Canvas access denied.');
	}
	private async snapshot(p: CanvasPrincipal, workflowId: string, documentId?: string) {
		const raw = await this.readDocument(p, workflowId);
		if (!raw)
			throw new LiveCanvasCrdtError(
				503,
				'CANVAS_DOCUMENT_UNAVAILABLE',
				'Canonical collaboration document unavailable.',
			);
		return validateCanvasSnapshot(p, workflowId, raw, Date.now(), documentId);
	}
	async create(p: CanvasPrincipal, idempotencyKey: string, raw: unknown) {
		const { workflowId } = CreateLiveCanvasCrdtSchema.parse(raw);
		await this.requireAccess(p, workflowId, 'create');
		const snapshot = await this.snapshot(p, workflowId);
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f77.create',
				idempotencyKey,
				request: { workflowId, documentId: snapshot.documentId },
			},
			async (db) => {
				const id = randomUUID(),
					payload = { workflowId, documentId: snapshot.documentId, createdBy: p.actorId };
				const result = await db.query<SessionRow>(
					`INSERT INTO ${sessions(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum)
			 VALUES($1,$2,$3,'active',$4::jsonb,$5) ON CONFLICT(tenant_id,workflow_id) DO NOTHING RETURNING id,tenant_id,status,version,payload_json`,
					[id, p.tenantId, id, canonicalNrj8nJson(payload), checksum(payload)],
				);
				if (!result.rows[0])
					throw new LiveCanvasCrdtError(
						409,
						'CANVAS_SESSION_EXISTS',
						'Workflow review session already exists.',
					);
				await record(db, p, result.rows[0], 'canvas_session_created');
				return { id, workflowId, documentId: snapshot.documentId, status: 'active', version: 1 };
			},
		);
	}
	async getById(p: CanvasPrincipal, id: string) {
		const row = await find(this.db, p, id);
		if (!row) return null;
		await this.requireAccess(p, row.payload_json.workflowId, 'read');
		const snapshot = await this.snapshot(
			p,
			row.payload_json.workflowId,
			row.payload_json.documentId,
		);
		const [active, threads] = await Promise.all([
			this.db.query(
				`SELECT node_id,actor_id,client_id,expires_at FROM ${locks(this.db)} WHERE tenant_id=$1 AND session_id=$2 AND expires_at>clock_timestamp() ORDER BY node_id`,
				[p.tenantId, id],
			),
			this.db.query<CommentRow>(
				`SELECT id,node_id,root_id,parent_id,author_id,body,resolved_at FROM ${comments(this.db)} WHERE tenant_id=$1 AND session_id=$2 ORDER BY created_at,id LIMIT 1000`,
				[p.tenantId, id],
			),
		]);
		const allowedNodes = new Set(snapshot.nodeIds);
		return {
			id,
			status: row.status,
			version: row.version,
			workflowId: row.payload_json.workflowId,
			snapshot,
			locks: active.rows.filter(
				(value) => typeof value.node_id === 'string' && allowedNodes.has(value.node_id),
			),
			comments: threads.rows.filter((value) => allowedNodes.has(value.node_id)),
		};
	}
	async update(p: CanvasPrincipal, id: string, idempotencyKey: string, raw: unknown) {
		const input = UpdateLiveCanvasCrdtSchema.parse(raw);
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		const workflowId = visible.payload_json.workflowId;
		let nodeId = 'nodeId' in input ? input.nodeId : undefined;
		if (input.action === 'resolve') {
			const root = await this.db.query<CommentRow>(
				`SELECT * FROM ${comments(this.db)} WHERE tenant_id=$1 AND session_id=$2 AND id=$3 AND root_id=id AND parent_id IS NULL`,
				[p.tenantId, id, input.rootId],
			);
			if (!root.rows[0])
				throw new LiveCanvasCrdtError(404, 'CANVAS_ROOT_MISSING', 'Review thread unavailable.');
			nodeId = root.rows[0].node_id;
		}
		await this.requireAccess(p, workflowId, input.action, nodeId);
		if (input.action !== 'archive' && input.action !== 'release') {
			const snapshot = await this.snapshot(p, workflowId, visible.payload_json.documentId);
			if (nodeId && input.action !== 'resolve' && !snapshot.nodeIds.includes(nodeId))
				throw new LiveCanvasCrdtError(
					404,
					'CANVAS_NODE_MISSING',
					'Node not present in canonical document.',
				);
		}
		if (
			input.action === 'comment' &&
			!(await this.validateComment(p, workflowId, input.nodeId, input.body))
		)
			throw new LiveCanvasCrdtError(403, 'CANVAS_COMMENT_DENIED', 'Comment content denied.');
		const request = JSON.parse(
			canonicalNrj8nJson({ id, clientId: p.clientId, ...input }),
		) as Nrj8nJson;
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f77.update',
				idempotencyKey,
				request,
			},
			async (db) => {
				const row = await find(db, p, id, true);
				if (!row || row.status !== 'active')
					throw new LiveCanvasCrdtError(409, 'CANVAS_ARCHIVED', 'Canvas review session archived.');
				let leaseToken: string | null = null,
					commentId: string | null = null;
				let status: SessionRow['status'] = 'active';
				if (input.action === 'acquire') {
					leaseToken = randomUUID();
					const acquired = await db.query(
						`INSERT INTO ${locks(db)} AS existing_lock(tenant_id,session_id,node_id,actor_id,client_id,lease_token,expires_at)
				 VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()+interval '30 seconds')
				 ON CONFLICT(tenant_id,session_id,node_id) DO UPDATE SET actor_id=EXCLUDED.actor_id,client_id=EXCLUDED.client_id,
				 lease_token=EXCLUDED.lease_token,expires_at=EXCLUDED.expires_at WHERE existing_lock.expires_at<=clock_timestamp() RETURNING node_id`,
						[p.tenantId, id, input.nodeId, p.actorId, p.clientId, leaseToken],
					);
					if (acquired.rowCount !== 1)
						throw new LiveCanvasCrdtError(
							409,
							'CANVAS_NODE_LOCKED',
							'Node already has an active edit lease.',
						);
				} else if (input.action === 'renew' || input.action === 'release') {
					const criteria =
						'tenant_id=$1 AND session_id=$2 AND node_id=$3 AND actor_id=$4 AND client_id=$5 AND lease_token=$6 AND expires_at>clock_timestamp()';
					const changed = await db.query(
						input.action === 'renew'
							? `UPDATE ${locks(db)} SET expires_at=clock_timestamp()+interval '30 seconds' WHERE ${criteria} RETURNING node_id`
							: `DELETE FROM ${locks(db)} WHERE ${criteria} RETURNING node_id`,
						[p.tenantId, id, input.nodeId, p.actorId, p.clientId, input.leaseToken],
					);
					if (changed.rowCount !== 1)
						throw new LiveCanvasCrdtError(
							409,
							'CANVAS_LEASE_CHANGED',
							'Node lease changed or expired.',
						);
					leaseToken = input.action === 'renew' ? input.leaseToken : null;
				} else if (input.action === 'comment') {
					const existing = await db.query(
						`SELECT id FROM ${comments(db)} WHERE tenant_id=$1 AND session_id=$2 LIMIT 1000`,
						[p.tenantId, id],
					);
					if (existing.rowCount >= 1000)
						throw new LiveCanvasCrdtError(
							409,
							'CANVAS_COMMENT_LIMIT',
							'Review comment limit reached.',
						);
					commentId = randomUUID();
					let rootId = commentId;
					if (input.parentId) {
						const parent = await db.query<CommentRow>(
							`SELECT * FROM ${comments(db)} WHERE tenant_id=$1 AND session_id=$2 AND id=$3`,
							[p.tenantId, id, input.parentId],
						);
						if (!parent.rows[0])
							throw new LiveCanvasCrdtError(
								404,
								'CANVAS_PARENT_MISSING',
								'Comment parent unavailable.',
							);
						const threadRoot = await db.query<CommentRow>(
							`SELECT * FROM ${comments(db)} WHERE tenant_id=$1 AND session_id=$2 AND id=$3`,
							[p.tenantId, id, parent.rows[0].root_id],
						);
						const verified = resolveThreadParent(
							input.nodeId,
							asComment(parent.rows[0]),
							threadRoot.rows[0] ? asComment(threadRoot.rows[0]) : null,
						);
						if (!verified) throw new Error('Review thread root missing.');
						rootId = verified;
					}
					await db.query(
						`INSERT INTO ${comments(db)}(tenant_id,session_id,id,node_id,root_id,parent_id,author_id,body)
				 VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
						[
							p.tenantId,
							id,
							commentId,
							input.nodeId,
							rootId,
							input.parentId,
							p.actorId,
							input.body,
						],
					);
				} else if (input.action === 'resolve') {
					const root = await db.query<CommentRow>(
						`SELECT * FROM ${comments(db)} WHERE tenant_id=$1 AND session_id=$2 AND id=$3 AND root_id=id AND parent_id IS NULL`,
						[p.tenantId, id, input.rootId],
					);
					if (!root.rows[0] || root.rows[0].node_id !== nodeId)
						throw new LiveCanvasCrdtError(404, 'CANVAS_ROOT_MISSING', 'Review thread unavailable.');
					const resolved = await db.query(
						`UPDATE ${comments(db)} SET resolved_at=clock_timestamp(),resolved_by=$4
				 WHERE tenant_id=$1 AND session_id=$2 AND id=$3 AND root_id=id AND resolved_at IS NULL RETURNING id`,
						[p.tenantId, id, input.rootId, p.actorId],
					);
					if (resolved.rowCount !== 1)
						throw new LiveCanvasCrdtError(
							409,
							'CANVAS_THREAD_RESOLVED',
							'Review thread already resolved.',
						);
					commentId = input.rootId;
				} else if (input.action === 'archive') {
					if (row.version !== input.version)
						throw new LiveCanvasCrdtError(
							409,
							'VERSION_CONFLICT',
							'Canvas review version changed.',
						);
					status = 'archived';
					await db.query(`DELETE FROM ${locks(db)} WHERE tenant_id=$1 AND session_id=$2`, [
						p.tenantId,
						id,
					]);
				} else throw new Error('Unknown canvas action.');
				const changed = await db.query<SessionRow>(
					`UPDATE ${sessions(db)} SET status=$3,version=version+1,updated_at=clock_timestamp()
			 WHERE tenant_id=$1 AND id=$2 AND version=$4 RETURNING id,tenant_id,status,version,payload_json`,
					[p.tenantId, id, status, row.version],
				);
				if (!changed.rows[0])
					throw new LiveCanvasCrdtError(409, 'VERSION_CONFLICT', 'Canvas review changed.');
				await record(db, p, changed.rows[0], 'canvas_' + input.action);
				return { id, status, version: changed.rows[0].version, leaseToken, commentId };
			},
		);
	}
	async remove(p: CanvasPrincipal, id: string, idempotencyKey: string, version: number) {
		return await this.update(p, id, idempotencyKey, { action: 'archive', version });
	}
}
export { validateCanvasSnapshot, canUseCanvasLock, resolveThreadParent };
export type { CanvasPrincipal, CanvasSnapshot };
