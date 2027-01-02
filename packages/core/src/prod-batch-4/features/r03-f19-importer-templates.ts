import { createHash, createHmac, randomUUID } from 'node:crypto';
import { z } from 'zod';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	convertWorkflowExport,
	buildDisabledWorkflow,
	validateDagAcyclicKahn,
	type ImportPreview,
	type ImportPlatform,
} from './r03-f19-workflow-import';
export const IMPORTER_TEMPLATE_EVENT_TYPE =
	'com.kestrel.r03.zero_friction_importer_interactive_templates.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid();
export const CreateImporterTemplateSchema = z
	.object({
		workspaceId: Ref,
		templateName: z.string().trim().min(2).max(128),
		sourcePlatform: z.enum(['n8n', 'make', 'zapier', 'custom']),
		document: z.unknown(),
	})
	.strict();
export const UpdateImporterTemplateSchema = z
	.object({ version: z.number().int().positive(), action: z.enum(['instantiate', 'archive']) })
	.strict();
type Principal = { tenantId: string; actorId: string };
type Draft = ReturnType<typeof buildDisabledWorkflow>;
type Row = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	template_name: string;
	source_platform: ImportPlatform;
	preview_json: ImportPreview;
	preview_digest: string;
	status: 'preview' | 'instantiated' | 'archived';
	version: number;
	workflow_id: string | null;
};
export interface ImporterAuthority {
	authorize(
		p: Principal,
		workspaceId: string,
		action: 'import' | 'read' | 'instantiate' | 'archive',
	): Promise<boolean>;
	/** Native allowed-node registry, exact versions authorized for workspace. */
	resolveNodeVersions(
		p: Principal,
		workspaceId: string,
		types: readonly string[],
	): Promise<Record<string, number>>;
	/** DB-only native project/WorkflowRepository adapter, same transaction.
	 * Import remains disabled; never execute or auto-link source credentials. */
	createDisabledDraft(
		db: SqlQueryExecutor,
		p: Principal,
		workspaceId: string,
		draft: Draft,
		draftDigest: string,
	): Promise<{ workflowId: string; active: false; draftDigest: string }>;
}
export class ImporterTemplateError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'ImporterTemplateError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new ImporterTemplateError(status, code, message);
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_import_previews_f19');
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const r = (
		await db.query<Row>(
			`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!r) throw fail('IMPORT_NOT_FOUND', 'Import preview unavailable.', 404);
	return r;
}
function dto(r: Row) {
	return {
		id: r.id,
		workspaceId: r.workspace_id,
		name: r.template_name,
		sourcePlatform: r.source_platform,
		preview: {
			nodes: r.preview_json.nodes.map((n) => ({ ...n })),
			edges: r.preview_json.edges.map((e) => ({ ...e })),
			topologicalOrder: [...r.preview_json.topologicalOrder],
			unmappedCount: r.preview_json.unmappedCount,
		},
		previewDigest: r.preview_digest,
		status: r.status,
		version: r.version,
		workflowId: r.workflow_id,
	};
}
export class ImporterTemplateService {
	private readonly requestKey: Buffer;
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: ImporterAuthority,
		key: Buffer,
	) {
		if (!Buffer.isBuffer(key) || key.length !== 32)
			throw Error('Persistent import HMAC key required.');
		this.requestKey = Buffer.from(key);
	}
	private async authorize(
		p: Principal,
		w: string,
		a: 'import' | 'read' | 'instantiate' | 'archive',
	) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, w, a), true))
			throw fail('IMPORT_ACCESS_DENIED', 'Import workspace access denied.', 403);
	}
	async create(p: Principal, key: string, raw: unknown) {
		const started = Date.now();
		const i = CreateImporterTemplateSchema.parse(raw);
		await this.authorize(p, i.workspaceId, 'import');
		let json: string;
		try {
			json = canonicalNrj8nJson(i.document);
		} catch {
			throw fail('IMPORT_DOCUMENT_INVALID', 'Invalid finite JSON import document.', 400);
		}
		if (Buffer.byteLength(json, 'utf8') > 1048576)
			throw fail('IMPORT_TOO_LARGE', 'Import file exceeds 1 MiB.', 400);
		const inputDigest = createHmac('sha256', this.requestKey)
			.update(canonicalNrj8nJson([p.tenantId, p.actorId, i.workspaceId, i.sourcePlatform]))
			.update(json)
			.digest('hex');
		let preview: ImportPreview;
		try {
			preview = convertWorkflowExport(i.sourcePlatform, JSON.parse(json));
		} catch {
			throw fail('IMPORT_DOCUMENT_INVALID', 'Unsupported or invalid workflow topology.', 400);
		}
		const digest = hash(preview);
		const result = await this.coordinator.execute(
			{
				...p,
				operation: 'f19.preview',
				idempotencyKey: key,
				request: {
					workspaceId: i.workspaceId,
					templateName: i.templateName,
					sourcePlatform: i.sourcePlatform,
					inputDigest,
					previewDigest: digest,
				},
			},
			async (db) => {
				await this.authorize(p, i.workspaceId, 'import');
				const id = randomUUID();
				const inserted = await db.query<Row>(
					`INSERT INTO ${table(db)}(id,tenant_id,workspace_id,template_name,source_platform,preview_json,preview_digest,status)
			 VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,'preview') RETURNING *`,
					[
						id,
						p.tenantId,
						i.workspaceId,
						i.templateName,
						i.sourcePlatform,
						canonicalNrj8nJson(preview),
						digest,
					],
				);
				const r = inserted.rows[0];
				if (!r) throw Error('Preview insert failed.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F19',
					entityId: id,
					action: 'preview',
					latencyMs: Math.max(0, Date.now() - started),
				});
				return dto(r);
			},
		);
		await this.authorize(p, i.workspaceId, 'import');
		return result;
	}
	async getById(p: Principal, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.authorize(p, r.workspace_id, 'read');
		if (hash(r.preview_json) !== r.preview_digest)
			throw fail('IMPORT_PREVIEW_CORRUPT', 'Preview digest mismatch.', 503);
		return dto(r);
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		const started = Date.now();
		Id.parse(id);
		const i = UpdateImporterTemplateSchema.parse(raw),
			r = await read(this.db, p, id);
		await this.authorize(p, r.workspace_id, i.action);

		const result = await this.coordinator.execute(
			{
				...p,
				operation: 'f19.resolve',
				idempotencyKey: key,
				request: { id, ...i, previewDigest: r.preview_digest },
			},
			async (db) => {
				const current = await read(db, p, id, true);
				await this.authorize(p, current.workspace_id, i.action);
				if (
					current.status === 'archived' ||
					current.version !== i.version ||
					hash(current.preview_json) !== current.preview_digest ||
					current.preview_digest !== r.preview_digest
				)
					throw fail('IMPORT_VERSION_CONFLICT', 'Preview state changed.');
				let workflowId = current.workflow_id;
				if (i.action === 'instantiate') {
					if (current.status !== 'preview')
						throw fail('IMPORT_ALREADY_INSTANTIATED', 'Preview already instantiated.');
					if (current.preview_json.unmappedCount)
						throw fail('IMPORT_UNMAPPED', 'Resolve unsupported steps before native import.');
					const types = [
						...new Set(
							current.preview_json.nodes.map((n) => n.targetType).filter((t): t is string => !!t),
						),
					];
					const versions = await this.authority.resolveNodeVersions(p, current.workspace_id, types);
					const draft = buildDisabledWorkflow(
							current.preview_json,
							current.template_name,
							versions,
						),
						draftDigest = hash(draft);
					const receipt = await this.authority.createDisabledDraft(
						db,
						p,
						current.workspace_id,
						draft,
						draftDigest,
					);
					if (
						!Ref.safeParse(receipt.workflowId).success ||
						!Object.is(receipt.active, false) ||
						receipt.draftDigest !== draftDigest
					)
						throw fail('IMPORT_DRAFT_MISMATCH', 'Native disabled workflow receipt invalid.');
					workflowId = receipt.workflowId;
				}
				const status = i.action === 'instantiate' ? 'instantiated' : 'archived';
				const updated = await db.query<Row>(
					`UPDATE ${table(db)} SET status=$3,version=version+1,workflow_id=$4 WHERE tenant_id=$1 AND id=$2 RETURNING *`,
					[p.tenantId, id, status, workflowId],
				);
				const saved = updated.rows[0];
				if (!saved) throw Error('Preview update failed.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F19',
					entityId: id,
					action: i.action,
					latencyMs: Math.max(0, Date.now() - started),
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f19:' + id + ':' + saved.version,
					topic: IMPORTER_TEMPLATE_EVENT_TYPE,
					payload: { id, status, workflowId, previewDigest: saved.preview_digest },
				});
				return dto(saved);
			},
		);
		await this.authorize(p, r.workspace_id, i.action);
		return result;
	}
	async list(p: Principal, w: string, limit = 50, offset = 0) {
		await this.authorize(p, w, 'read');
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(offset) ||
			offset < 0 ||
			offset > 1000000
		)
			throw fail('IMPORT_PAGE_INVALID', 'Invalid preview page.', 400);
		const rows = (
			await this.db.query<Row>(
				`SELECT * FROM ${table(this.db)} WHERE tenant_id=$1 AND workspace_id=$2 ORDER BY id LIMIT $3 OFFSET $4`,
				[p.tenantId, w, limit, offset],
			)
		).rows;
		await this.authorize(p, w, 'read');
		for (const r of rows)
			if (hash(r.preview_json) !== r.preview_digest)
				throw fail('IMPORT_PREVIEW_CORRUPT', 'Preview digest mismatch.', 503);
		return rows.map(dto);
	}
}
export { validateDagAcyclicKahn };
