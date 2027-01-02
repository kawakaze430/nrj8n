import { z } from 'zod';
import { randomUUID, createHash } from 'node:crypto';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	type Nrj8nOutboxEvent,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresTenantRateLimiter,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	fuseAuthorizedRanks,
	computeReciprocalRankFusion,
	type RankedCandidate,
} from './r03-f14-rank-fusion';
export const HYBRID_SEARCH_EVENT_TYPE =
	'com.kestrel.r03.r24_hybrid_lexical_vector_search_adapter.v1' as const;
export const HYBRID_SEARCH_FEATURE_ID = 'R03-F14' as const;
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
export const CreateSearchIndexSchema = z
	.object({ indexName: Ref, documentId: Ref, revision: Ref })
	.strict();
export const UpdateSearchIndexSchema = z.object({ id: Hex }).strict();
export const QueryHybridSearchSchema = z
	.object({
		indexName: Ref,
		query: z.string().trim().min(1).max(2048),
		limit: z.number().int().min(1).max(50).default(10),
		lexicalWeight: z.number().min(0).max(1).default(0.5),
		vectorWeight: z.number().min(0).max(1).default(0.5),
	})
	.strict()
	.refine((x) => x.lexicalWeight + x.vectorWeight > 0);
export type CreateSearchIndexInput = z.infer<typeof CreateSearchIndexSchema>;
export type UpdateSearchIndexInput = z.infer<typeof UpdateSearchIndexSchema>;
export type HybridSearchPrincipal = { tenantId: string; actorId: string };
type Action = 'index' | 'sync' | 'query' | 'read';
export type SearchDocument = {
	tenantId: string;
	indexName: string;
	documentId: string;
	revision: string;
	contentRef: string;
	contentDigest: string;
	aclDigest: string;
};
export type IndexScope = {
	tenantId: string;
	indexName: string;
	indexRevision: string;
	aclGeneration: string;
	indexRef: string;
};
export type RankedResponse =
	| {
			state: 'ranked';
			scope: IndexScope;
			requestId: string;
			channel: 'lexical' | 'vector';
			candidates: RankedCandidate[];
	  }
	| { state: 'unavailable' };
export type AuthorizedDoc = RankedCandidate & {
	tenantId: string;
	indexName: string;
	indexRevision: string;
	aclGeneration: string;
	contentRef: string;
	allowed: boolean;
};
export type SyncReceipt = {
	tenantId: string;
	indexName: string;
	documentId: string;
	revision: string;
	contentDigest: string;
	aclDigest: string;
	operationId: string;
	receiptId: string;
	lexicalIndexed: boolean;
	vectorIndexed: boolean;
};
export type HybridSearchPayload = SearchDocument;
export type HybridSearchAuthority = {
	authorize(p: HybridSearchPrincipal, indexName: string, action: Action): Promise<boolean>;
	/** F52 canonical, ACL-tagged committed CDC document; never index caller text. */
	resolveDocument(
		p: HybridSearchPrincipal,
		input: CreateSearchIndexInput,
	): Promise<SearchDocument | null>;
	/** R24 index adapter must deduplicate stable operationId and return actual receipt. */
	syncIndex(
		p: HybridSearchPrincipal,
		document: SearchDocument,
		operationId: string,
	): Promise<SyncReceipt | null>;
	resolveIndex(p: HybridSearchPrincipal, indexName: string): Promise<IndexScope | null>;
	lexical(
		p: HybridSearchPrincipal,
		scope: IndexScope,
		requestId: string,
		query: string,
		limit: number,
	): Promise<RankedResponse>;
	vector(
		p: HybridSearchPrincipal,
		scope: IndexScope,
		requestId: string,
		query: string,
		limit: number,
	): Promise<RankedResponse>;
	/** Current R22 document ACL and authorized content reference, not cached
	 * provider labels or snippets. Denied candidates are omitted from ranking. */
	filterAuthorized(
		p: HybridSearchPrincipal,
		scope: IndexScope,
		candidates: RankedCandidate[],
	): Promise<AuthorizedDoc[]>;
};
type Row = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	index_name: string;
	document_id: string;
	revision: string;
	document_json: SearchDocument;
	document_digest: string;
	status: 'pending' | 'indexed' | 'degraded_lexical';
	version: number;
	receipt_json: SyncReceipt | null;
};
export class HybridSearchError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'HybridSearchError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new HybridSearchError(status, code, message);
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_hybrid_search_index_f14');
const scope = (p: HybridSearchPrincipal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
async function access(
	a: HybridSearchAuthority,
	p: HybridSearchPrincipal,
	indexName: string,
	action: Action,
) {
	scope(p);
	if (!(await a.authorize(p, indexName, action)))
		throw fail('SEARCH_FORBIDDEN', 'Search index access denied.', 403);
}
async function read(db: SqlQueryExecutor, p: HybridSearchPrincipal, id: string, lock = false) {
	const result = await db.query<Row>(
		`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	const row = result.rows[0] ?? null;
	if (row) {
		if (
			row.document_digest !== hash(row.document_json) ||
			row.id !==
				hash(['f14-document', row.tenant_id, row.index_name, row.document_id, row.revision]) ||
			!checkedDocument(
				p,
				{ indexName: row.index_name, documentId: row.document_id, revision: row.revision },
				row.document_json,
			) ||
			(row.status === 'pending' && row.receipt_json !== null) ||
			(row.status !== 'pending' &&
				(!verifiedIndex(row, row.receipt_json) ||
					row.receipt_json.vectorIndexed !== (row.status === 'indexed')))
		)
			throw fail('SEARCH_DOCUMENT_INTEGRITY_FAILED', 'Committed search evidence is inconsistent.');
	}
	return row;
}
async function assertLease(
	db: SqlQueryExecutor,
	p: HybridSearchPrincipal,
	event: Nrj8nOutboxEvent | undefined,
	id: string,
) {
	if (!event) return;
	const result = await db.query(
		`SELECT id FROM ${qualifyNrj8nTable(db, 'nrj8n_mutation_outbox')}
		WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic='nrj8n.search.sync' AND event_key=$4
		AND payload_json->>'id'=$4 AND delivered_at IS NULL AND lease_until>clock_timestamp() FOR UPDATE`,
		[p.tenantId, event.id, event.leaseId, id],
	);
	if (result.rowCount !== 1) throw fail('SEARCH_LEASE_LOST', 'Worker lease expired.');
}
async function audit(db: SqlQueryExecutor, p: HybridSearchPrincipal, id: string, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: HYBRID_SEARCH_FEATURE_ID,
		entityId: id,
		action,
		latencyMs: 0,
	});
}
function dto(r: Row) {
	return {
		id: r.id,
		indexName: r.index_name,
		documentId: r.document_id,
		revision: r.revision,
		status: r.status,
		version: r.version,
		receiptId: r.receipt_json?.receiptId ?? null,
		degradedFallbackUsed: r.status === 'degraded_lexical',
	};
}
function checkedDocument(
	p: HybridSearchPrincipal,
	input: CreateSearchIndexInput,
	d: SearchDocument | null,
): d is SearchDocument {
	return (
		!!d &&
		d.tenantId === p.tenantId &&
		d.indexName === input.indexName &&
		d.documentId === input.documentId &&
		d.revision === input.revision &&
		Ref.safeParse(d.contentRef).success &&
		Hex.safeParse(d.contentDigest).success &&
		Hex.safeParse(d.aclDigest).success
	);
}
function verifiedIndex(r: Row, receipt: SyncReceipt | null): receipt is SyncReceipt {
	return (
		!!receipt &&
		Object.is(receipt.lexicalIndexed, true) &&
		typeof receipt.vectorIndexed === 'boolean' &&
		receipt.tenantId === r.tenant_id &&
		receipt.indexName === r.index_name &&
		receipt.documentId === r.document_id &&
		receipt.revision === r.revision &&
		receipt.contentDigest === r.document_json.contentDigest &&
		receipt.aclDigest === r.document_json.aclDigest &&
		receipt.operationId === hash(['f14-sync', r.id]) &&
		Ref.safeParse(receipt.receiptId).success
	);
}
function validScope(
	p: HybridSearchPrincipal,
	indexName: string,
	s: IndexScope | null,
): s is IndexScope {
	return (
		!!s &&
		s.tenantId === p.tenantId &&
		s.indexName === indexName &&
		[s.indexRevision, s.aclGeneration, s.indexRef].every((v) => Ref.safeParse(v).success)
	);
}
function checkRanked(s: IndexScope, id: string, channel: 'lexical' | 'vector', r: RankedResponse) {
	if (r.state === 'unavailable') return null;
	if (
		r.state !== 'ranked' ||
		r.requestId !== id ||
		r.channel !== channel ||
		r.scope.tenantId !== s.tenantId ||
		r.scope.indexName !== s.indexName ||
		r.scope.indexRevision !== s.indexRevision ||
		r.scope.aclGeneration !== s.aclGeneration ||
		r.scope.indexRef !== s.indexRef ||
		!Array.isArray(r.candidates) ||
		r.candidates.length > 200
	)
		throw fail('SEARCH_RESULT_SCOPE_MISMATCH', 'R24 search response scope or request changed.');
	return r.candidates.map((c) => ({
		documentId: Ref.parse(c.documentId),
		revision: Ref.parse(c.revision),
	}));
}
const candidateKey = (c: RankedCandidate) => JSON.stringify([c.documentId, c.revision]);
function authorizedDocs(s: IndexScope, candidates: RankedCandidate[], docs: AuthorizedDoc[]) {
	if (!Array.isArray(docs) || docs.length > candidates.length || docs.length > 400)
		throw fail('SEARCH_ACL_SCOPE_MISMATCH', 'Invalid authorized document result.');
	const ids = new Set(candidates.map(candidateKey)),
		result = new Map<string, AuthorizedDoc>(),
		documentIds = new Set<string>();
	for (const doc of docs) {
		const id = candidateKey(doc);
		if (
			!ids.has(id) ||
			doc.tenantId !== s.tenantId ||
			doc.indexName !== s.indexName ||
			doc.indexRevision !== s.indexRevision ||
			doc.aclGeneration !== s.aclGeneration ||
			result.has(id) ||
			documentIds.has(doc.documentId) ||
			!Ref.safeParse(doc.contentRef).success ||
			!Object.is(doc.allowed, true)
		)
			throw fail('SEARCH_ACL_SCOPE_MISMATCH', 'SearchDocument ACL scope or identity changed.');
		result.set(id, doc);
		documentIds.add(doc.documentId);
	}
	return result;
}
export class HybridSearchService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: HybridSearchAuthority,
	) {}
	async create(p: HybridSearchPrincipal, key: string, raw: CreateSearchIndexInput) {
		const input = CreateSearchIndexSchema.parse(raw);
		await access(this.authority, p, input.indexName, 'index');
		const source = await this.authority.resolveDocument(p, input);
		if (!checkedDocument(p, input, source))
			throw fail('SEARCH_DOCUMENT_UNVERIFIED', 'Committed source document not found.', 403);
		const document = {
				tenantId: p.tenantId,
				...input,
				contentRef: source.contentRef,
				contentDigest: source.contentDigest,
				aclDigest: source.aclDigest,
			},
			digest = hash(document),
			id = hash(['f14-document', p.tenantId, input.indexName, input.documentId, input.revision]);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f14.index',
				idempotencyKey: key,
				request: { ...input, documentDigest: digest },
			},
			async (db) => {
				await access(this.authority, p, input.indexName, 'index');
				const ins = await db.query(
					`INSERT INTO ${table(db)}(id,tenant_id,index_name,document_id,revision,document_json,document_digest,status) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,'pending') ON CONFLICT(id) DO NOTHING RETURNING id`,
					[
						id,
						p.tenantId,
						input.indexName,
						input.documentId,
						input.revision,
						JSON.stringify(document),
						digest,
					],
				);
				const saved = await read(db, p, id, true);
				if (!saved || saved.document_digest !== digest)
					throw fail('SEARCH_DOCUMENT_CONFLICT', 'SearchDocument revision changed.');
				if (ins.rowCount === 1) {
					await audit(db, p, id, 'document_index_registered');
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: id,
						topic: 'nrj8n.search.sync',
						payload: { id },
					});
				}
				return { id };
			},
		);
		return dto(await this.required(p, id, 'read'));
	}
	async getById(p: HybridSearchPrincipal, id: string) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) return null;
		await access(this.authority, p, row.index_name, 'read');
		if (!(await this.canReadDocument(p, row))) return null;
		return dto(row);
	}
	private async canReadDocument(p: HybridSearchPrincipal, row: Row) {
		const index = await this.authority.resolveIndex(p, row.index_name);
		if (!validScope(p, row.index_name, index))
			throw fail('SEARCH_INDEX_UNVERIFIED', 'R24 index scope unavailable.', 503);
		const candidate = { documentId: row.document_id, revision: row.revision };
		const allowed = authorizedDocs(
			index,
			[candidate],
			await this.authority.filterAuthorized(p, index, [candidate]),
		);
		await access(this.authority, p, row.index_name, 'read');
		const current = await this.authority.resolveIndex(p, row.index_name);
		if (!validScope(p, row.index_name, current) || hash(current) !== hash(index))
			throw fail('SEARCH_ACL_CHANGED', 'Index permission generation changed.');
		return allowed.has(candidateKey(candidate));
	}
	async list(p: HybridSearchPrincipal, indexName: string, limit = 25, offset = 0) {
		Ref.parse(indexName);
		scope(p);
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(offset) ||
			offset < 0 ||
			offset > 1000000
		)
			throw fail('INVALID_PAGE', 'Invalid search index page.', 400);
		await access(this.authority, p, indexName, 'read');
		const ids = await this.db.query<{ id: string }>(
			`SELECT id FROM ${table(this.db)} WHERE tenant_id=$1 AND index_name=$2
			ORDER BY created_at DESC,id DESC LIMIT $3 OFFSET $4`,
			[p.tenantId, indexName, limit, offset],
		);
		const result: Array<ReturnType<typeof dto>> = [];
		for (const { id } of ids.rows) {
			const row = await read(this.db, p, id);
			if (
				row &&
				(await this.authority.authorize(p, indexName, 'read')) &&
				(await this.canReadDocument(p, row))
			)
				result.push(dto(row));
		}
		return result;
	}
	async update(p: HybridSearchPrincipal, raw: UpdateSearchIndexInput, lease?: Nrj8nOutboxEvent) {
		const { id } = UpdateSearchIndexSchema.parse(raw),
			row = await this.required(p, id, 'sync');
		if (row.status === 'indexed') return dto(row);
		await assertLease(this.db, p, lease, id);
		const source = await this.authority.resolveDocument(p, {
			indexName: row.index_name,
			documentId: row.document_id,
			revision: row.revision,
		});
		if (
			!checkedDocument(
				p,
				{ indexName: row.index_name, documentId: row.document_id, revision: row.revision },
				source,
			) ||
			source.contentRef !== row.document_json.contentRef ||
			source.contentDigest !== row.document_json.contentDigest ||
			source.aclDigest !== row.document_json.aclDigest
		)
			throw fail('SEARCH_DOCUMENT_CHANGED', 'Source or ACL revision changed.');
		await access(this.authority, p, row.index_name, 'sync');
		await assertLease(this.db, p, lease, id);
		const received = await this.authority.syncIndex(p, row.document_json, hash(['f14-sync', id]));
		if (!verifiedIndex(row, received))
			throw fail('SEARCH_PROVIDER_PENDING', 'Real lexical index acknowledgement missing.', 503);
		const receipt: SyncReceipt = {
			tenantId: received.tenantId,
			indexName: received.indexName,
			documentId: received.documentId,
			revision: received.revision,
			contentDigest: received.contentDigest,
			aclDigest: received.aclDigest,
			operationId: received.operationId,
			receiptId: received.receiptId,
			lexicalIndexed: true,
			vectorIndexed: received.vectorIndexed,
		};
		const status = receipt.vectorIndexed ? 'indexed' : 'degraded_lexical';
		const currentSource = await this.authority.resolveDocument(p, {
			indexName: row.index_name,
			documentId: row.document_id,
			revision: row.revision,
		});
		if (
			!checkedDocument(
				p,
				{ indexName: row.index_name, documentId: row.document_id, revision: row.revision },
				currentSource,
			) ||
			currentSource.contentRef !== row.document_json.contentRef ||
			currentSource.contentDigest !== row.document_json.contentDigest ||
			currentSource.aclDigest !== row.document_json.aclDigest
		)
			throw fail('SEARCH_DOCUMENT_CHANGED', 'Source or ACL revision changed during indexing.');
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f14.sync',
				idempotencyKey: hash([id, receipt.receiptId]),
				request: { id, receiptDigest: hash(receipt) },
			},
			async (db) => {
				await assertLease(db, p, lease, id);
				await access(this.authority, p, row.index_name, 'sync');
				const current = await read(db, p, id, true);
				if (!current) throw Error('Index record missing.');
				if (current.status === 'indexed') {
					if (!current.receipt_json || hash(current.receipt_json) !== hash(receipt))
						throw fail('SEARCH_RECEIPT_CONFLICT', 'Index receipt changed.');
					return { id };
				}
				if (current.receipt_json?.receiptId === receipt.receiptId) {
					if (hash(current.receipt_json) !== hash(receipt))
						throw fail('SEARCH_RECEIPT_CONFLICT', 'Receipt changed.');
					return { id };
				}
				await db.query(
					`UPDATE ${table(db)} SET status=$3,receipt_json=$4::jsonb,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, status, JSON.stringify(receipt)],
				);
				await audit(db, p, id, 'document_index_' + status);
				return { id };
			},
		);
		return dto(await this.required(p, id, 'read'));
	}
	async query(p: HybridSearchPrincipal, raw: z.input<typeof QueryHybridSearchSchema>) {
		const start = performance.now(),
			input = QueryHybridSearchSchema.parse(raw);
		await access(this.authority, p, input.indexName, 'query');
		const admitted = await new PostgresTenantRateLimiter(this.db, {
			capacity: 120,
			refillPerSecond: 20,
		}).consume(p.tenantId, 'f14:query');
		if (!admitted.allowed) throw fail('SEARCH_RATE_LIMIT', 'Search quota exhausted.', 429);
		const index = await this.authority.resolveIndex(p, input.indexName);
		if (!validScope(p, input.indexName, index))
			throw fail('SEARCH_INDEX_UNVERIFIED', 'R24 index scope unavailable.', 503);
		const requestId = randomUUID(),
			candidateLimit = Math.min(200, input.limit * 4);
		const [lr, vr] = await Promise.all([
			this.authority.lexical(p, index, requestId, input.query, candidateLimit),
			this.authority.vector(p, index, requestId, input.query, candidateLimit),
		]);
		const lexical = checkRanked(index, requestId, 'lexical', lr),
			vector = checkRanked(index, requestId, 'vector', vr);
		if (!lexical && !vector)
			throw fail('SEARCH_PROVIDER_UNAVAILABLE', 'Lexical and vector search unavailable.', 503);
		const candidates = [
			...new Map([...(lexical ?? []), ...(vector ?? [])].map((c) => [candidateKey(c), c])).values(),
		];
		const docs = authorizedDocs(
			index,
			candidates,
			await this.authority.filterAuthorized(p, index, candidates),
		);
		// ACL generation must still match after authorization; never return a
		// stale scope if index ACLs changed during the provider round trip.
		const current = await this.authority.resolveIndex(p, input.indexName);
		if (!validScope(p, input.indexName, current) || hash(current) !== hash(index))
			throw fail('SEARCH_ACL_CHANGED', 'Index permission generation changed.');
		const mode = lexical && vector ? 'hybrid' : lexical ? 'lexical_only' : 'vector_only';
		const weightL = mode === 'lexical_only' ? 1 : input.lexicalWeight,
			weightV = mode === 'vector_only' ? 1 : input.vectorWeight;
		const fused = fuseAuthorizedRanks(
			lexical ?? [],
			vector ?? [],
			[...docs.values()],
			input.limit,
			weightL,
			weightV,
		);
		const result = fused.map((c) => ({ ...c, contentRef: docs.get(candidateKey(c))?.contentRef }));
		const elapsedMs = Math.max(0, Math.round(performance.now() - start));
		await new PostgresUsageLedgerRepository(this.db).append({
			...p,
			featureId: HYBRID_SEARCH_FEATURE_ID,
			entityId: input.indexName,
			action: 'query_' + mode,
			latencyMs: elapsedMs,
		});
		await access(this.authority, p, input.indexName, 'query');
		const afterAudit = await this.authority.resolveIndex(p, input.indexName);
		if (!validScope(p, input.indexName, afterAudit) || hash(afterAudit) !== hash(index))
			throw fail('SEARCH_ACL_CHANGED', 'Index permission generation changed before release.');
		return {
			mode,
			degradedFallbackUsed: mode !== 'hybrid',
			results: result,
			elapsedMs: Math.max(elapsedMs, Math.round(performance.now() - start)),
		};
	}
	async dispatch(p: HybridSearchPrincipal) {
		scope(p);
		const box = new PostgresNrj8nOutbox(this.db),
			[event] = await box.claim(p.tenantId, 1, 90, 'nrj8n.search.sync');
		if (!event) return null;
		try {
			const { id } = z.object({ id: Hex }).strict().parse(event.payload),
				result = await this.update(p, { id }, event);
			if (result.status === 'indexed') {
				if (!(await box.complete(p.tenantId, event.id, event.leaseId)))
					throw fail('SEARCH_LEASE_LOST', 'Worker lease expired.');
			} else await box.retry(p.tenantId, event.id, event.leaseId, 5);
			return result;
		} catch (error) {
			await box.retry(p.tenantId, event.id, event.leaseId, 5);
			throw error;
		}
	}
	private async required(p: HybridSearchPrincipal, id: string, action: Action) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) throw fail('SEARCH_NOT_FOUND', 'Index record missing.', 404);
		await access(this.authority, p, row.index_name, action);
		return row;
	}
}
export { computeReciprocalRankFusion };
