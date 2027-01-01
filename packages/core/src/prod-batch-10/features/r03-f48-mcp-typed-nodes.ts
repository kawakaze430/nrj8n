import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { mcpContractDigest } from '../../prod-batch-3/features/r03-f12-strict-schema';
import {
	compileTypedMcpCatalog,
	validateTypedMcpEndpoint,
	validateTypedMcpInput,
	validateTypedMcpOutput,
	type TypedMcpDescriptor,
} from './r03-f48-typed-catalog';

export const MCP_TYPED_NODES_EVENT_TYPE =
	'com.kestrel.r03.first_class_typed_mcp_server_client_nodes.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Scope = z.string().regex(/^[A-Za-z0-9_.:/-]{1,128}$/);
const Tool = z
	.object({
		name: z.string().regex(/^[A-Za-z0-9_.-]{1,128}$/),
		inputSchema: z.unknown(),
		outputSchema: z.unknown().optional(),
		requiredScopes: z.array(Scope).max(32),
	})
	.strict();
const NativeCatalog = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		sourceRef: Ref,
		sourceRevision: Ref,
		direction: z.enum(['client', 'export']),
		transport: z.enum(['stdio', 'sse', 'streamable-http', 'native-workflow']),
		endpointUrl: z.string().max(2048).optional(),
		nativeProcessRef: Ref.optional(),
		approvedScopes: z.array(Scope).min(1).max(64),
		tools: z.array(Tool).min(1).max(200),
	})
	.strict();
export const CreateMcpTypedNodeSchema = z.discriminatedUnion('direction', [
	z.object({ direction: z.literal('client'), workspaceId: Ref, connectionRef: Ref }).strict(),
	z
		.object({
			direction: z.literal('export'),
			workspaceId: Ref,
			workflowId: Ref,
			workflowRevision: Ref,
		})
		.strict(),
]);
export const UpdateMcpTypedNodeSchema = z
	.object({ version: z.number().int().positive(), action: z.enum(['mount', 'pause', 'archive']) })
	.strict();
export const InvokeMcpTypedNodeSchema = z
	.object({ toolName: Ref, contractDigest: Hex, arguments: z.unknown() })
	.strict();
export type CreateMcpTypedNodeInput = z.infer<typeof CreateMcpTypedNodeSchema>;
export type UpdateMcpTypedNodeInput = z.infer<typeof UpdateMcpTypedNodeSchema>;
export type VerifiedMcpCatalog = z.infer<typeof NativeCatalog>;
type Principal = { tenantId: string; actorId: string };
type Action = 'discover' | 'read' | 'mount' | 'pause' | 'archive' | 'invoke';
type Artifacts = ReturnType<typeof compileTypedMcpCatalog>;
type Row = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	source_ref: string;
	source_revision: string;
	direction: 'client' | 'export';
	transport: VerifiedMcpCatalog['transport'];
	catalog_json: Artifacts;
	catalog_digest: string;
	status: 'compiled' | 'mounted' | 'paused' | 'archived';
	version: number;
	registry_receipt: string | null;
};
type CatalogScope = {
	workspaceId: string;
	sourceRef: string;
	sourceRevision: string;
	direction: 'client' | 'export';
	catalogDigest: string;
};
export interface McpTypedNodeAuthority {
	authorize(p: Principal, workspaceId: string, action: Action): Promise<boolean>;
	/** Native registry/MCP SDK + secure tenant egress and R22 credential scopes.
	 * Opaque registered connection/workflow refs only; never fetch a caller URL
	 * or launch arbitrary stdio commands. For export, read exact authorized
	 * workflow revision and actual input/output contract from canonical owner. */
	discover(p: Principal, input: CreateMcpTypedNodeInput): Promise<VerifiedMcpCatalog | null>;
	/** Canonical F12 DB-only registration/disable adapter, same transaction.
	 * Must enforce live R22 source grant and exact scope/schema, no duplicate
	 * second registry or direct exposure until this registration is durable. */
	register(
		db: SqlQueryExecutor,
		p: Principal,
		scope: CatalogScope,
		descriptors: ReadonlyArray<TypedMcpDescriptor>,
		action: 'mount' | 'pause' | 'archive',
	): Promise<{
		catalogDigest: string;
		registryReceipt: string;
		state: 'mounted' | 'paused' | 'archived';
	}>;
	/** Canonical F12 invocation gate: live R22 OAuth scopes, F03 approval for
	 * mutations and stable idempotency + verified outcome. No unguarded
	 * invocation or direct SDK fallback from this service. */
	invokePinned(
		p: Principal,
		scope: CatalogScope,
		descriptor: TypedMcpDescriptor,
		key: string,
		args: unknown,
	): Promise<{ contractDigest: string; registryReceipt: string; output: Nrj8nJson }>;
}
export class McpTypedNodeError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'McpTypedNodeError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new McpTypedNodeError(status, code, message);
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_typed_mcp_catalogs_f48');
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const r = (
		await db.query<Row>(
			`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!r) throw fail('MCP_TYPED_NOT_FOUND', 'Typed catalog unavailable.', 404);
	return r;
}
function context(r: Row): CatalogScope {
	return {
		workspaceId: r.workspace_id,
		sourceRef: r.source_ref,
		sourceRevision: r.source_revision,
		direction: r.direction,
		catalogDigest: r.catalog_digest,
	};
}
function dto(r: Row) {
	return {
		id: r.id,
		...context(r),
		transport: r.transport,
		status: r.status,
		version: r.version,
		registryReceipt: r.registry_receipt,
		catalog: {
			available: r.catalog_json.available.map((v) => ({ ...v })),
			unavailable: r.catalog_json.unavailable.map((v) => ({ ...v })),
		},
	};
}
export class McpTypedNodeService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: McpTypedNodeAuthority,
	) {}
	private async authorize(p: Principal, w: string, a: Action) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		Ref.parse(w);
		if (!Object.is(await this.authority.authorize(p, w, a), true))
			throw fail('MCP_TYPED_ACCESS_DENIED', 'MCP workspace access denied.', 403);
	}
	async create(p: Principal, key: string, raw: unknown) {
		const i = CreateMcpTypedNodeSchema.parse(raw);
		await this.authorize(p, i.workspaceId, 'discover');
		const started = performance.now();
		const source = NativeCatalog.parse(await this.authority.discover(p, i));
		const expectedRef = i.direction === 'client' ? i.connectionRef : i.workflowId;
		if (
			source.tenantId !== p.tenantId ||
			source.workspaceId !== i.workspaceId ||
			source.direction !== i.direction ||
			source.sourceRef !== expectedRef ||
			(i.direction === 'export' &&
				(source.sourceRevision !== i.workflowRevision || source.transport !== 'native-workflow')) ||
			(i.direction === 'client' && source.transport === 'native-workflow')
		)
			throw fail('MCP_TYPED_SCOPE_MISMATCH', 'Native catalog scope or revision mismatch.', 403);
		if (source.transport === 'sse' || source.transport === 'streamable-http') {
			if (!source.endpointUrl || source.nativeProcessRef)
				throw fail('MCP_TYPED_ENDPOINT', 'Native remote endpoint unavailable.', 403);
			validateTypedMcpEndpoint(source.endpointUrl);
		} else if (source.transport === 'stdio') {
			if (!source.nativeProcessRef || source.endpointUrl)
				throw fail('MCP_TYPED_PROCESS', 'Approved local MCP process reference required.', 403);
		} else if (source.nativeProcessRef || source.endpointUrl)
			throw fail('MCP_TYPED_SCOPE_MISMATCH', 'Workflow export cannot use arbitrary endpoint.', 403);
		const artifacts = compileTypedMcpCatalog(
			source.tools.map((t) => ({
				name: t.name,
				inputSchema: t.inputSchema,
				outputSchema: t.outputSchema,
				requiredScopes: t.requiredScopes,
			})),
			source.approvedScopes,
		);
		if (
			i.direction === 'export' &&
			(artifacts.available.length !== 1 || artifacts.unavailable.length !== 0)
		)
			throw fail(
				'MCP_TYPED_EXPORT_INVALID',
				'Workflow export requires one complete strict tool contract.',
			);
		const catalogDigest = mcpContractDigest({
				tenantId: p.tenantId,
				workspaceId: i.workspaceId,
				sourceRef: expectedRef,
				sourceRevision: source.sourceRevision,
				direction: source.direction,
				transport: source.transport,
				artifacts,
			}),
			discoveryMs = Math.round((performance.now() - started) * 1000) / 1000;
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f48.compile',
				idempotencyKey: key,
				request: { ...i, sourceRevision: source.sourceRevision, catalogDigest },
			},
			async (db) => {
				const id = randomUUID(),
					inserted = await db.query<Row>(
						`INSERT INTO ${table(db)}(id,tenant_id,workspace_id,source_ref,source_revision,direction,transport,catalog_json,catalog_digest,observed_discovery_ms,status)
			 VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,'compiled') RETURNING *`,
						[
							id,
							p.tenantId,
							i.workspaceId,
							expectedRef,
							source.sourceRevision,
							source.direction,
							source.transport,
							canonicalNrj8nJson(artifacts),
							catalogDigest,
							discoveryMs,
						],
					);
				const r = inserted.rows[0];
				if (!r) throw Error('Catalog insert failed.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F48',
					entityId: id,
					action: 'compile',
					latencyMs: 0,
				});
				return { ...dto(r), discoveryMs };
			},
		);
	}
	async getById(p: Principal, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.authorize(p, r.workspace_id, 'read');
		return dto(r);
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const i = UpdateMcpTypedNodeSchema.parse(raw),
			visible = await read(this.db, p, id);
		await this.authorize(p, visible.workspace_id, i.action);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f48.registry',
				idempotencyKey: key,
				request: { id, ...i, catalogDigest: visible.catalog_digest },
			},
			async (db) => {
				const r = await read(db, p, id, true);
				if (
					r.status === 'archived' ||
					r.version !== i.version ||
					r.catalog_digest !== visible.catalog_digest
				)
					throw fail('MCP_TYPED_VERSION_CONFLICT', 'Catalog version changed.');
				if (
					(i.action === 'mount' &&
						(!['compiled', 'paused'].includes(r.status) || !r.catalog_json.available.length)) ||
					(i.action === 'pause' && r.status !== 'mounted') ||
					(i.action === 'archive' && r.status === 'mounted')
				)
					throw fail('MCP_TYPED_TRANSITION', 'Mount/pause/archive transition invalid.');
				// Recompute the immutable catalog at the activation boundary.
				const expected = mcpContractDigest({
					tenantId: p.tenantId,
					workspaceId: r.workspace_id,
					sourceRef: r.source_ref,
					sourceRevision: r.source_revision,
					direction: r.direction,
					transport: r.transport,
					artifacts: r.catalog_json,
				});
				if (expected !== r.catalog_digest)
					throw fail('MCP_TYPED_CATALOG_CHANGED', 'Catalog integrity mismatch.');
				const receipt = await this.authority.register(
					db,
					p,
					context(r),
					r.catalog_json.available,
					i.action,
				);
				const status =
					i.action === 'mount' ? 'mounted' : i.action === 'pause' ? 'paused' : 'archived';
				if (
					receipt.catalogDigest !== r.catalog_digest ||
					receipt.state !== status ||
					!Ref.safeParse(receipt.registryReceipt).success
				)
					throw fail('MCP_TYPED_RECEIPT_INVALID', 'Canonical F12 registration receipt invalid.');
				const saved = (
					await db.query<Row>(
						`UPDATE ${table(db)} SET status=$3,version=version+1,registry_receipt=$4 WHERE tenant_id=$1 AND id=$2 RETURNING *`,
						[p.tenantId, id, status, receipt.registryReceipt],
					)
				).rows[0];
				if (!saved) throw Error('Catalog transition failed.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F48',
					entityId: id,
					action: i.action,
					latencyMs: 0,
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f48:' + id + ':' + saved.version,
					topic: MCP_TYPED_NODES_EVENT_TYPE,
					payload: { id, status, catalogDigest: saved.catalog_digest },
				});
				return dto(saved);
			},
		);
	}
	async invoke(p: Principal, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const i = InvokeMcpTypedNodeSchema.parse(raw),
			r = await read(this.db, p, id);
		await this.authorize(p, r.workspace_id, 'invoke');
		if (!key.trim() || key.length > 255 || r.status !== 'mounted' || !r.registry_receipt)
			throw fail('MCP_TYPED_NOT_MOUNTED', 'Mounted typed contract and idempotency key required.');
		const descriptor = r.catalog_json.available.find(
			(d) => d.name === i.toolName && d.contractDigest === i.contractDigest,
		);
		if (!descriptor) throw fail('MCP_TYPED_CONTRACT_DENIED', 'Tool schema pin unavailable.', 403);
		validateTypedMcpInput(descriptor, i.arguments);
		const receipt = await this.authority.invokePinned(p, context(r), descriptor, key, i.arguments);
		if (
			receipt.contractDigest !== descriptor.contractDigest ||
			receipt.registryReceipt !== r.registry_receipt
		)
			throw fail('MCP_TYPED_INVOCATION_RECEIPT', 'Canonical invocation receipt mismatch.');
		validateTypedMcpOutput(descriptor, receipt.output);
		return receipt.output;
	}
}
