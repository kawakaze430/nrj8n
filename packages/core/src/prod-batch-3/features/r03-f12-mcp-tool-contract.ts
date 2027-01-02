import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	type Nrj8nOutboxEvent,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	compileStrictMcpSchema,
	validateMcpPayload,
	mcpContractDigest,
	verifyToolReceipt,
	verifyStoredToolReceipt,
	type StrictMcpSchema,
	type ToolReceipt,
} from './r03-f12-strict-schema';
export const MCP_CONTRACT_EVENT_TYPE =
	'com.kestrel.r03.typed_mcp_server_tool_schema_contract.v1' as const;
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Name = z.string().regex(/^[A-Za-z0-9_.-]{2,128}$/),
	Version = z
		.string()
		.regex(/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/)
		.max(64),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
export const CreateMcpToolContractSchema = z
	.object({ toolName: Name, schemaVersion: Version })
	.strict();
export const UpdateMcpToolContractSchema = z
	.object({ version: z.number().int().positive(), status: z.literal('revoked') })
	.strict();
export const InvokeMcpToolSchema = z
	.object({ contractId: Hex, inputRef: Ref, capabilityRef: Ref, approvalId: Ref.optional() })
	.strict();
export type CreateMcpToolContractInput = z.infer<typeof CreateMcpToolContractSchema>;
export type UpdateMcpToolContractInput = z.infer<typeof UpdateMcpToolContractSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'register' | 'read' | 'invoke' | 'dispatch' | 'sync' | 'revoke';
export type McpToolContractPayload = {
	tenantId: string;
	toolName: string;
	schemaVersion: string;
	description: string;
	inputSchema: StrictMcpSchema;
	outputSchema: StrictMcpSchema;
	readOnly: boolean;
	registryRef: string;
};
export type InvocationRequest = {
	tenantId: string;
	actorId: string;
	toolName: string;
	schemaVersion: string;
	contractDigest: string;
	invocationId: string;
	operationId: string;
	inputRef: string;
	inputDigest: string;
	capabilityRef: string;
	approvalId: string | null;
};
export type RegistryReceipt = {
	tenantId: string;
	toolName: string;
	schemaVersion: string;
	contractDigest: string;
	registryRef: string;
	receiptId: string;
	registered: boolean;
};
export type McpLookup =
	| { state: 'found'; receipt: ToolReceipt; output: unknown }
	| { state: 'absent' }
	| { state: 'unknown' };
export type McpAuthority = {
	authorize(p: Principal, toolName: string, action: Action): Promise<boolean>;
	/** Actual R38 inventory, not caller-supplied read-only flags or schema. */
	readDefinition(
		p: Principal,
		input: CreateMcpToolContractInput,
	): Promise<McpToolContractPayload | null>;
	syncRegistry(
		p: Principal,
		contract: McpToolContractPayload,
		contractDigest: string,
		operationId: string,
	): Promise<RegistryReceipt | null>;
	readInput(p: Principal, inputRef: string): Promise<unknown>;
	readOutput?(p: Principal, request: InvocationRequest, receipt: ToolReceipt): Promise<unknown>;
	revokeRegistry?(
		p: Principal,
		contract: McpToolContractPayload,
		contractDigest: string,
		operationId: string,
	): Promise<RegistryReceipt | null>;
	/** R22 capability verification and F03 human decision lookup, each scope
	 * bound to actor, exact contract/version and canonical input digest. */
	verifyCapability(p: Principal, request: InvocationRequest): Promise<boolean>;
	verifyApproval(p: Principal, request: InvocationRequest): Promise<boolean>;
	canInvokeIdempotently(p: Principal, request: InvocationRequest): Promise<boolean>;
	lookupInvocation(p: Principal, request: InvocationRequest): Promise<McpLookup>;
	invoke(
		p: Principal,
		request: InvocationRequest,
		input: unknown,
	): Promise<{ receipt: ToolReceipt; output: unknown } | null>;
	resolveSigner(p: Principal, request: InvocationRequest, keyId: string): Promise<KeyObject | null>;
};
type ContractRow = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	tool_name: string;
	schema_version: string;
	contract_json: McpToolContractPayload;
	contract_digest: string;
	status: 'local_pending' | 'active' | 'revoked';
	version: number;
	registry_receipt: string | null;
};
type InvocationRow = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	actor_id: string;
	contract_id: string;
	input_ref: string;
	input_digest: string;
	capability_ref: string;
	approval_id: string | null;
	status: 'pending' | 'completed';
	receipt_json: ToolReceipt | null;
};
export class McpContractError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'McpContractError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new McpContractError(status, code, message);
const contracts = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_mcp_tool_contracts_f12');
const invocations = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_mcp_tool_invocations_f12');
const revocations = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_mcp_registry_revocations_f12');
async function audit(db: SqlQueryExecutor, p: Principal, id: string, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F12',
		entityId: id,
		action,
		latencyMs: 0,
	});
}
async function assertLease(
	db: SqlQueryExecutor,
	p: Principal,
	event: Nrj8nOutboxEvent | undefined,
	kind: string,
	id: string,
) {
	if (!event) return;
	const eventKey = kind === 'revoke' ? 'revoke:' + id : id;
	const result = await db.query(
		`SELECT id FROM ${qualifyNrj8nTable(db, 'nrj8n_mutation_outbox')}
		WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND delivered_at IS NULL AND lease_until>clock_timestamp()
		AND topic=$4 AND event_key=$5 AND payload_json->>'id'=$6 FOR UPDATE`,
		[p.tenantId, event.id, event.leaseId, 'nrj8n.mcp.' + kind, eventKey, id],
	);
	if (result.rowCount !== 1) throw fail('MCP_LEASE_LOST', 'Worker lease expired.');
}
const scope = (p: Principal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
async function access(a: McpAuthority, p: Principal, toolName: string, action: Action) {
	scope(p);
	if (!(await a.authorize(p, toolName, action)))
		throw fail('MCP_FORBIDDEN', 'Tool access denied.', 403);
}
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const result = await db.query<ContractRow>(
		`SELECT * FROM ${contracts(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	const row = result.rows[0] ?? null;
	if (
		row &&
		(row.contract_digest !== mcpContractDigest(row.contract_json) ||
			row.id !==
				mcpContractDigest(['f12-contract', row.tenant_id, row.tool_name, row.schema_version]) ||
			row.contract_json.tenantId !== row.tenant_id ||
			row.contract_json.toolName !== row.tool_name ||
			row.contract_json.schemaVersion !== row.schema_version)
	)
		throw fail('MCP_INTEGRITY_FAILED', 'Tool contract integrity failed.');
	return row;
}
async function invocation(db: SqlQueryExecutor, p: Principal, id: string) {
	return (
		(
			await db.query<InvocationRow>(
				`SELECT * FROM ${invocations(db)} WHERE tenant_id=$1 AND id=$2`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
}
function dto(r: ContractRow) {
	return {
		id: r.id,
		toolName: r.tool_name,
		schemaVersion: r.schema_version,
		contractDigest: r.contract_digest,
		status: r.status,
		version: r.version,
		registryReceipt: r.registry_receipt,
		degradedFallbackUsed: r.status === 'local_pending',
		description: r.contract_json.description,
		inputSchema: r.contract_json.inputSchema,
		outputSchema: r.contract_json.outputSchema,
		readOnly: r.contract_json.readOnly,
	};
}
function normalizeDefinition(
	p: Principal,
	input: CreateMcpToolContractInput,
	d: McpToolContractPayload | null,
) {
	if (
		!d ||
		d.tenantId !== p.tenantId ||
		d.toolName !== input.toolName ||
		d.schemaVersion !== input.schemaVersion ||
		typeof d.readOnly !== 'boolean' ||
		!Ref.safeParse(d.registryRef).success ||
		typeof d.description !== 'string' ||
		!d.description ||
		d.description.length > 500
	)
		throw fail('MCP_DEFINITION_UNVERIFIED', 'Tool definition unavailable.', 403);
	compileStrictMcpSchema(d.inputSchema);
	compileStrictMcpSchema(d.outputSchema);
	return {
		tenantId: d.tenantId,
		toolName: d.toolName,
		schemaVersion: d.schemaVersion,
		description: d.description,
		inputSchema: d.inputSchema,
		outputSchema: d.outputSchema,
		readOnly: d.readOnly,
		registryRef: d.registryRef,
	};
}
function requestFor(p: Principal, c: ContractRow, r: InvocationRow): InvocationRequest {
	return {
		tenantId: p.tenantId,
		actorId: r.actor_id,
		toolName: c.tool_name,
		schemaVersion: c.schema_version,
		contractDigest: c.contract_digest,
		invocationId: r.id,
		operationId: mcpContractDigest(['f12-invoke', r.id]),
		inputRef: r.input_ref,
		inputDigest: r.input_digest,
		capabilityRef: r.capability_ref,
		approvalId: r.approval_id,
	};
}
async function checkPermissions(
	a: McpAuthority,
	p: Principal,
	r: InvocationRequest,
	readOnly: boolean,
) {
	if (!(await a.verifyCapability(p, r)))
		throw fail('MCP_CAPABILITY_REQUIRED', 'Verified R22 capability required.', 403);
	if (!readOnly && (!r.approvalId || !(await a.verifyApproval(p, r))))
		throw fail('MCP_APPROVAL_REQUIRED', 'Verified human approval required for mutation.', 403);
}
export class McpToolContractService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: McpAuthority,
	) {}
	async create(p: Principal, key: string, raw: CreateMcpToolContractInput) {
		const input = CreateMcpToolContractSchema.parse(raw);
		await access(this.authority, p, input.toolName, 'register');
		const def = normalizeDefinition(p, input, await this.authority.readDefinition(p, input)),
			digest = mcpContractDigest(def),
			id = mcpContractDigest(['f12-contract', p.tenantId, input.toolName, input.schemaVersion]);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f12.register',
				idempotencyKey: key,
				request: { ...input, digest },
			},
			async (db) => {
				await access(this.authority, p, input.toolName, 'register');
				const result = await db.query(
					`INSERT INTO ${contracts(db)}(id,tenant_id,tool_name,schema_version,contract_json,contract_digest,status) VALUES($1,$2,$3,$4,$5::jsonb,$6,'local_pending') ON CONFLICT(id) DO NOTHING RETURNING id`,
					[id, p.tenantId, input.toolName, input.schemaVersion, JSON.stringify(def), digest],
				);
				const saved = await read(db, p, id, true);
				if (!saved || saved.contract_digest !== digest)
					throw fail('MCP_VERSION_IMMUTABLE', 'Tool version contract changed.');
				if (result.rowCount === 1) {
					await audit(db, p, id, 'mcp_contract_registered');
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: id,
						topic: 'nrj8n.mcp.sync',
						payload: { id },
					});
				}
				return { id };
			},
		);
		return dto(await this.required(p, id, 'read'));
	}
	async getById(p: Principal, id: string) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) return null;
		await access(this.authority, p, row.tool_name, 'read');
		return dto(row);
	}
	async list(p: Principal, limit = 25, offset = 0) {
		scope(p);
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(offset) ||
			offset < 0 ||
			offset > 1000000
		)
			throw fail('INVALID_PAGE', 'Invalid MCP registry page.', 400);
		const ids = await this.db.query<{ id: string }>(
			`SELECT id FROM ${contracts(this.db)} WHERE tenant_id=$1
			ORDER BY created_at DESC,id DESC LIMIT $2 OFFSET $3`,
			[p.tenantId, limit, offset],
		);
		const items: Array<ReturnType<typeof dto>> = [];
		for (const { id } of ids.rows) {
			const row = await read(this.db, p, id);
			if (row && (await this.authority.authorize(p, row.tool_name, 'read'))) items.push(dto(row));
		}
		return items;
	}
	async sync(p: Principal, id: string, lease?: Nrj8nOutboxEvent) {
		const row = await this.required(p, id, 'sync');
		if (row.status !== 'local_pending') return dto(row);
		await assertLease(this.db, p, lease, 'sync', id);
		const receipt = await this.authority.syncRegistry(
			p,
			row.contract_json,
			row.contract_digest,
			mcpContractDigest(['f12-sync', id]),
		);
		if (
			!receipt ||
			!Object.is(receipt.registered, true) ||
			receipt.tenantId !== p.tenantId ||
			receipt.toolName !== row.tool_name ||
			receipt.schemaVersion !== row.schema_version ||
			receipt.contractDigest !== row.contract_digest ||
			receipt.registryRef !== row.contract_json.registryRef ||
			!Ref.safeParse(receipt.receiptId).success
		)
			throw fail('MCP_REGISTRY_UNCONFIRMED', 'Local contract retained; invocation disabled.', 503);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f12.sync',
				idempotencyKey: id,
				request: { id, receiptId: receipt.receiptId },
			},
			async (db) => {
				await assertLease(db, p, lease, 'sync', id);
				await access(this.authority, p, row.tool_name, 'sync');
				const current = await read(db, p, id, true);
				if (!current || current.status === 'revoked')
					throw fail('MCP_CONTRACT_REVOKED', 'Tool revoked.');
				if (current.status === 'active') {
					if (current.registry_receipt !== receipt.receiptId)
						throw fail('MCP_REGISTRY_CONFLICT', 'Registry receipt changed.');
					return { id };
				}
				await db.query(
					`UPDATE ${contracts(db)} SET status='active',registry_receipt=$3,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, receipt.receiptId],
				);
				await audit(db, p, id, 'mcp_registry_synced');
				return { id };
			},
		);
		return dto(await this.required(p, id, 'read'));
	}
	async update(p: Principal, id: string, key: string, raw: UpdateMcpToolContractInput) {
		const input = UpdateMcpToolContractSchema.parse(raw);
		const row = await this.required(p, id, 'revoke');
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f12.revoke',
				idempotencyKey: key,
				request: { id, ...input },
			},
			async (db) => {
				await access(this.authority, p, row.tool_name, 'revoke');
				const result = await db.query(
					`UPDATE ${contracts(db)} SET status='revoked',version=version+1 WHERE tenant_id=$1 AND id=$2 AND version=$3 AND status<>'revoked' RETURNING id`,
					[p.tenantId, id, input.version],
				);
				if (result.rowCount !== 1)
					throw fail('MCP_VERSION_CONFLICT', 'Tool version or state changed.');
				await audit(db, p, id, 'mcp_contract_revoked');
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'revoke:' + id,
					topic: 'nrj8n.mcp.revoke',
					payload: { id },
				});
				return { id };
			},
		);
		return dto(await this.required(p, id, 'read'));
	}
	async invoke(p: Principal, key: string, raw: z.input<typeof InvokeMcpToolSchema>) {
		const input = InvokeMcpToolSchema.parse(raw),
			row = await this.required(p, input.contractId, 'invoke');
		if (row.status !== 'active')
			throw fail('MCP_NOT_ACTIVE', 'Tool registry publication not confirmed.', 503);
		const value = await this.authority.readInput(p, input.inputRef),
			inputDigest = validateMcpPayload(row.contract_json.inputSchema, value),
			id = mcpContractDigest(['f12-invocation', p.tenantId, p.actorId, key]);
		const reservation: InvocationRow = {
			id,
			tenant_id: p.tenantId,
			actor_id: p.actorId,
			contract_id: row.id,
			input_ref: input.inputRef,
			input_digest: inputDigest,
			capability_ref: input.capabilityRef,
			approval_id: input.approvalId ?? null,
			status: 'pending',
			receipt_json: null,
		};
		await checkPermissions(
			this.authority,
			p,
			requestFor(p, row, reservation),
			row.contract_json.readOnly,
		);
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f12.reserve',
				idempotencyKey: key,
				request: { ...input, approvalId: input.approvalId ?? null, inputDigest },
			},
			async (db) => {
				await access(this.authority, p, row.tool_name, 'invoke');
				const current = await read(db, p, row.id, true);
				if (current?.status !== 'active')
					throw fail('MCP_NOT_ACTIVE', 'Tool contract no longer active.', 503);
				await db.query(
					`INSERT INTO ${invocations(db)}(id,tenant_id,actor_id,contract_id,input_ref,input_digest,capability_ref,approval_id,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'pending')`,
					[
						id,
						p.tenantId,
						p.actorId,
						row.id,
						input.inputRef,
						inputDigest,
						input.capabilityRef,
						input.approvalId ?? null,
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: id,
					topic: 'nrj8n.mcp.invoke',
					payload: { id },
				});
				await audit(db, p, id, 'mcp_invocation_reserved');
				return { id, status: 'pending' };
			},
		);
	}
	private expected(request: InvocationRequest) {
		const {
			tenantId,
			toolName,
			schemaVersion,
			contractDigest,
			invocationId,
			operationId,
			inputDigest,
		} = request;
		return {
			tenantId,
			toolName,
			schemaVersion,
			contractDigest,
			invocationId,
			operationId,
			inputDigest,
		};
	}
	private async storedReceipt(actor: Principal, row: ContractRow, inv: InvocationRow) {
		if (!inv.receipt_json) throw fail('MCP_RECEIPT_MISSING', 'Invocation receipt missing.');
		const request = requestFor(actor, row, inv),
			signer = await this.authority.resolveSigner(actor, request, inv.receipt_json.keyId);
		if (!signer) throw fail('MCP_SIGNER_UNAVAILABLE', 'Tool receipt signer unavailable.', 503);
		return verifyStoredToolReceipt(inv.receipt_json, this.expected(request), signer);
	}
	async getInvocation(p: Principal, id: string) {
		Hex.parse(id);
		scope(p);
		const inv = await invocation(this.db, p, id);
		if (!inv || inv.actor_id !== p.actorId) return null;
		const row = await this.required(p, inv.contract_id, 'read');
		const receipt = inv.status === 'completed' ? await this.storedReceipt(p, row, inv) : null;
		return {
			id,
			contractId: row.id,
			status: inv.status,
			contractStatus: row.status,
			outputAvailable: row.status === 'active' && receipt !== null,
		};
	}
	async readInvocationOutput(p: Principal, id: string) {
		Hex.parse(id);
		scope(p);
		const inv = await invocation(this.db, p, id);
		if (!inv || inv.actor_id !== p.actorId || inv.status !== 'completed')
			throw fail('MCP_OUTPUT_NOT_FOUND', 'Invocation output unavailable.', 404);
		const row = await this.required(p, inv.contract_id, 'read');
		if (row.status !== 'active' || !this.authority.readOutput)
			throw fail('MCP_OUTPUT_NOT_FOUND', 'Invocation output unavailable.', 404);
		const request = requestFor(p, row, inv),
			receipt = await this.storedReceipt(p, row, inv);
		const output = await this.authority.readOutput(p, request, receipt);
		if (validateMcpPayload(row.contract_json.outputSchema, output) !== receipt.outputDigest)
			throw fail('MCP_OUTPUT_CHANGED', 'Tool output evidence changed.');
		const current = await this.required(p, row.id, 'read');
		if (current.status !== 'active')
			throw fail('MCP_OUTPUT_NOT_FOUND', 'Invocation output unavailable.', 404);
		return output;
	}
	async execute(p: Principal, id: string, lease?: Nrj8nOutboxEvent) {
		Hex.parse(id);
		scope(p);
		const inv = await invocation(this.db, p, id);
		if (!inv) throw fail('MCP_INVOCATION_NOT_FOUND', 'Invocation missing.', 404);
		const row = await this.required(p, inv.contract_id, 'dispatch'),
			actor = { tenantId: p.tenantId, actorId: inv.actor_id },
			request = requestFor(actor, row, inv);
		if (inv.status === 'completed') {
			const receipt = await this.storedReceipt(actor, row, inv);
			return { id, status: 'completed', outputRef: receipt.outputRef };
		}
		await assertLease(this.db, p, lease, 'invoke', id);
		// Receipt lookup is read-only recovery. Even if a contract or actor has since
		// been revoked, record a verified already-completed effect; never send a new one.
		const prior = await this.authority.lookupInvocation(actor, request);
		if (prior.state === 'unknown')
			throw fail('MCP_PROVIDER_UNKNOWN', 'Invocation status unknown; refusing blind resend.', 503);
		let result: Awaited<ReturnType<McpAuthority['invoke']>>;
		if (prior.state === 'found') result = prior;
		else {
			if (row.status !== 'active')
				throw fail('MCP_NOT_ACTIVE', 'Tool contract no longer active.', 503);
			await access(this.authority, actor, row.tool_name, 'invoke');
			await checkPermissions(this.authority, actor, request, row.contract_json.readOnly);
			if (!(await this.authority.canInvokeIdempotently(actor, request)))
				throw fail('MCP_UNSAFE_PROVIDER', 'Invocation requires stable provider idempotency.', 503);
			const value = await this.authority.readInput(actor, inv.input_ref);
			if (validateMcpPayload(row.contract_json.inputSchema, value) !== inv.input_digest)
				throw fail('MCP_INPUT_CHANGED', 'Invocation input changed.');
			const current = await this.required(p, row.id, 'dispatch');
			if (current.status !== 'active' || current.contract_digest !== row.contract_digest)
				throw fail('MCP_NOT_ACTIVE', 'Tool contract no longer active.', 503);
			await access(this.authority, actor, row.tool_name, 'invoke');
			await checkPermissions(this.authority, actor, request, row.contract_json.readOnly);
			await assertLease(this.db, p, lease, 'invoke', id);
			result = await this.authority.invoke(actor, request, value);
		}
		if (!result) throw fail('MCP_PROVIDER_PENDING', 'Invocation receipt pending.', 503);
		const signer = await this.authority.resolveSigner(actor, request, result.receipt.keyId);
		if (!signer) throw fail('MCP_SIGNER_UNAVAILABLE', 'Tool receipt signer unavailable.', 503);
		const receipt = verifyToolReceipt(
				result.receipt,
				this.expected(request),
				row.contract_json.outputSchema,
				result.output,
				signer,
			),
			digest = mcpContractDigest(receipt);
		return (
			await this.coordinator.execute(
				{
					...p,
					operation: 'f12.complete',
					idempotencyKey: id,
					request: { id, receiptDigest: digest },
				},
				async (db) => {
					await assertLease(db, p, lease, 'invoke', id);
					await access(this.authority, p, row.tool_name, 'dispatch');
					const current = await read(db, p, row.id, true);
					if (!current || current.contract_digest !== row.contract_digest)
						throw fail('MCP_NOT_FOUND', 'Tool contract missing.', 404);
					const updated = await db.query(
						`UPDATE ${invocations(db)} SET status='completed',receipt_json=$3::jsonb
					WHERE tenant_id=$1 AND id=$2 AND status='pending' RETURNING id`,
						[p.tenantId, id, JSON.stringify(receipt)],
					);
					if (updated.rowCount !== 1) {
						const saved = await invocation(db, p, id);
						if (!saved?.receipt_json || mcpContractDigest(saved.receipt_json) !== digest)
							throw fail('MCP_RECEIPT_CONFLICT', 'Invocation receipt changed.');
					} else await audit(db, p, id, 'mcp_invocation_completed');
					return { id, status: 'completed', outputRef: receipt.outputRef };
				},
			)
		).result;
	}
	async revokeRemote(p: Principal, id: string, lease?: Nrj8nOutboxEvent) {
		const row = await this.required(p, id, 'sync');
		if (row.status !== 'revoked' || !this.authority.revokeRegistry)
			throw fail('MCP_REVOKE_PENDING', 'Registry revocation not confirmed.', 503);
		const prior = await this.db.query<{ receipt_id: string; contract_digest: string }>(
			`SELECT receipt_id,contract_digest FROM ${revocations(this.db)} WHERE tenant_id=$1 AND contract_id=$2`,
			[p.tenantId, id],
		);
		if (prior.rows[0]) {
			if (
				prior.rows[0].contract_digest !== row.contract_digest ||
				!Ref.safeParse(prior.rows[0].receipt_id).success
			)
				throw fail('MCP_INTEGRITY_FAILED', 'Registry revocation evidence inconsistent.');
			return { id, status: 'revoked', receiptId: prior.rows[0].receipt_id };
		}
		await assertLease(this.db, p, lease, 'revoke', id);
		const receipt = await this.authority.revokeRegistry(
			p,
			row.contract_json,
			row.contract_digest,
			mcpContractDigest(['f12-revoke', id]),
		);
		if (
			!receipt ||
			!Object.is(receipt.registered, false) ||
			receipt.tenantId !== p.tenantId ||
			receipt.toolName !== row.tool_name ||
			receipt.schemaVersion !== row.schema_version ||
			receipt.contractDigest !== row.contract_digest ||
			receipt.registryRef !== row.contract_json.registryRef ||
			!Ref.safeParse(receipt.receiptId).success
		)
			throw fail('MCP_REVOKE_PENDING', 'Registry revocation not confirmed.', 503);
		return (
			await this.coordinator.execute(
				{
					...p,
					operation: 'f12.remote-revoke',
					idempotencyKey: id,
					request: { id, receiptId: receipt.receiptId },
				},
				async (db) => {
					await assertLease(db, p, lease, 'revoke', id);
					await access(this.authority, p, row.tool_name, 'sync');
					const current = await read(db, p, id, true);
					if (!current || current.status !== 'revoked')
						throw fail('MCP_VERSION_CONFLICT', 'Contract state changed.');
					const added = await db.query(
						`INSERT INTO ${revocations(db)}(tenant_id,contract_id,contract_digest,receipt_id)
					VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING contract_id`,
						[p.tenantId, id, row.contract_digest, receipt.receiptId],
					);
					if (added.rowCount !== 1)
						throw fail('MCP_RECEIPT_CONFLICT', 'Registry revocation receipt conflict.');
					await audit(db, p, id, 'mcp_registry_revoked');
					return { id, status: 'revoked', receiptId: receipt.receiptId };
				},
			)
		).result;
	}
	async dispatch(p: Principal, kind: 'sync' | 'invoke' | 'revoke') {
		scope(p);
		const box = new PostgresNrj8nOutbox(this.db),
			[event] = await box.claim(p.tenantId, 1, 90, 'nrj8n.mcp.' + kind);
		if (!event) return null;
		try {
			const { id } = z.object({ id: Hex }).strict().parse(event.payload);
			await assertLease(this.db, p, event, kind, id);
			const result =
				kind === 'sync'
					? await this.sync(p, id, event)
					: kind === 'invoke'
						? await this.execute(p, id, event)
						: await this.revokeRemote(p, id, event);
			if (!(await box.complete(p.tenantId, event.id, event.leaseId)))
				throw fail('MCP_LEASE_LOST', 'Worker lease expired.');
			return result;
		} catch (error) {
			await box.retry(p.tenantId, event.id, event.leaseId, 5);
			throw error;
		}
	}
	private async required(p: Principal, id: string, action: Action) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) throw fail('MCP_NOT_FOUND', 'Tool contract missing.', 404);
		await access(this.authority, p, row.tool_name, action);
		return row;
	}
}
