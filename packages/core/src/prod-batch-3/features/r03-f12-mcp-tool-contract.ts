import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	compileStrictMcpSchema,
	validateMcpPayload,
	mcpContractDigest,
	verifyToolReceipt,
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
type InvocationRequest = {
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
type RegistryReceipt = {
	tenantId: string;
	toolName: string;
	schemaVersion: string;
	contractDigest: string;
	registryRef: string;
	receiptId: string;
	registered: boolean;
};
type Lookup =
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
	/** R22 capability verification and F03 human decision lookup, each scope
	 * bound to actor, exact contract/version and canonical input digest. */
	verifyCapability(p: Principal, request: InvocationRequest): Promise<boolean>;
	verifyApproval(p: Principal, request: InvocationRequest): Promise<boolean>;
	canInvokeIdempotently(p: Principal, request: InvocationRequest): Promise<boolean>;
	lookupInvocation(p: Principal, request: InvocationRequest): Promise<Lookup>;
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
	return (
		(
			await db.query<ContractRow>(
				`SELECT * FROM ${contracts(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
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
				const result = await db.query(
					`INSERT INTO ${contracts(db)}(id,tenant_id,tool_name,schema_version,contract_json,contract_digest,status) VALUES($1,$2,$3,$4,$5::jsonb,$6,'local_pending') ON CONFLICT(id) DO NOTHING RETURNING id`,
					[id, p.tenantId, input.toolName, input.schemaVersion, JSON.stringify(def), digest],
				);
				const saved = await read(db, p, id, true);
				if (!saved || saved.contract_digest !== digest)
					throw fail('MCP_VERSION_IMMUTABLE', 'Tool version contract changed.');
				if (result.rowCount === 1)
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: id,
						topic: 'nrj8n.mcp.sync',
						payload: { id },
					});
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
	async sync(p: Principal, id: string) {
		const row = await this.required(p, id, 'sync');
		if (row.status !== 'local_pending') return dto(row);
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
				return { id };
			},
		);
		return dto(await this.required(p, id, 'read'));
	}
	async update(p: Principal, id: string, key: string, raw: UpdateMcpToolContractInput) {
		const input = UpdateMcpToolContractSchema.parse(raw);
		await this.required(p, id, 'revoke');
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f12.revoke',
				idempotencyKey: key,
				request: { id, ...input },
			},
			async (db) => {
				const result = await db.query(
					`UPDATE ${contracts(db)} SET status='revoked',version=version+1 WHERE tenant_id=$1 AND id=$2 AND version=$3 AND status<>'revoked' RETURNING id`,
					[p.tenantId, id, input.version],
				);
				if (result.rowCount !== 1)
					throw fail('MCP_VERSION_CONFLICT', 'Tool version or state changed.');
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
				return { id, status: 'pending' };
			},
		);
	}
	async execute(p: Principal, id: string) {
		Hex.parse(id);
		scope(p);
		const inv = await invocation(this.db, p, id);
		if (!inv) throw fail('MCP_INVOCATION_NOT_FOUND', 'Invocation missing.', 404);
		const row = await this.required(p, inv.contract_id, 'dispatch');
		if (row.status !== 'active')
			throw fail('MCP_NOT_ACTIVE', 'Tool contract no longer active.', 503);
		if (inv.status === 'completed')
			return { id, status: 'completed', outputRef: inv.receipt_json?.outputRef };
		const actor = { tenantId: p.tenantId, actorId: inv.actor_id },
			request = requestFor(actor, row, inv);
		await access(this.authority, actor, row.tool_name, 'invoke');
		await checkPermissions(this.authority, actor, request, row.contract_json.readOnly);
		const value = await this.authority.readInput(actor, inv.input_ref);
		if (validateMcpPayload(row.contract_json.inputSchema, value) !== inv.input_digest)
			throw fail('MCP_INPUT_CHANGED', 'Invocation input changed.');
		const prior = await this.authority.lookupInvocation(actor, request);
		if (prior.state === 'unknown')
			throw fail('MCP_PROVIDER_UNKNOWN', 'Invocation status unknown; refusing blind resend.', 503);
		if (
			prior.state === 'absent' &&
			!row.contract_json.readOnly &&
			!(await this.authority.canInvokeIdempotently(actor, request))
		)
			throw fail('MCP_UNSAFE_PROVIDER', 'Mutation requires stable provider idempotency.', 503);
		const result =
			prior.state === 'found' ? prior : await this.authority.invoke(actor, request, value);
		if (!result) throw fail('MCP_PROVIDER_PENDING', 'Invocation receipt pending.', 503);
		const signer = await this.authority.resolveSigner(actor, request, result.receipt.keyId);
		if (!signer) throw fail('MCP_SIGNER_UNAVAILABLE', 'Tool receipt signer unavailable.', 503);
		const expected = {
			tenantId: request.tenantId,
			toolName: request.toolName,
			schemaVersion: request.schemaVersion,
			contractDigest: request.contractDigest,
			invocationId: request.invocationId,
			operationId: request.operationId,
			inputDigest: request.inputDigest,
		};
		const receipt = verifyToolReceipt(
				result.receipt,
				expected,
				row.contract_json.outputSchema,
				result.output,
				signer,
			),
			digest = mcpContractDigest(receipt);
		return (
			await this.coordinator.execute(
				{
					tenantId: p.tenantId,
					actorId: p.actorId,
					operation: 'f12.complete',
					idempotencyKey: id,
					request: { id, receiptDigest: digest },
				},
				async (db) => {
					const current = await read(db, p, row.id, true);
					if (!current) throw fail('MCP_NOT_FOUND', 'Tool contract missing.', 404);
					const result = await db.query(
						`UPDATE ${invocations(db)} SET status='completed',receipt_json=$3::jsonb WHERE tenant_id=$1 AND id=$2 AND status='pending' RETURNING id`,
						[p.tenantId, id, JSON.stringify(receipt)],
					);
					if (result.rowCount !== 1) {
						const saved = await invocation(db, p, id);
						if (!saved?.receipt_json || mcpContractDigest(saved.receipt_json) !== digest)
							throw fail('MCP_RECEIPT_CONFLICT', 'Invocation receipt changed.');
					}
					return { id, status: 'completed', outputRef: receipt.outputRef };
				},
			)
		).result;
	}
	async dispatch(p: Principal, kind: 'sync' | 'invoke') {
		scope(p);
		const box = new PostgresNrj8nOutbox(this.db),
			[event] = await box.claim(p.tenantId, 1, 30, 'nrj8n.mcp.' + kind);
		if (!event) return null;
		try {
			const { id } = z.object({ id: Hex }).strict().parse(event.payload),
				result = kind === 'sync' ? await this.sync(p, id) : await this.execute(p, id);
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
