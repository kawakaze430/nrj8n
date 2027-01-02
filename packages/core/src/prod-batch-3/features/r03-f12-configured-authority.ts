import { createHash, createPublicKey, randomUUID, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';

import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	McpContractError,
	type McpAuthority,
	type McpToolContractPayload,
	type RegistryReceipt,
} from './r03-f12-mcp-tool-contract';

const Id = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const Name = z.string().regex(/^[A-Za-z0-9_.-]{2,128}$/);
const Version = z
	.string()
	.regex(/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/)
	.max(64);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Env = z.string().regex(/^NRJ8N_F12_[A-Z0-9_]{1,100}$/);
const Pem = z.string().min(1).max(512);
const Url = z
	.string()
	.max(2048)
	.refine((value) => {
		try {
			const u = new URL(value);
			return u.protocol === 'https:' && !u.username && !u.password && !u.hash && !u.search;
		} catch {
			return false;
		}
	});
const Endpoint = z.object({ url: Url, tokenEnv: Env, publicKeyPem: Pem }).strict();
const Action = z.enum(['register', 'read', 'invoke', 'revoke']);
const Binding = z
	.object({
		tenantId: Id,
		workerActorId: Id,
		grants: z
			.array(
				z
					.object({
						actorId: Id,
						tools: z.array(Name).min(1).max(200),
						actions: z.array(Action).min(1).max(4),
					})
					.strict(),
			)
			.min(1)
			.max(200),
		workerTools: z.array(Name).min(1).max(200),
		registry: Endpoint,
		gateway: Endpoint,
		capability: Endpoint,
		approval: Endpoint,
		signers: z
			.array(
				z.object({ keyId: Id, publicKeyPem: Pem, tools: z.array(Name).min(1).max(200) }).strict(),
			)
			.min(1)
			.max(50),
	})
	.strict();
const Config = z
	.object({ schemaVersion: z.literal(1), bindings: z.array(Binding).min(1).max(100) })
	.strict();
const Definition = z
	.object({
		tenantId: Id,
		toolName: Name,
		schemaVersion: Version,
		description: z.string().min(1).max(500),
		inputSchema: z.unknown(),
		outputSchema: z.unknown(),
		readOnly: z.boolean(),
		registryRef: Id,
	})
	.strict();
const Registry = z
	.object({
		tenantId: Id,
		toolName: Name,
		schemaVersion: Version,
		contractDigest: Digest,
		registryRef: Id,
		receiptId: Id,
		registered: z.boolean(),
	})
	.strict();
const Receipt = z
	.object({
		tenantId: Id,
		toolName: Name,
		schemaVersion: Version,
		contractDigest: Digest,
		invocationId: Digest,
		operationId: Digest,
		inputDigest: Digest,
		outputDigest: Digest,
		outputRef: Id,
		receiptId: Id,
		keyId: Id,
		signatureHex: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
const Found = z.object({ receipt: Receipt, output: z.unknown() }).strict();
const Lookup = z.discriminatedUnion('state', [
	Found.extend({ state: z.literal('found') }).strict(),
	z.object({ state: z.literal('absent') }).strict(),
	z.object({ state: z.literal('unknown') }).strict(),
]);
const Purpose = z.enum([
	'definition',
	'registry-sync',
	'registry-revoke',
	'read-input',
	'capability',
	'approval',
	'idempotency',
	'lookup',
	'invoke',
	'read-output',
]);
const Wire = z
	.object({
		body: z
			.object({
				contract: z.enum([
					'contracts.mcp.gateway.v1',
					'contracts.auth.rebac.grpc.v1',
					'contracts.workflow.cloudevents.v1',
				]),
				schemaVersion: z.literal(1),
				tenantId: Id,
				actorId: Id,
				operationId: Id,
				purpose: Purpose,
				nonce: z.string().uuid(),
				requestDigest: Digest,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signatureHex: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
type Principal = { tenantId: string; actorId: string };
type Tenant = z.infer<typeof Binding>;
type Transport = z.infer<typeof Endpoint>;
type Op = z.infer<typeof Purpose>;
const unavailable = () =>
	new McpContractError(503, 'MCP_AUTHORITY_UNAVAILABLE', 'Configured MCP authority unavailable.');
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
function key(pem: string) {
	if (!pem.startsWith('-----BEGIN PUBLIC KEY-----')) throw unavailable();
	const k = createPublicKey(pem);
	if (k.asymmetricKeyType !== 'ed25519') throw unavailable();
	return k;
}
async function bounded(response: Response) {
	if (!response.ok || !response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let bytes = 0;
	try {
		for (;;) {
			const part = await reader.read();
			if (part.done) break;
			bytes += part.value.byteLength;
			if (bytes > 1024 * 1024) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(part.value);
		}
		return Wire.parse(
			JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(Buffer.concat(chunks))),
		);
	} finally {
		reader.releaseLock();
	}
}
/** Deployment-pinned OWN-20 MCP gateway and independent R22/F03 decision
 * authorities. All I/O is bound to signed exact requests; transport secrets,
 * endpoints and receipt signing keys are never selected by the caller. */
export class ConfiguredF12Authority implements McpAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<Transport, KeyObject>();
	private readonly receiptKeys = new Map<string, { key: KeyObject; tools: string[] }>();
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const tenants = new Set<string>(),
			tokens = new Set<string>();
		for (const b of this.config.bindings) {
			if (
				tenants.has(b.tenantId) ||
				new Set(b.grants.map((g) => g.actorId)).size !== b.grants.length ||
				new Set(b.workerTools).size !== b.workerTools.length
			)
				throw unavailable();
			tenants.add(b.tenantId);
			for (const endpoint of [b.registry, b.gateway, b.capability, b.approval]) {
				const token = this.secret(endpoint.tokenEnv);
				if (!token || !/^[!-~]{16,8192}$/.test(token) || tokens.has(token)) throw unavailable();
				tokens.add(token);
				this.keys.set(endpoint, key(endpoint.publicKeyPem));
			}
			for (const signer of b.signers) {
				const id = JSON.stringify([b.tenantId, signer.keyId]);
				if (this.receiptKeys.has(id)) throw unavailable();
				this.receiptKeys.set(id, { key: key(signer.publicKeyPem), tools: signer.tools });
			}
		}
	}
	private binding(tenant: string): Tenant {
		const b = this.config.bindings.find((x) => x.tenantId === tenant);
		if (!b) throw unavailable();
		return b;
	}
	workers() {
		return this.config.bindings.map((b) => ({ tenantId: b.tenantId, actorId: b.workerActorId }));
	}
	allowed(
		p: Principal,
		tool: string,
		action: 'register' | 'read' | 'invoke' | 'dispatch' | 'sync' | 'revoke',
	) {
		const b = this.binding(p.tenantId);
		if (
			p.actorId === b.workerActorId &&
			['dispatch', 'sync', 'read'].includes(action) &&
			b.workerTools.includes(tool)
		)
			return true;
		if (action === 'dispatch' || action === 'sync') return false;
		return b.grants.some(
			(g) => g.actorId === p.actorId && g.tools.includes(tool) && g.actions.includes(action),
		);
	}
	authorize: McpAuthority['authorize'] = async (p, tool, action) => this.allowed(p, tool, action);
	private async send(
		endpoint: Transport,
		p: Principal,
		operationId: string,
		purpose: Op,
		request: unknown,
	) {
		const publicKey = this.keys.get(endpoint),
			token = this.secret(endpoint.tokenEnv);
		if (!publicKey || !token || !/^[!-~]{16,8192}$/.test(token)) throw unavailable();
		const contract =
			purpose === 'capability'
				? 'contracts.auth.rebac.grpc.v1'
				: purpose === 'approval'
					? 'contracts.workflow.cloudevents.v1'
					: 'contracts.mcp.gateway.v1';
		const nonce = randomUUID(),
			requestDigest = hash(request),
			body = canonicalNrj8nJson({
				contract,
				schemaVersion: 1,
				principal: p,
				operationId,
				purpose,
				nonce,
				request,
			});
		if (Buffer.byteLength(body, 'utf8') > 1024 * 1024) throw unavailable();
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 5000);
		try {
			const headers: Record<string, string> = {
				Authorization: 'Bearer ' + token,
				'Content-Type': 'application/json',
				Accept: 'application/json',
				'Cache-Control': 'no-store',
			};
			if (['registry-sync', 'registry-revoke', 'invoke'].includes(purpose))
				headers['Idempotency-Key'] = operationId + ':' + purpose;
			const r = await this.transport(endpoint.url, {
				method: 'POST',
				redirect: 'error',
				headers,
				body,
				signal: controller.signal,
			});
			const wire = await bounded(r),
				response = wire.body,
				now = Date.now();
			if (
				controller.signal.aborted ||
				response.contract !== contract ||
				response.tenantId !== p.tenantId ||
				response.actorId !== p.actorId ||
				response.operationId !== operationId ||
				response.purpose !== purpose ||
				response.nonce !== nonce ||
				response.requestDigest !== requestDigest ||
				response.expiresAtMs <= now ||
				response.expiresAtMs > now + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f12-wire-v1', response])),
					publicKey,
					Buffer.from(wire.signatureHex, 'hex'),
				)
			)
				throw unavailable();
			return response.result;
		} catch {
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	readDefinition: McpAuthority['readDefinition'] = async (p, input) => {
		if (!this.allowed(p, input.toolName, 'register')) throw unavailable();
		const definition = Definition.nullable().parse(
			await this.send(this.binding(p.tenantId).registry, p, randomUUID(), 'definition', { input }),
		);
		if (!definition) return null;
		return {
			...definition,
			inputSchema: definition.inputSchema as McpToolContractPayload['inputSchema'],
			outputSchema: definition.outputSchema as McpToolContractPayload['outputSchema'],
		};
	};
	syncRegistry: McpAuthority['syncRegistry'] = async (p, contract, digest, operationId) => {
		if (!this.allowed(p, contract.toolName, 'sync')) throw unavailable();
		return Registry.nullable().parse(
			await this.send(this.binding(p.tenantId).registry, p, operationId, 'registry-sync', {
				contract,
				contractDigest: digest,
			}),
		);
	};
	revokeRegistry = async (
		p: Principal,
		contract: McpToolContractPayload,
		digest: string,
		operationId: string,
	): Promise<RegistryReceipt | null> => {
		if (!this.allowed(p, contract.toolName, 'sync')) throw unavailable();
		return Registry.nullable().parse(
			await this.send(this.binding(p.tenantId).registry, p, operationId, 'registry-revoke', {
				contract,
				contractDigest: digest,
				tombstone: true,
			}),
		);
	};
	readInput: McpAuthority['readInput'] = async (p, inputRef) => {
		if (
			!this.binding(p.tenantId).grants.some(
				(g) => g.actorId === p.actorId && g.actions.includes('invoke'),
			)
		)
			throw unavailable();
		const result = z
			.object({ inputRef: Id, input: z.unknown() })
			.strict()
			.parse(
				await this.send(this.binding(p.tenantId).gateway, p, randomUUID(), 'read-input', {
					inputRef,
				}),
			);
		if (result.inputRef !== inputRef || !Object.hasOwn(result, 'input')) throw unavailable();
		return result.input;
	};
	verifyCapability: McpAuthority['verifyCapability'] = async (p, request) => {
		if (!this.allowed(p, request.toolName, 'invoke')) return false;
		const proof = z
			.object({
				authorized: z.boolean(),
				capabilityRef: Id,
				operationId: Digest,
				inputDigest: Digest,
			})
			.strict()
			.parse(
				await this.send(this.binding(p.tenantId).capability, p, request.operationId, 'capability', {
					request,
				}),
			);
		return (
			proof.authorized &&
			proof.capabilityRef === request.capabilityRef &&
			proof.operationId === request.operationId &&
			proof.inputDigest === request.inputDigest
		);
	};
	verifyApproval: McpAuthority['verifyApproval'] = async (p, request) => {
		if (!request.approvalId || !this.allowed(p, request.toolName, 'invoke')) return false;
		const proof = z
			.object({
				decision: z.enum(['approved', 'denied', 'pending']),
				approvalId: Id,
				operationId: Digest,
				inputDigest: Digest,
			})
			.strict()
			.parse(
				await this.send(this.binding(p.tenantId).approval, p, request.operationId, 'approval', {
					request,
				}),
			);
		return (
			proof.decision === 'approved' &&
			proof.approvalId === request.approvalId &&
			proof.operationId === request.operationId &&
			proof.inputDigest === request.inputDigest
		);
	};
	canInvokeIdempotently: McpAuthority['canInvokeIdempotently'] = async (p, request) => {
		if (!this.allowed(p, request.toolName, 'invoke')) return false;
		const result = z
			.object({ stableOperationId: z.literal(true) })
			.strict()
			.parse(
				await this.send(this.binding(p.tenantId).gateway, p, request.operationId, 'idempotency', {
					request,
				}),
			);
		return result.stableOperationId;
	};
	lookupInvocation: McpAuthority['lookupInvocation'] = async (p, request) => {
		// Read-only reconciliation is allowed through the configured worker even if actor
		// authorization changed. The worker host checks tenant, exact tool and current membership.
		if (p.tenantId !== request.tenantId || p.actorId !== request.actorId) throw unavailable();
		const result = Lookup.parse(
			await this.send(this.binding(p.tenantId).gateway, p, request.operationId, 'lookup', {
				request,
			}),
		);
		if (result.state === 'found') {
			if (!Object.hasOwn(result, 'output')) throw unavailable();
			return { state: 'found', receipt: result.receipt, output: result.output };
		}
		return result;
	};
	invoke: McpAuthority['invoke'] = async (p, request, input) => {
		if (
			p.tenantId !== request.tenantId ||
			p.actorId !== request.actorId ||
			!this.allowed(p, request.toolName, 'invoke')
		)
			throw unavailable();
		const result = Found.nullable().parse(
			await this.send(this.binding(p.tenantId).gateway, p, request.operationId, 'invoke', {
				request,
				input,
				requireAtomicCapabilityAndApproval: true,
				stableOperationId: true,
			}),
		);
		if (!result) return null;
		if (!Object.hasOwn(result, 'output')) throw unavailable();
		return { receipt: result.receipt, output: result.output };
	};
	resolveSigner: McpAuthority['resolveSigner'] = async (p, request, keyId) => {
		const result = this.receiptKeys.get(JSON.stringify([p.tenantId, keyId]));
		return p.tenantId === request.tenantId && result?.tools.includes(request.toolName)
			? result.key
			: null;
	};
	readOutput: NonNullable<McpAuthority['readOutput']> = async (p, request, receipt) => {
		if (
			p.tenantId !== request.tenantId ||
			p.actorId !== request.actorId ||
			!this.allowed(p, request.toolName, 'read')
		)
			throw unavailable();
		const result = z
			.object({ outputRef: Id, output: z.unknown() })
			.strict()
			.parse(
				await this.send(this.binding(p.tenantId).gateway, p, request.operationId, 'read-output', {
					request,
					receipt,
				}),
			);
		if (result.outputRef !== receipt.outputRef || !Object.hasOwn(result, 'output'))
			throw unavailable();
		return result.output;
	};
}
