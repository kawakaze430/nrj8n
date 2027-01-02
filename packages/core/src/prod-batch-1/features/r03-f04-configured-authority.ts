import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';

import { canonicalNrj8nJson, type Nrj8nJson } from '../db/nrj8n-mutation';
import {
	AgentRunError,
	ModelRouteSchema,
	type AgentPrincipal,
	type ModelRoute,
	type R38InferenceFn,
	type McpReadOnlyToolAdapter,
} from './r03-f04-langchain-mcp';

const Identifier = z.string().regex(/^[A-Za-z0-9_.:-]{1,128}$/);
const Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/);
const Url = z
	.string()
	.max(1024)
	.refine((v) => {
		try {
			const u = new URL(v);
			return (
				u.protocol === 'https:' &&
				u.username.length === 0 &&
				u.password.length === 0 &&
				u.search.length === 0 &&
				u.hash.length === 0
			);
		} catch {
			return false;
		}
	});
const Transport = z
	.object({ url: Url, tokenEnv: Env, publicKeyPem: z.string().min(1).max(512) })
	.strict();
const Tool = Transport.extend({
	name: Identifier,
	readOnly: z.literal(true),
	argKeys: z.array(z.string().regex(/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/)).max(25),
}).strict();
const Binding = z
	.object({
		tenantId: Identifier,
		encryptionKeyEnv: Env,
		workerActorId: Identifier,
		grants: z
			.array(
				z
					.object({
						actorId: Identifier,
						routes: z.array(ModelRouteSchema).min(1).max(3),
						tools: z.array(Identifier).max(25),
					})
					.strict(),
			)
			.min(1)
			.max(1000),
		r38: Transport.optional(),
		byok: Transport.optional(),
		tools: z.array(Tool).max(25),
	})
	.strict();
const Config = z
	.object({ schemaVersion: z.literal(1), bindings: z.array(Binding).min(1).max(200) })
	.strict();
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Wire = z
	.object({
		body: z
			.object({
				contract: z.literal('contracts.workflow.cloudevents.v1'),
				schemaVersion: z.literal(1),
				tenantId: Identifier,
				actorId: Identifier,
				purpose: z.enum(['inference', 'read-tool']),
				operationId: z.string().min(1).max(255),
				requestDigest: Digest,
				expiresAtMs: z.number().int().positive(),
				readOnly: z.boolean(),
				result: z.unknown(),
			})
			.strict(),
		signatureHex: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
type TransportConfig = z.infer<typeof Transport>;
type TenantBinding = z.infer<typeof Binding>;
const denied = () => new AgentRunError(403, 'F04_AUTHORITY_DENIED', 'Agent capability denied.');
const unavailable = () =>
	new AgentRunError(503, 'F04_PROVIDER_UNAVAILABLE', 'Agent provider unavailable.');
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
function publicKey(t: TransportConfig) {
	if (!t.publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----')) throw unavailable();
	const key = createPublicKey(t.publicKeyPem);
	if (key.asymmetricKeyType !== 'ed25519') throw unavailable();
	return key;
}
async function readSigned(response: Response) {
	if (!response.ok || !response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let bytes = 0;
	try {
		for (;;) {
			const item = await reader.read();
			if (item.done) break;
			bytes += item.value.byteLength;
			if (bytes > 128 * 1024) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(item.value);
		}
		return Wire.parse(
			JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(Buffer.concat(chunks))) as unknown,
		);
	} finally {
		reader.releaseLock();
	}
}
function argsAllowed(tool: z.infer<typeof Tool>, args: Nrj8nJson) {
	if (args === null || Array.isArray(args) || typeof args !== 'object') return false;
	if (Object.keys(args).length > tool.argKeys.length) return false;
	return Object.entries(args).every(
		([key, value]) =>
			tool.argKeys.includes(key) &&
			(value === null ||
				typeof value === 'boolean' ||
				(typeof value === 'number' && Number.isFinite(value)) ||
				(typeof value === 'string' && Buffer.byteLength(value, 'utf8') <= 4096)),
	);
}

/** Tenant-pinned structured model and read-only MCP gateway. Provider results
 * must be signed and request-bound; tool names/credentials/URLs never come
 * from model output or untrusted browser requests. */
export class ConfiguredF04Authority {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<TransportConfig, KeyObject>();
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const tenants = new Set<string>(),
			keys = new Set<string>();
		for (const b of this.config.bindings) {
			if (
				tenants.has(b.tenantId) ||
				keys.has(b.encryptionKeyEnv) ||
				new Set(b.grants.map((g) => g.actorId)).size !== b.grants.length ||
				new Set(b.tools.map((t) => t.name)).size !== b.tools.length
			)
				throw unavailable();
			tenants.add(b.tenantId);
			keys.add(b.encryptionKeyEnv);
			for (const g of b.grants) {
				if (
					new Set(g.routes).size !== g.routes.length ||
					new Set(g.tools).size !== g.tools.length ||
					g.tools.some((name) => !b.tools.some((t) => t.name === name))
				)
					throw unavailable();
			}
			for (const t of b.tools) {
				if (
					new Set(t.argKeys).size !== t.argKeys.length ||
					t.argKeys.some((k) => ['__proto__', 'prototype', 'constructor'].includes(k))
				)
					throw unavailable();
			}
			for (const t of [b.r38, b.byok, ...b.tools]) if (t) this.keys.set(t, publicKey(t));
		}
	}
	private binding(tenantId: string): TenantBinding {
		const b = this.config.bindings.find((x) => x.tenantId === tenantId);
		if (!b) throw denied();
		return b;
	}
	encryptionKey(tenantId: string) {
		const key = this.secret(this.binding(tenantId).encryptionKeyEnv);
		if (!key || !/^[a-f0-9]{64}$/i.test(key) || /^0{64}$/.test(key)) throw unavailable();
		for (const b of this.config.bindings) {
			if (
				b.tenantId !== tenantId &&
				this.secret(b.encryptionKeyEnv)?.toLowerCase() === key.toLowerCase()
			)
				throw unavailable();
		}
		return key;
	}
	workers() {
		return this.config.bindings.map((b) => ({ tenantId: b.tenantId, actorId: b.workerActorId }));
	}
	allowed(p: AgentPrincipal, route: ModelRoute, tools: readonly string[]) {
		const b = this.binding(p.tenantId),
			grant = b.grants.find((g) => g.actorId === p.actorId);
		return (
			grant !== undefined &&
			grant.routes.includes(route) &&
			tools.every((name) => grant.tools.includes(name))
		);
	}
	toolAllowed(p: AgentPrincipal, tool: string) {
		const b = this.binding(p.tenantId),
			grant = b.grants.find((g) => g.actorId === p.actorId);
		return (
			grant !== undefined &&
			grant.tools.includes(tool) &&
			b.tools.some((t) => t.name === tool && t.readOnly)
		);
	}

	private async send(
		target: TransportConfig,
		p: AgentPrincipal,
		operationId: string,
		purpose: 'inference' | 'read-tool',
		request: unknown,
		signal: AbortSignal,
	) {
		const key = this.keys.get(target),
			token = this.secret(target.tokenEnv);
		if (!key || !token || !/^[!-~]{16,8192}$/.test(token) || signal.aborted) throw unavailable();
		const digest = hash(request),
			body = canonicalNrj8nJson({
				contract: 'contracts.workflow.cloudevents.v1',
				schemaVersion: 1,
				principal: p,
				operationId,
				purpose,
				request,
			});
		if (Buffer.byteLength(body, 'utf8') > 1024 * 1024) throw denied();
		try {
			const response = await this.transport(target.url, {
				method: 'POST',
				redirect: 'error',
				signal,
				headers: {
					Authorization: 'Bearer ' + token,
					'Content-Type': 'application/json',
					Accept: 'application/json',
					'Cache-Control': 'no-store',
					'Idempotency-Key': operationId + ':' + purpose,
				},
				body,
			});
			const wire = await readSigned(response),
				r = wire.body;
			if (
				signal.aborted ||
				r.tenantId !== p.tenantId ||
				r.actorId !== p.actorId ||
				r.operationId !== operationId ||
				r.purpose !== purpose ||
				r.requestDigest !== digest ||
				r.readOnly !== (purpose === 'read-tool') ||
				r.expiresAtMs <= Date.now() ||
				r.expiresAtMs > Date.now() + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f04-native-v1', r])),
					key,
					Buffer.from(wire.signatureHex, 'hex'),
				)
			)
				throw denied();
			return r.result;
		} catch {
			throw unavailable();
		}
	}

	inference: R38InferenceFn = async (input) => {
		if (!this.allowed(input.principal, input.route, input.allowedTools)) throw denied();
		const binding = this.binding(input.principal.tenantId),
			target = input.route === 'r38-primary' ? binding.r38 : binding.byok;
		if (!target) throw unavailable();
		return await this.send(
			target,
			input.principal,
			input.operationId,
			'inference',
			{
				route: input.route,
				prompt: input.prompt,
				keys: input.keys,
				allowedTools: input.allowedTools,
				observations: input.observations,
			},
			input.signal,
		);
	};
	tools: McpReadOnlyToolAdapter = {
		authorize: async (p, name) => await Promise.resolve(this.toolAllowed(p, name)),
		invoke: async (input) => {
			if (!this.toolAllowed(input.principal, input.tool)) throw denied();
			const tool = this.binding(input.principal.tenantId).tools.find((t) => t.name === input.tool);
			if (!tool || !argsAllowed(tool, input.args)) throw denied();
			return await this.send(
				tool,
				input.principal,
				input.operationId,
				'read-tool',
				{ tool: input.tool, args: input.args },
				input.signal,
			);
		},
	};
}
