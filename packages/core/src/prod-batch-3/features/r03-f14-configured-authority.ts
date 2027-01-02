import { createHash, createPublicKey, randomUUID, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';

import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	HybridSearchError,
	type HybridSearchAuthority,
	type HybridSearchPrincipal,
} from './r03-f14-hybrid-search';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Action = z.enum(['index', 'query', 'read']);
const Endpoint = z
	.object({
		url: z
			.string()
			.max(2048)
			.refine((value) => {
				try {
					const u = new URL(value);
					return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash;
				} catch {
					return false;
				}
			}),
		tokenEnv: z.string().regex(/^NRJ8N_F14_[A-Z0-9_]{1,100}$/),
		publicKeyPem: z.string().min(1).max(512),
	})
	.strict();
const Binding = z
	.object({
		tenantId: Ref,
		workerActorId: Ref,
		workerIndexes: z.array(Ref).min(1).max(100),
		grants: z
			.array(
				z
					.object({
						actorId: Ref,
						indexes: z.array(Ref).min(1).max(100),
						actions: z.array(Action).min(1).max(3),
					})
					.strict(),
			)
			.min(1)
			.max(200),
		f52: Endpoint,
		r24: Endpoint,
		r22: Endpoint,
	})
	.strict();
const Config = z
	.object({ schemaVersion: z.literal(1), bindings: z.array(Binding).min(1).max(100) })
	.strict();
const Document = z
	.object({
		tenantId: Ref,
		indexName: Ref,
		documentId: Ref,
		revision: Ref,
		contentRef: Ref,
		contentDigest: Digest,
		aclDigest: Digest,
	})
	.strict();
const Scope = z
	.object({ tenantId: Ref, indexName: Ref, indexRevision: Ref, aclGeneration: Ref, indexRef: Ref })
	.strict();
const Candidate = z.object({ documentId: Ref, revision: Ref }).strict();
const Rank = z.discriminatedUnion('state', [
	z
		.object({
			state: z.literal('ranked'),
			scope: Scope,
			requestId: Ref,
			channel: z.enum(['lexical', 'vector']),
			candidates: z.array(Candidate).max(200),
		})
		.strict(),
	z.object({ state: z.literal('unavailable') }).strict(),
]);
const Acl = Candidate.extend({
	tenantId: Ref,
	indexName: Ref,
	indexRevision: Ref,
	aclGeneration: Ref,
	contentRef: Ref,
	allowed: z.literal(true),
}).strict();
const Receipt = z
	.object({
		tenantId: Ref,
		indexName: Ref,
		documentId: Ref,
		revision: Ref,
		contentDigest: Digest,
		aclDigest: Digest,
		operationId: Digest,
		receiptId: Ref,
		lexicalIndexed: z.boolean(),
		vectorIndexed: z.boolean(),
	})
	.strict();
const Purpose = z.enum(['source', 'sync', 'index', 'lexical', 'vector', 'acl']);
const Wire = z
	.object({
		body: z
			.object({
				contract: z.enum([
					'contracts.search.hybrid.http.v1',
					'contracts.auth.rebac.grpc.v1',
					'nrj8n.f52.cdc.document.v1',
				]),
				schemaVersion: z.literal(1),
				tenantId: Ref,
				actorId: Ref,
				purpose: Purpose,
				operationId: Ref,
				nonce: z.string().uuid(),
				requestDigest: Digest,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signatureHex: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
type Transport = z.infer<typeof Endpoint>;
type Tenant = z.infer<typeof Binding>;
type Op = z.infer<typeof Purpose>;
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const unavailable = () =>
	new HybridSearchError(
		503,
		'SEARCH_AUTHORITY_UNAVAILABLE',
		'Configured search authority unavailable.',
	);
const invalid = () =>
	new HybridSearchError(
		409,
		'SEARCH_PROVIDER_EVIDENCE_INVALID',
		'Search authority evidence invalid.',
	);
class TransportUnavailable extends Error {}
function publicKey(pem: string) {
	if (!pem.startsWith('-----BEGIN PUBLIC KEY-----')) throw unavailable();
	const key = createPublicKey(pem);
	if (key.asymmetricKeyType !== 'ed25519') throw unavailable();
	return key;
}
async function bounded(response: Response) {
	if (!response.body) throw invalid();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let length = 0;
	try {
		for (;;) {
			const part = await reader.read();
			if (part.done) break;
			length += part.value.byteLength;
			if (length > 256 * 1024) {
				await reader.cancel();
				throw invalid();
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

/** R24 owns lexical/vector engines and index revisions, F52 owns committed
 * source content, and R22 independently authorizes returned document refs.
 * Only transport unavailability may degrade a single retrieval channel;
 * malformed or forged signed evidence always fails the whole search. */
export class ConfiguredF14Authority implements HybridSearchAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<Transport, KeyObject>();
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 512 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const tenants = new Set<string>(),
			tokens = new Set<string>();
		for (const b of this.config.bindings) {
			if (
				tenants.has(b.tenantId) ||
				new Set(b.workerIndexes).size !== b.workerIndexes.length ||
				new Set(b.grants.map((g) => g.actorId)).size !== b.grants.length
			)
				throw unavailable();
			tenants.add(b.tenantId);
			for (const endpoint of [b.f52, b.r24, b.r22]) {
				const token = this.secret(endpoint.tokenEnv);
				if (!token || !/^[!-~]{16,8192}$/.test(token) || tokens.has(token)) throw unavailable();
				tokens.add(token);
				this.keys.set(endpoint, publicKey(endpoint.publicKeyPem));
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
	allowed(p: HybridSearchPrincipal, index: string, action: 'index' | 'sync' | 'query' | 'read') {
		const b = this.binding(p.tenantId);
		if (
			p.actorId === b.workerActorId &&
			b.workerIndexes.includes(index) &&
			['sync', 'read'].includes(action)
		)
			return true;
		if (action === 'sync') return false;
		return b.grants.some(
			(g) => g.actorId === p.actorId && g.indexes.includes(index) && g.actions.includes(action),
		);
	}
	authorize: HybridSearchAuthority['authorize'] = async (p, index, action) =>
		await Promise.resolve(this.allowed(p, index, action));
	private async send(
		endpoint: Transport,
		p: HybridSearchPrincipal,
		operationId: string,
		purpose: Op,
		request: unknown,
	) {
		const key = this.keys.get(endpoint),
			token = this.secret(endpoint.tokenEnv);
		if (!key || !token || !/^[!-~]{16,8192}$/.test(token)) throw unavailable();
		const contract =
			purpose === 'source'
				? 'nrj8n.f52.cdc.document.v1'
				: purpose === 'acl'
					? 'contracts.auth.rebac.grpc.v1'
					: 'contracts.search.hybrid.http.v1';
		const nonce = randomUUID(),
			requestDigest = hash(request);
		const body = canonicalNrj8nJson({
			contract,
			schemaVersion: 1,
			principal: p,
			operationId,
			purpose,
			nonce,
			request,
		});
		if (Buffer.byteLength(body, 'utf8') > 256 * 1024) throw invalid();
		const controller = new AbortController(),
			timer = setTimeout(
				() => controller.abort(),
				purpose === 'lexical' || purpose === 'vector' ? 1000 : 5000,
			);
		try {
			let response: Response;
			try {
				const headers: Record<string, string> = {
					Authorization: 'Bearer ' + token,
					'Content-Type': 'application/json',
					Accept: 'application/json',
					'Cache-Control': 'no-store',
				};
				if (purpose === 'sync') headers['Idempotency-Key'] = operationId + ':sync';
				response = await this.transport(endpoint.url, {
					method: 'POST',
					redirect: 'error',
					headers,
					body,
					signal: controller.signal,
				});
			} catch {
				throw new TransportUnavailable('Search transport unavailable.');
			}
			if (response.status === 408 || response.status === 429 || response.status >= 500)
				throw new TransportUnavailable('Search transport unavailable.');
			if (!response.ok) throw invalid();
			const wire = await bounded(response),
				r = wire.body,
				now = Date.now();
			if (
				controller.signal.aborted ||
				r.contract !== contract ||
				r.tenantId !== p.tenantId ||
				r.actorId !== p.actorId ||
				r.operationId !== operationId ||
				r.purpose !== purpose ||
				r.nonce !== nonce ||
				r.requestDigest !== requestDigest ||
				r.expiresAtMs <= now ||
				r.expiresAtMs > now + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f14-wire-v1', r])),
					key,
					Buffer.from(wire.signatureHex, 'hex'),
				)
			)
				throw invalid();
			return r.result;
		} finally {
			clearTimeout(timer);
		}
	}
	resolveDocument: HybridSearchAuthority['resolveDocument'] = async (p, input) => {
		if (!(this.allowed(p, input.indexName, 'index') || this.allowed(p, input.indexName, 'sync')))
			throw unavailable();
		return Document.nullable().parse(
			await this.send(this.binding(p.tenantId).f52, p, randomUUID(), 'source', { input }),
		);
	};
	syncIndex: HybridSearchAuthority['syncIndex'] = async (p, document, operationId) => {
		if (document.tenantId !== p.tenantId || !this.allowed(p, document.indexName, 'sync'))
			throw unavailable();
		return Receipt.nullable().parse(
			await this.send(this.binding(p.tenantId).r24, p, operationId, 'sync', {
				document,
				requireSourceRevisionCas: true,
				allowMonotonicVectorRepair: true,
			}),
		);
	};
	resolveIndex: HybridSearchAuthority['resolveIndex'] = async (p, indexName) => {
		if (!(this.allowed(p, indexName, 'query') || this.allowed(p, indexName, 'read')))
			throw unavailable();
		return Scope.nullable().parse(
			await this.send(this.binding(p.tenantId).r24, p, randomUUID(), 'index', { indexName }),
		);
	};
	private async ranked(
		p: HybridSearchPrincipal,
		scope: z.infer<typeof Scope>,
		requestId: string,
		query: string,
		limit: number,
		channel: 'lexical' | 'vector',
	) {
		if (scope.tenantId !== p.tenantId || !this.allowed(p, scope.indexName, 'query'))
			throw unavailable();
		try {
			return Rank.parse(
				await this.send(this.binding(p.tenantId).r24, p, requestId, channel, {
					scope,
					requestId,
					query,
					limit,
					channel,
				}),
			);
		} catch (error) {
			if (error instanceof TransportUnavailable) return { state: 'unavailable' as const };
			throw error;
		}
	}
	lexical: HybridSearchAuthority['lexical'] = async (p, scope, id, query, limit) =>
		await this.ranked(p, scope, id, query, limit, 'lexical');
	vector: HybridSearchAuthority['vector'] = async (p, scope, id, query, limit) =>
		await this.ranked(p, scope, id, query, limit, 'vector');
	filterAuthorized: HybridSearchAuthority['filterAuthorized'] = async (p, scope, candidates) => {
		if (
			scope.tenantId !== p.tenantId ||
			!(this.allowed(p, scope.indexName, 'query') || this.allowed(p, scope.indexName, 'read'))
		)
			throw unavailable();
		if (candidates.length > 400) throw invalid();
		return z
			.array(Acl)
			.max(400)
			.parse(
				await this.send(this.binding(p.tenantId).r22, p, randomUUID(), 'acl', {
					scope,
					candidates,
				}),
			);
	};
}
