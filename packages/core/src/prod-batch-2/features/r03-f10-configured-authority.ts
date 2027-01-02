import { createHash, createPublicKey, randomUUID, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';

import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	DlpGuardrailError,
	AiModelTierSchema,
	type AiBudgetProvider,
	type AiDlpProvider,
	type AiQuoteProvider,
	type AiRouterDlpPrincipal,
	type R38Gateway,
} from './r03-f10-ai-router-dlp';

const Id = z.string().regex(/^[A-Za-z0-9_.:/-]{1,255}$/);
const Env = z.string().regex(/^NRJ8N_F10_[A-Z0-9_]{1,100}$/);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Url = z
	.string()
	.max(2048)
	.refine((value) => {
		try {
			const u = new URL(value);
			return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash;
		} catch {
			return false;
		}
	});
const Transport = z
	.object({ url: Url, tokenEnv: Env, publicKeyPem: z.string().min(1).max(512) })
	.strict();
const LocalDlp = Transport.refine((value) =>
	['localhost', '127.0.0.1', '[::1]'].includes(new URL(value.url).hostname),
);
const Binding = z
	.object({
		tenantId: Id,
		workerActorId: Id,
		requestKeyEnv: Env,
		grants: z
			.array(z.object({ actorId: Id, workflowIds: z.array(Id).min(1).max(100) }).strict())
			.min(1)
			.max(200),
		f56: LocalDlp,
		r38: Transport,
	})
	.strict();
const Config = z
	.object({ schemaVersion: z.literal(1), bindings: z.array(Binding).min(1).max(100) })
	.strict();
const Scope = z.object({ tenantId: Id, workflowId: Id }).strict();
const Quote = Scope.extend({
	quoteId: Id,
	modelId: Id,
	modelRevisionDigest: Digest,
	tier: AiModelTierSchema,
	execution: z.enum(['local', 'external']),
	costCeilingMicros: z.number().int().min(0).max(100000000),
	maxOutputTokens: z.number().int().min(1).max(100000),
	estimatedLatencyMs: z.number().int().min(1).max(60000),
	expiresAtMs: z.number().int().positive(),
	policyDigest: Digest,
}).strict();
const Guard = Scope.extend({
	operationId: Id,
	runId: Id,
	purpose: z.enum(['input', 'output']),
	destinationType: z.literal('r38_llm'),
	status: z.enum(['ready', 'blocked']),
	policyDigest: Digest,
	expiresAtMs: z.number().int().positive(),
}).strict();
const Model = Scope.extend({
	operationId: Id,
	quoteId: Id,
	modelRevisionDigest: Digest,
	receiptId: Id,
	completed: z.literal(true),
	billedMicros: z.number().int().min(0).max(1000000000000),
	elapsedMs: z.number().int().min(0).max(3600000),
	outputTokens: z.number().int().min(0).max(10000000),
	outputText: z.string().min(1).max(65536),
}).strict();
const Wire = z
	.object({
		body: z
			.object({
				contract: z.enum(['contracts.ai.router.openai.v1', 'nrj8n.f56.local-dlp.v1']),
				schemaVersion: z.literal(1),
				tenantId: Id,
				actorId: Id,
				operationId: Id,
				purpose: z.enum(['quote', 'budget', 'lookup', 'apply', 'guard', 'read-guard']),
				nonce: z.string().uuid(),
				requestDigest: Digest,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signatureHex: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
type Purpose = z.infer<typeof Wire>['body']['purpose'];
type BindingConfig = z.infer<typeof Binding>;
type Endpoint = z.infer<typeof Transport>;
const unavailable = () =>
	new DlpGuardrailError(503, 'AI_AUTHORITY_UNAVAILABLE', 'Configured AI authority unavailable.');
const hash = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');

async function boundedJson(response: Response) {
	if (!response.ok || !response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let length = 0;
	try {
		for (;;) {
			const part = await reader.read();
			if (part.done) break;
			length += part.value.byteLength;
			if (length > 384 * 1024) {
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

/** Configured, tenant-specific, signed R38 authority and local-only F56 sidecar.
 * Raw text is accepted exclusively by the deployment-approved loopback DLP
 * endpoint; the R38 endpoint only receives an already-guarded byte buffer. */
export class ConfiguredF10Authority {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<Endpoint, KeyObject>();
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 512 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const tenants = new Set<string>(),
			requestKeys = new Set<string>(),
			tokens = new Set<string>();
		for (const binding of this.config.bindings) {
			const key = this.secret(binding.requestKeyEnv)?.toLowerCase();
			if (
				tenants.has(binding.tenantId) ||
				!key ||
				!/^[a-f0-9]{64}$/.test(key) ||
				/^0{64}$/.test(key) ||
				requestKeys.has(key) ||
				new Set(binding.grants.map((g) => g.actorId)).size !== binding.grants.length
			)
				throw unavailable();
			tenants.add(binding.tenantId);
			requestKeys.add(key);
			for (const endpoint of [binding.f56, binding.r38]) {
				const token = this.secret(endpoint.tokenEnv);
				if (!token || !/^[!-~]{16,8192}$/.test(token) || tokens.has(token)) throw unavailable();
				tokens.add(token);
				const keyObject = createPublicKey(endpoint.publicKeyPem);
				if (keyObject.asymmetricKeyType !== 'ed25519') throw unavailable();
				this.keys.set(endpoint, keyObject);
			}
		}
	}
	private binding(tenant: string): BindingConfig {
		const result = this.config.bindings.find((b) => b.tenantId === tenant);
		if (!result) throw unavailable();
		return result;
	}
	workers() {
		return this.config.bindings.map((b) => ({ tenantId: b.tenantId, actorId: b.workerActorId }));
	}
	requestKey(tenant: string) {
		const key = this.secret(this.binding(tenant).requestKeyEnv);
		if (!key || !/^[a-f0-9]{64}$/i.test(key)) throw unavailable();
		return Buffer.from(key, 'hex');
	}
	allowed(p: AiRouterDlpPrincipal, workflowId: string, dispatch = false) {
		const b = this.binding(p.tenantId);
		if (dispatch) return p.actorId === b.workerActorId;
		return b.grants.some((g) => g.actorId === p.actorId && g.workflowIds.includes(workflowId));
	}
	private matchesReply(
		r: z.infer<typeof Wire>['body'],
		expected: Pick<
			z.infer<typeof Wire>['body'],
			'contract' | 'tenantId' | 'actorId' | 'operationId' | 'purpose' | 'nonce' | 'requestDigest'
		>,
	) {
		return (
			r.contract === expected.contract &&
			r.tenantId === expected.tenantId &&
			r.actorId === expected.actorId &&
			r.operationId === expected.operationId &&
			r.purpose === expected.purpose &&
			r.nonce === expected.nonce &&
			r.requestDigest === expected.requestDigest
		);
	}
	private async send(
		endpoint: Endpoint,
		p: AiRouterDlpPrincipal,
		operationId: string,
		purpose: Purpose,
		request: unknown,
		outer?: AbortSignal,
		deadline = 5000,
	) {
		const token = this.secret(endpoint.tokenEnv),
			key = this.keys.get(endpoint);
		if (!token || !key || !/^[!-~]{16,8192}$/.test(token) || outer?.aborted) throw unavailable();
		const contract =
			purpose === 'guard' || purpose === 'read-guard'
				? 'nrj8n.f56.local-dlp.v1'
				: 'contracts.ai.router.openai.v1';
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
		if (Buffer.byteLength(body, 'utf8') > 384 * 1024) throw unavailable();
		const controller = new AbortController(),
			abort = () => controller.abort();
		outer?.addEventListener('abort', abort, { once: true });
		const timer = setTimeout(abort, deadline);
		try {
			if (outer?.aborted) abort();
			const headers: Record<string, string> = {
				Authorization: 'Bearer ' + token,
				'Content-Type': 'application/json',
				Accept: 'application/json',
				'Cache-Control': 'no-store',
			};
			if (purpose === 'apply' || purpose === 'guard')
				headers['Idempotency-Key'] = operationId + ':' + purpose;
			const response = await this.transport(endpoint.url, {
				method: 'POST',
				redirect: 'error',
				signal: controller.signal,
				headers,
				body,
			});
			const wire = await boundedJson(response),
				r = wire.body,
				now = Date.now();
			if (
				controller.signal.aborted ||
				!this.matchesReply(r, {
					contract,
					tenantId: p.tenantId,
					actorId: p.actorId,
					operationId,
					purpose,
					nonce,
					requestDigest,
				}) ||
				r.expiresAtMs <= now ||
				r.expiresAtMs > now + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f10-wire-v1', r])),
					key,
					Buffer.from(wire.signatureHex, 'hex'),
				)
			)
				throw unavailable();
			return r.result;
		} catch {
			throw unavailable();
		} finally {
			clearTimeout(timer);
			outer?.removeEventListener('abort', abort);
		}
	}
	readonly dlp: AiDlpProvider = {
		prepare: async (p, scope, operationId, purpose, text) => {
			if (
				scope.tenantId !== p.tenantId ||
				!this.allowed(p, scope.workflowId, purpose === 'output') ||
				Buffer.byteLength(text, 'utf8') > 131072
			)
				throw unavailable();
			return Guard.parse(
				await this.send(this.binding(p.tenantId).f56, p, operationId, 'guard', {
					scope,
					operationId,
					purpose,
					text,
					destinationType: 'r38_llm',
				}),
			);
		},
		readSanitized: async (p, receipt) => {
			if (
				receipt.tenantId !== p.tenantId ||
				receipt.expiresAtMs <= Date.now() ||
				receipt.status !== 'ready' ||
				!(this.allowed(p, receipt.workflowId) || this.allowed(p, receipt.workflowId, true))
			)
				throw unavailable();
			const guarded = z
				.object({
					encoding: z.literal('base64'),
					bytes: z.string().min(1).max(174764),
					sha256: Digest,
				})
				.strict()
				.parse(
					await this.send(this.binding(p.tenantId).f56, p, receipt.operationId, 'read-guard', {
						receipt,
					}),
				);
			const bytes = Buffer.from(guarded.bytes, 'base64');
			if (
				!bytes.length ||
				bytes.length > 131072 ||
				bytes.toString('base64') !== guarded.bytes ||
				createHash('sha256').update(bytes).digest('hex') !== guarded.sha256
			) {
				bytes.fill(0);
				throw unavailable();
			}
			return bytes;
		},
	};
	readonly quotes: AiQuoteProvider = async (p, scope, limits) => {
		if (scope.tenantId !== p.tenantId || !this.allowed(p, scope.workflowId)) throw unavailable();
		return z
			.array(Quote)
			.max(50)
			.parse(
				await this.send(this.binding(p.tenantId).r38, p, randomUUID(), 'quote', { scope, limits }),
			);
	};
	readonly budget: AiBudgetProvider = async (tenant, day) => {
		const b = this.binding(tenant);
		if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) throw unavailable();
		const result = z
			.object({
				tenantId: Id,
				day: z.string(),
				limitMicros: z.number().int().min(0).max(1000000000000),
			})
			.strict()
			.parse(
				await this.send(
					b.r38,
					{ tenantId: tenant, actorId: b.workerActorId },
					randomUUID(),
					'budget',
					{ tenantId: tenant, day },
				),
			);
		if (result.tenantId !== tenant || result.day !== day) throw unavailable();
		return result.limitMicros;
	};
	readonly gateway: R38Gateway = {
		lookup: async (p, request) => {
			if (request.tenantId !== p.tenantId || !this.allowed(p, request.workflowId, true))
				throw unavailable();
			return Model.nullable().parse(
				await this.send(this.binding(p.tenantId).r38, p, request.operationId, 'lookup', {
					request,
				}),
			);
		},
		apply: async (p, request, sanitized, signal) => {
			if (
				request.tenantId !== p.tenantId ||
				!this.allowed(p, request.workflowId, true) ||
				!sanitized.length ||
				sanitized.length > 131072 ||
				request.quote.expiresAtMs <= Date.now() ||
				signal.aborted
			)
				throw unavailable();
			return Model.parse(
				await this.send(
					this.binding(p.tenantId).r38,
					p,
					request.operationId,
					'apply',
					{
						request,
						hardLimits: true,
						sanitizedEncoding: 'base64',
						sanitizedBytes: sanitized.toString('base64'),
						sanitizedSha256: createHash('sha256').update(sanitized).digest('hex'),
					},
					signal,
					request.maxLatencyMs,
				),
			);
		},
	};
}
