import { createHash, createPublicKey, randomUUID, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';

import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	UsageMeteringError,
	type UsageEvidenceProvider,
	type UsageExporter,
	type UsageSource,
} from './r03-f11-telemetry-metering';
import { usageSamplingDirective, normalizeUsage } from './r03-f11-metering-evidence';

const Id = z.string().regex(/^[A-Za-z0-9_.:/-]{1,128}$/);
const Op = z.string().regex(/^[A-Za-z0-9_.:/-]{1,255}$/);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Source = z.enum(['execution-engine', 'r38-ai', 'connector', 'storage']);
const Cursor = z
	.string()
	.min(1)
	.max(1024)
	.regex(/^[!-~]+$/);
const Env = z.string().regex(/^NRJ8N_F11_[A-Z0-9_]{1,100}$/);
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
const Pem = z.string().min(1).max(512);
const Transport = z.object({ url: Url, tokenEnv: Env, publicKeyPem: Pem }).strict();
const SourceBinding = z
	.object({
		source: Source,
		transport: Transport,
		signers: z
			.array(z.object({ keyId: Id, publicKeyPem: Pem }).strict())
			.min(1)
			.max(32),
		poll: z.boolean().default(false),
	})
	.strict();
const Threshold = z.number().int().min(1).max(1000000000000);
const Sampling = z
	.object({
		headPermille: z.number().int().min(0).max(1000),
		highLatencyMs: z.number().int().min(1).max(2592000000),
		highUnits: z
			.object({ exec: Threshold, tokens: Threshold, api_call: Threshold, bytes: Threshold })
			.strict(),
	})
	.strict();
const Binding = z
	.object({
		tenantId: Id,
		collectorActorId: Id,
		grants: z
			.array(
				z
					.object({
						actorId: Id,
						workflowIds: z.array(Id).min(1).max(200),
						sources: z.array(Source).min(1).max(4),
					})
					.strict(),
			)
			.min(1)
			.max(200),
		sources: z.array(SourceBinding).min(1).max(4),
		exporter: Transport,
		sampling: Sampling,
	})
	.strict();
const Config = z
	.object({ schemaVersion: z.literal(1), bindings: z.array(Binding).min(1).max(100) })
	.strict();
const Evidence = z
	.object({
		tenantId: Id,
		source: Source,
		eventId: Id,
		workflowId: Id,
		executionId: Id,
		traceId: z.string().regex(/^[a-f0-9]{32}$/),
		spanId: z.string().regex(/^[a-f0-9]{16}$/),
		spanName: Id,
		severity: z.enum(['info', 'warn', 'error', 'critical']),
		unitKind: z.enum(['exec', 'tokens', 'api_call', 'bytes']),
		units: z.number().int().min(0).max(1000000000000),
		billable: z.boolean(),
		startedAtMs: z.number().int().positive(),
		endedAtMs: z.number().int().positive(),
		errorCode: z
			.string()
			.regex(/^[A-Z0-9_.-]{1,64}$/)
			.nullable(),
		attributes: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])),
	})
	.strict();
const Signed = z
	.object({ evidence: Evidence, keyId: Id, signatureHex: z.string().regex(/^[a-f0-9]{128}$/) })
	.strict();
const Receipt = z
	.object({
		tenantId: Id,
		eventId: Id,
		eventDigest: Digest,
		eventKey: Op,
		receiptId: Id,
		accepted: z.literal(true),
		observedAtMs: z.number().int().positive(),
	})
	.strict();
const Page = z.object({ eventIds: z.array(Id).max(25), nextCursor: Cursor.nullable() }).strict();
const Wire = z
	.object({
		body: z
			.object({
				contract: z.literal('contracts.telemetry.otel.v1'),
				schemaVersion: z.literal(1),
				tenantId: Id,
				actorId: Id,
				operationId: Op,
				purpose: z.enum(['source-read', 'source-list', 'export-lookup', 'export-send']),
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
type Endpoint = z.infer<typeof Transport>;
type Tenant = z.infer<typeof Binding>;
type Principal = { tenantId: string; actorId: string };
const unavailable = () =>
	new UsageMeteringError(
		503,
		'USAGE_AUTHORITY_UNAVAILABLE',
		'Configured R07 authority unavailable.',
	);
const hash = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
function key(pem: string) {
	if (!pem.startsWith('-----BEGIN PUBLIC KEY-----')) throw unavailable();
	const result = createPublicKey(pem);
	if (result.asymmetricKeyType !== 'ed25519') throw unavailable();
	return result;
}
async function bounded(response: Response) {
	if (!response.ok || !response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const part = await reader.read();
			if (part.done) break;
			size += part.value.byteLength;
			if (size > 128 * 1024) {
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

/** One R07/OWN-14 signed source/export adapter. It never invents local usage,
 * uses separately pinned historical evidence signers and collector receipts,
 * and exports every immutable usage fact regardless of sampling directive. */
export class ConfiguredF11Authority {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<Endpoint, KeyObject>();
	private readonly sourceKeys = new Map<string, KeyObject>();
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
				new Set(b.sources.map((s) => s.source)).size !== b.sources.length ||
				new Set(b.grants.map((g) => g.actorId)).size !== b.grants.length
			)
				throw unavailable();
			tenants.add(b.tenantId);
			for (const endpoint of [b.exporter, ...b.sources.map((s) => s.transport)]) {
				const token = this.secret(endpoint.tokenEnv);
				if (!token || !/^[!-~]{16,8192}$/.test(token) || tokens.has(token)) throw unavailable();
				tokens.add(token);
				this.keys.set(endpoint, key(endpoint.publicKeyPem));
			}
			for (const s of b.sources) {
				for (const signer of s.signers) {
					const k = JSON.stringify([b.tenantId, s.source, signer.keyId]);
					if (this.sourceKeys.has(k)) throw unavailable();
					this.sourceKeys.set(k, key(signer.publicKeyPem));
				}
			}
		}
	}
	private binding(tenant: string): Tenant {
		const result = this.config.bindings.find((b) => b.tenantId === tenant);
		if (!result) throw unavailable();
		return result;
	}
	collectors() {
		return this.config.bindings.map((b) => ({ tenantId: b.tenantId, actorId: b.collectorActorId }));
	}
	pollSources(p: Principal) {
		const b = this.binding(p.tenantId);
		return p.actorId === b.collectorActorId
			? b.sources.filter((s) => s.poll).map((s) => s.source)
			: [];
	}
	allowed(p: Principal, source: UsageSource | null, workflowId?: string, collector = false) {
		const b = this.binding(p.tenantId);
		if (source !== null && !b.sources.some((s) => s.source === source)) return false;
		if (collector) return p.actorId === b.collectorActorId;
		const g = b.grants.find((grant) => grant.actorId === p.actorId);
		return (
			!!g &&
			(source === null || g.sources.includes(source)) &&
			(workflowId === undefined || g.workflowIds.includes(workflowId))
		);
	}
	private endpoint(tenant: string, source: UsageSource) {
		const binding = this.binding(tenant).sources.find((s) => s.source === source);
		if (!binding) throw unavailable();
		return binding.transport;
	}
	private async send(
		endpoint: Endpoint,
		p: Principal,
		operationId: string,
		purpose: Purpose,
		request: unknown,
	) {
		const token = this.secret(endpoint.tokenEnv),
			publicKey = this.keys.get(endpoint);
		if (!token || !publicKey || !/^[!-~]{16,8192}$/.test(token)) throw unavailable();
		const nonce = randomUUID(),
			requestDigest = hash(request);
		const body = canonicalNrj8nJson({
			contract: 'contracts.telemetry.otel.v1',
			schemaVersion: 1,
			principal: p,
			operationId,
			purpose,
			nonce,
			request,
		});
		if (Buffer.byteLength(body, 'utf8') > 128 * 1024) throw unavailable();
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 5000);
		try {
			const headers: Record<string, string> = {
				Authorization: 'Bearer ' + token,
				'Content-Type': 'application/json',
				Accept: 'application/json',
				'Cache-Control': 'no-store',
			};
			if (purpose === 'export-send') headers['Idempotency-Key'] = operationId;
			const response = await this.transport(endpoint.url, {
				method: 'POST',
				redirect: 'error',
				headers,
				body,
				signal: controller.signal,
			});
			const wire = await bounded(response),
				r = wire.body,
				now = Date.now();
			if (
				controller.signal.aborted ||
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
					Buffer.from(canonicalNrj8nJson(['nrj8n-f11-wire-v1', r])),
					publicKey,
					Buffer.from(wire.signatureHex, 'hex'),
				)
			)
				throw unavailable();
			return r.result;
		} catch {
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	readonly evidence: UsageEvidenceProvider = {
		read: async (p, source, eventId) => {
			if (!(this.allowed(p, source) || this.allowed(p, source, undefined, true)))
				throw unavailable();
			const result = Signed.nullable().parse(
				await this.send(this.endpoint(p.tenantId, source), p, eventId, 'source-read', {
					source,
					eventId,
				}),
			);
			if (!result) return null;
			const event = normalizeUsage(result.evidence);
			if (
				!(
					this.allowed(p, source, event.workflowId) ||
					this.allowed(p, source, event.workflowId, true)
				)
			)
				throw unavailable();
			return { ...result, evidence: event };
		},
		resolveSigner: async (p, source, keyId) => {
			if (!(this.allowed(p, source) || this.allowed(p, source, undefined, true))) return null;
			return this.sourceKeys.get(JSON.stringify([p.tenantId, source, keyId])) ?? null;
		},
	};
	async page(p: Principal, source: UsageSource, cursor: string | null) {
		if (!this.pollSources(p).includes(source)) throw unavailable();
		const result = Page.parse(
			await this.send(this.endpoint(p.tenantId, source), p, randomUUID(), 'source-list', {
				source,
				cursor,
				limit: 25,
			}),
		);
		if (
			new Set(result.eventIds).size !== result.eventIds.length ||
			(result.eventIds.length > 0 && (!result.nextCursor || result.nextCursor === cursor))
		)
			throw unavailable();
		return result;
	}
	readonly exporter: UsageExporter = {
		lookup: async (p, request) => {
			if (request.tenantId !== p.tenantId || !this.allowed(p, null, undefined, true))
				throw unavailable();
			return Receipt.nullable().parse(
				await this.send(this.binding(p.tenantId).exporter, p, request.eventKey, 'export-lookup', {
					request,
				}),
			);
		},
		send: async (p, request, event) => {
			if (
				request.tenantId !== p.tenantId ||
				event.tenantId !== p.tenantId ||
				!this.allowed(p, event.source, event.workflowId, true)
			)
				throw unavailable();
			const exact = normalizeUsage(event),
				sampling = usageSamplingDirective(exact, this.binding(p.tenantId).sampling);
			return Receipt.parse(
				await this.send(this.binding(p.tenantId).exporter, p, request.eventKey, 'export-send', {
					request,
					event: exact,
					sampling,
					retainUsageFact: true,
				}),
			);
		},
	};
}
