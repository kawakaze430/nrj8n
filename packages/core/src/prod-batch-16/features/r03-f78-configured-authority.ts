import { createPublicKey, verify, createHash, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	TopologyScopeSchema,
	TopologyProfileSchema,
	TelemetrySchema,
	CandidateSchema,
	ShadowQueueSchema,
	TopologyShadowResultSchema,
	PreviewReceiptSchema,
	topologyDigest,
	telemetryCohortDigest,
	type TopologyScope,
	type TopologyProfile,
	type TopologyTelemetry,
	type TopologyCandidate,
	type TopologyShadowQueue,
} from './r03-f78-topology-evidence';
import { TopologyAdvisorError, type TopologyAdvisorAuthority } from './r03-f78-topology-advisor';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/),
	Url = z
		.string()
		.max(1024)
		.refine((v) => {
			try {
				const u = new URL(v);
				return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash;
			} catch {
				return false;
			}
		});
const Key = z
	.object({ keyId: Ref, pem: z.string().max(512), expiresAtMs: z.number().int().positive() })
	.strict();
const Transport = z
	.object({ base: Url, tokenEnv: Env, keys: z.array(Key).min(1).max(20) })
	.strict();
const ServiceName = z.enum(['native', 'r07', 'r38', 'f46', 'f53']);
type ServiceName = z.infer<typeof ServiceName>;
const Binding = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		workflowId: Ref,
		profile: TopologyProfileSchema,
		configureActors: z.array(Ref).min(1).max(100),
		readActors: z.array(Ref).max(100),
		workerActors: z.array(Ref).max(100),
		f46CaseKeyIds: z.array(Ref).min(1).max(20),
	})
	.strict();
const Config = z
	.object({
		native: Transport,
		r07: Transport,
		r38: Transport,
		f46: Transport,
		f53: Transport,
		f46CaseKeys: z.array(Key).min(1).max(50),
		bindings: z.array(Binding).max(200),
	})
	.strict();
const Envelope = z
	.object({
		body: z
			.object({
				service: ServiceName,
				scope: TopologyScopeSchema,
				purpose: Ref,
				requestDigest: Digest,
				keyId: Ref,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signature: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
const unavailable = () =>
		new TopologyAdvisorError(
			503,
			'TOPOLOGY_NATIVE_UNAVAILABLE',
			'Native topology authority unavailable.',
		),
	denied = () =>
		new TopologyAdvisorError(
			403,
			'TOPOLOGY_SCOPE_DENIED',
			'Native topology authority denied scope.',
		);
type P = { tenantId: string; actorId: string };
type Action = 'configure' | 'read' | 'worker';
const hashKey = (key: KeyObject) =>
	createHash('sha256')
		.update(key.export({ type: 'spki', format: 'der' }))
		.digest('hex');
async function readJson(response: Response, max: number) {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const item = await reader.read();
			if (item.done) break;
			size += item.value.length;
			if (size > max) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(item.value);
		}
	} finally {
		reader.releaseLock();
	}
	return JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
	) as unknown;
}
/** Deployment-owned URLs and key scopes only. Each responsibility belongs to
 * the canonical provider: R07 telemetry, R38 optimizer/F05 revision, F46
 * replay, F53 GitOps. No fallback provider or model-generated evidence. */
export class ConfiguredTopologyAdvisorAuthority implements TopologyAdvisorAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<ServiceName, Map<string, KeyObject>>();
	private readonly caseKeys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly readSecret: (name: string) => string | undefined,
		private readonly nativeAuthorize: (p: P, s: TopologyScope, action: Action) => Promise<boolean>,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const fingerprints = new Map<string, string>();
		const register = (
			service: string,
			records: Array<z.infer<typeof Key>>,
			map: Map<string, KeyObject>,
		) => {
			for (const k of records) {
				if (map.has(k.keyId) || !k.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw unavailable();
				const key = createPublicKey(k.pem);
				if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519') throw unavailable();
				const fingerprint = hashKey(key),
					prior = fingerprints.get(fingerprint);
				if (prior && prior !== service) throw unavailable();
				fingerprints.set(fingerprint, service);
				map.set(k.keyId, key);
			}
		};
		for (const name of ServiceName.options) {
			const map = new Map<string, KeyObject>();
			this.keys.set(name, map);
			register(name, this.config[name].keys, map);
		}
		register('f46-case', this.config.f46CaseKeys, this.caseKeys);
		const scopes = this.config.bindings.map((b) =>
			topologyDigest([b.tenantId, b.workspaceId, b.workflowId]),
		);
		if (new Set(scopes).size !== scopes.length) throw unavailable();
		for (const b of this.config.bindings) {
			if (
				new Set(b.f46CaseKeyIds).size !== b.f46CaseKeyIds.length ||
				b.f46CaseKeyIds.some((id) => !this.caseKeys.has(id))
			)
				throw unavailable();
		}
	}
	private bindings(s: TopologyScope, ref?: string) {
		return this.config.bindings.filter(
			(b) =>
				b.tenantId === s.tenantId &&
				b.workspaceId === s.workspaceId &&
				b.workflowId === s.workflowId &&
				(ref === undefined || b.profile.profileRef === ref),
		);
	}
	private exact(s: TopologyScope, p: TopologyProfile) {
		return this.bindings(s, p.profileRef).some(
			(b) => topologyDigest(b.profile) === topologyDigest(p),
		);
	}
	async authorize(p: P, s: TopologyScope, action: Action) {
		const list = this.bindings(s),
			allowed = list.some((b) =>
				(action === 'configure'
					? b.configureActors
					: action === 'read'
						? b.readActors
						: b.workerActors
				).includes(p.actorId),
			);
		if (p.tenantId !== s.tenantId || !allowed || !(await this.nativeAuthorize(p, s, action)))
			return false;
		return z
			.object({ allowed: z.literal(true) })
			.strict()
			.safeParse(await this.request('native', s, 'authorize', { principal: p, action })).success;
	}
	async canWork(p: P) {
		for (const b of this.config.bindings) {
			if (
				b.tenantId !== p.tenantId ||
				b.workspaceId !== p.tenantId ||
				!b.workerActors.includes(p.actorId)
			)
				continue;
			const actorId = b.configureActors[0];
			if (!actorId) continue;
			const scope = {
				tenantId: b.tenantId,
				workspaceId: b.workspaceId,
				workflowId: b.workflowId,
				actorId,
			};
			if (await this.nativeAuthorize(p, scope, 'worker')) return true;
		}
		return false;
	}
	async profile(s: TopologyScope, ref: string) {
		const b = this.bindings(s, ref).find((x) => x.configureActors.includes(s.actorId));
		return await Promise.resolve(b?.profile ?? null);
	}
	private secret(name: string) {
		const v = this.readSecret(name);
		if (
			!v ||
			v.length > 8192 ||
			Array.from(v).some((ch) => ch.charCodeAt(0) < 33 || ch.charCodeAt(0) > 126)
		)
			throw unavailable();
		return v;
	}
	private async request(
		service: ServiceName,
		scope: TopologyScope,
		purpose: string,
		request: unknown,
	) {
		if (!this.bindings(scope).length) throw denied();
		const bound = this.config[service],
			key = this.secret(bound.tokenEnv),
			ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), 30000),
			requestDigest = topologyDigest(request);
		try {
			const response = await this.transport(bound.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: {
					'Cache-Control': 'no-store',
					Authorization: 'Bearer ' + key,
					'Content-Type': 'application/json',
					Accept: 'application/json',
				},
				body: canonicalNrj8nJson({ scope, request }),
				redirect: 'error',
				signal: ctrl.signal,
			});
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const raw = Envelope.parse(
					await readJson(response, service === 'f46' ? 8 * 1024 * 1024 : 2 * 1024 * 1024),
				),
				b = raw.body,
				signer = this.keys.get(service)?.get(b.keyId);
			if (
				!signer ||
				!bound.keys.some((k) => k.keyId === b.keyId && k.expiresAtMs > Date.now()) ||
				b.service !== service ||
				b.purpose !== purpose ||
				b.requestDigest !== requestDigest ||
				topologyDigest(b.scope) !== topologyDigest(scope) ||
				b.expiresAtMs <= Date.now() ||
				b.expiresAtMs > Date.now() + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f78-provider-v1', b])),
					signer,
					Buffer.from(raw.signature, 'hex'),
				)
			)
				throw denied();
			return b.result;
		} catch (e) {
			if (e instanceof TopologyAdvisorError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async telemetry(scope: TopologyScope, profile: TopologyProfile, operationRef: string) {
		if (!this.exact(scope, profile)) throw denied();
		return TelemetrySchema.parse(
			await this.request('r07', scope, 'telemetry/recent', {
				operationRef,
				profileRef: profile.profileRef,
				days: 30,
				sampleCount: 1000,
			}),
		);
	}
	async candidate(
		scope: TopologyScope,
		profile: TopologyProfile,
		operationRef: string,
		t: TopologyTelemetry,
		kinds: Parameters<TopologyAdvisorAuthority['candidate']>[4],
	) {
		if (!this.exact(scope, profile) || !kinds.every((k) => profile.allowedKinds.includes(k)))
			throw denied();
		// Optimizer sees typed graph and aggregate hotspots, not raw customer
		// input, output or credentials. It must register an immutable F05 revision.
		return CandidateSchema.parse(
			await this.request('r38', scope, 'topology/propose', {
				operationRef,
				profileRef: profile.profileRef,
				optimizerModelRef: profile.optimizerModelRef,
				telemetryRef: t.telemetryRef,
				telemetryDigest: topologyDigest(t),
				baselineRevisionDigest: t.activeRevisionDigest,
				graph: t.graph,
				hotspots: t.hotspots,
				kinds,
			}),
		);
	}
	async queueShadow(
		scope: TopologyScope,
		operationRef: string,
		t: TopologyTelemetry,
		c: TopologyCandidate,
	) {
		return ShadowQueueSchema.parse(
			await this.request('f46', scope, 'shadow/queue', {
				operationRef,
				telemetryRef: t.telemetryRef,
				telemetryDigest: topologyDigest(t),
				cohortDigest: telemetryCohortDigest(t),
				baselineRevisionDigest: c.baselineRevisionDigest,
				candidateRevisionDigest: c.candidateRevisionDigest,
				canonicalRevisionId: c.canonicalRevisionId,
				sampleCount: 1000,
				policy: 'deny-external-writes',
				credentials: 'stub-only',
			}),
		);
	}
	async shadow(scope: TopologyScope, q: TopologyShadowQueue) {
		return TopologyShadowResultSchema.parse(
			await this.request('f46', scope, 'shadow/read', {
				runId: q.runId,
				baselineRevisionDigest: q.baselineRevisionDigest,
				candidateRevisionDigest: q.candidateRevisionDigest,
				cohortDigest: q.cohortDigest,
				snapshotDigest: q.snapshotDigest,
			}),
		);
	}
	async f46Signer(scope: TopologyScope, keyId: string) {
		const allowed = this.bindings(scope).some((b) => b.f46CaseKeyIds.includes(keyId));
		return await Promise.resolve(
			allowed &&
				this.config.f46CaseKeys.some((k) => k.keyId === keyId && k.expiresAtMs > Date.now())
				? (this.caseKeys.get(keyId) ?? null)
				: null,
		);
	}
	async preview(
		scope: TopologyScope,
		profile: TopologyProfile,
		operationRef: string,
		q: TopologyShadowQueue,
		summary: Parameters<TopologyAdvisorAuthority['preview']>[4],
	) {
		if (!this.exact(scope, profile) || !summary.passes) throw denied();
		return PreviewReceiptSchema.parse(
			await this.request('f53', scope, 'preview/create-or-lookup', {
				operationRef,
				gitProfileRef: profile.gitProfileRef,
				repository: profile.gitRepository,
				baselineRevisionDigest: q.baselineRevisionDigest,
				candidateRevisionDigest: q.candidateRevisionDigest,
				shadowRunId: q.runId,
				shadowEvidenceDigest: summary.evidenceDigest,
				nativeEvidenceDigest: summary.nativeEvidenceDigest,
			}),
		);
	}
}
