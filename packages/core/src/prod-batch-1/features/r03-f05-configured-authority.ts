import {
	createPrivateKey,
	createPublicKey,
	timingSafeEqual,
	verify,
	type KeyObject,
} from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../db/nrj8n-mutation';
import { digestHex, publicKeyId } from './r03-f05-manifest';
import {
	GitOpsVersioningError,
	type GitOpsPrincipal,
	type GitOpsEnvironment,
	type GitOpsDeployAdapter,
	type GitOpsPolicyEvaluator,
} from './r03-f05-gitops-versioning';
import {
	F05BridgeScopeSchema,
	F05BridgeProfileSchema,
	F05BridgePrincipalSchema,
	F05ShadowEvidenceSchema,
	type F05BridgeScope,
	type F05BridgeProfile,
	type F05NativeAction,
	type F05NativeAuthority,
	type F05Governance,
	type F05ImportRequest,
	type F05ShadowEvidence,
} from './r03-f05-native-bridge';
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
const Action = z.enum([
	'create',
	'read',
	'promote',
	'rollback',
	'deploy',
	'export',
	'import',
	'review',
]);
const Key = z
	.object({ keyId: Digest, pem: z.string().max(512), expiresAtMs: z.number().int().positive() })
	.strict();
const Transport = z
	.object({ base: Url, tokenEnv: Env, keys: z.array(Key).min(1).max(20) })
	.strict();
const Binding = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		workflowId: Ref,
		bridgeTokenEnv: Env,
		profile: F05BridgeProfileSchema,
		grants: z
			.array(
				z
					.object({
						actorId: Ref,
						actions: z.array(Action).min(1).max(8),
						environments: z.array(z.enum(['staging', 'production'])).max(2),
					})
					.strict(),
			)
			.max(1000),
	})
	.strict();
const Config = z
	.object({
		revisionPrivateKeyEnv: Env,
		bridgePrivateKeyEnv: Env,
		encryptionKeyEnv: Env,
		revisionKeys: z.array(Key).min(1).max(50),
		policy: Transport,
		deploy: Transport,
		shadowEvidence: Transport.optional(),
		automatedWorkers: z.array(F05BridgePrincipalSchema).max(200).default([]),
		bindings: z.array(Binding).max(200),
	})
	.strict();
const Signed = z
	.object({
		body: z
			.object({
				service: z.enum(['policy', 'deploy']),
				principal: F05BridgePrincipalSchema,
				scope: F05BridgeScopeSchema,
				purpose: Ref,
				requestDigest: Digest,
				keyId: Digest,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signature: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
const ShadowResult = F05ShadowEvidenceSchema.extend({
	sampleCount: z.literal(1000),
	externalWrites: z.literal(0),
	passRateBps: z.number().int().min(5000).max(10000),
	passThresholdBps: z.number().int().min(5000).max(10000),
	promotionEligible: z.literal(true),
}).strict();
const ShadowWire = z
	.object({
		body: z
			.object({
				principal: F05BridgePrincipalSchema,
				workspaceId: Ref,
				workflowId: Ref,
				purpose: z.literal('evaluation/read'),
				requestDigest: Digest,
				keyId: Digest,
				expiresAtMs: z.number().int().positive(),
				result: ShadowResult,
			})
			.strict(),
		signature: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
const Checks = z
	.object({
		checks: z
			.array(
				z
					.object({
						name: z.enum(['schema', 'lint', 'security']),
						passed: z.boolean(),
						artifactDigest: Digest,
					})
					.strict(),
			)
			.length(3),
		contentDigest: Digest,
	})
	.strict();
const Decision = z.object({ allowed: z.boolean() }).strict();
const ReviewDecision = z
	.object({ allowed: z.boolean(), revisionDigest: Digest, reviewDigest: Digest })
	.strict();
const Deployment = z
	.object({
		operationId: Ref,
		promotionId: Ref,
		environment: z.enum(['staging', 'production']),
		revisionDigest: Digest,
		applied: z.literal(true),
		receiptId: Ref,
	})
	.strict();
const denied = () =>
	new GitOpsVersioningError(
		403,
		'GITOPS_NATIVE_DENIED',
		'Native GitOps authorization or evidence denied.',
	);
const unavailable = () =>
	new GitOpsVersioningError(
		503,
		'GITOPS_NATIVE_UNAVAILABLE',
		'Native policy or deploy authority unavailable.',
	);
const digest = (v: unknown) => digestHex(canonicalNrj8nJson(v));
async function readJson(response: Response) {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const item = await reader.read();
			if (item.done) break;
			size += item.value.length;
			if (size > 2 * 1024 * 1024) {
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
/** Native authenticated scope plus separately trusted R22/DLP/policy and
 * deployment service evidence. No private key or raw workflow is exposed to
 * arbitrary hosts, and no caller-provided passed flag acts as policy. */
export class ConfiguredF05NativeAuthority implements F05NativeAuthority {
	readonly revisionKey: KeyObject;
	readonly bridgeKey: KeyObject;
	readonly encryptionKey: string;
	private readonly config: z.infer<typeof Config>;
	private readonly revisions = new Map<string, KeyObject>();
	private readonly policyKeys = new Map<string, KeyObject>();
	private readonly deploymentKeys = new Map<string, KeyObject>();
	private readonly shadowKeys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly readSecret: (name: string) => string | undefined,
		private readonly nativeAuthorize: (
			p: GitOpsPrincipal,
			s: F05BridgeScope,
			action: F05NativeAction,
			environment?: GitOpsEnvironment,
		) => Promise<boolean>,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const revisionPem = readSecret(this.config.revisionPrivateKeyEnv),
			bridgePem = readSecret(this.config.bridgePrivateKeyEnv),
			encryption = readSecret(this.config.encryptionKeyEnv);
		if (!revisionPem || !bridgePem || !encryption || !/^[a-f0-9]{64}$/i.test(encryption))
			throw unavailable();
		this.revisionKey = createPrivateKey(revisionPem);
		this.bridgeKey = createPrivateKey(bridgePem);
		this.encryptionKey = encryption;
		const revisionId = publicKeyId(createPublicKey(this.revisionKey)),
			bridgeId = publicKeyId(createPublicKey(this.bridgeKey));
		if (revisionId === bridgeId) throw unavailable();
		const seen = new Map<string, string>([[bridgeId, 'bridge']]);
		for (const [scope, records, map] of [
			['revision', this.config.revisionKeys, this.revisions],
			['policy', this.config.policy.keys, this.policyKeys],
			['deploy', this.config.deploy.keys, this.deploymentKeys],
			['shadow', this.config.shadowEvidence?.keys ?? [], this.shadowKeys],
		] as const) {
			for (const k of records) {
				if (map.has(k.keyId) || !k.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw unavailable();
				const p = createPublicKey(k.pem);
				if (publicKeyId(p) !== k.keyId || seen.has(k.keyId)) throw unavailable();
				seen.set(k.keyId, scope);
				map.set(k.keyId, p);
			}
		}
		if (!this.resolveRevisionKeySync(revisionId)) throw unavailable();
		const scopes = this.config.bindings.map((b) =>
			digest([b.tenantId, b.workspaceId, b.workflowId]),
		);
		if (
			new Set(scopes).size !== scopes.length ||
			this.config.bindings.some(
				(b) =>
					b.tenantId !== b.workspaceId ||
					new Set(b.grants.map((g) => g.actorId)).size !== b.grants.length,
			)
		)
			throw unavailable();
		this.validateAutomatedWorkers();
	}
	private validateAutomatedWorkers() {
		const workers = this.config.automatedWorkers;
		if (new Set(workers.map((worker) => worker.tenantId)).size !== workers.length)
			throw unavailable();
		for (const worker of workers) {
			const bindings = this.config.bindings.filter((b) => b.tenantId === worker.tenantId);
			if (bindings.length === 0) throw unavailable();
			for (const binding of bindings) {
				const grant = binding.grants.find((g) => g.actorId === worker.actorId);
				const required = new Set(
					binding.grants
						.filter((g) => g.actions.includes('promote') || g.actions.includes('rollback'))
						.flatMap((g) => g.environments),
				);
				if (
					!grant ||
					!grant.actions.includes('read') ||
					!grant.actions.includes('deploy') ||
					grant.environments.length === 0 ||
					[...required].some((e) => !grant.environments.includes(e))
				)
					throw unavailable();
			}
		}
	}
	configuredWorkers(): GitOpsPrincipal[] {
		return this.config.automatedWorkers.map((worker) => ({
			tenantId: worker.tenantId,
			actorId: worker.actorId,
		}));
	}
	private binding(p: GitOpsPrincipal, s: F05BridgeScope) {
		return this.config.bindings.find(
			(b) =>
				b.tenantId === p.tenantId &&
				b.workspaceId === s.workspaceId &&
				b.workflowId === s.workflowId,
		);
	}
	authenticateBridge(p: GitOpsPrincipal, s: F05BridgeScope, token: string) {
		const b = this.binding(p, s),
			secret = b && this.readSecret(b.bridgeTokenEnv);
		if (
			!b ||
			!b.grants.some((g) => g.actorId === p.actorId) ||
			!secret ||
			secret.length < 32 ||
			!token ||
			token.length > 8192 ||
			!timingSafeEqual(Buffer.from(digestHex(secret), 'hex'), Buffer.from(digestHex(token), 'hex'))
		)
			throw denied();
	}
	async authorize(
		p: GitOpsPrincipal,
		s: F05BridgeScope,
		action: F05NativeAction,
		environment?: GitOpsEnvironment,
	) {
		const b = this.binding(p, s),
			grant = b?.grants.find((g) => g.actorId === p.actorId);
		return (
			!!grant &&
			grant.actions.includes(action) &&
			(environment === undefined || grant.environments.includes(environment)) &&
			(await this.nativeAuthorize(p, s, action, environment))
		);
	}
	async canDispatchTenant(p: GitOpsPrincipal) {
		for (const b of this.config.bindings) {
			if (b.tenantId !== p.tenantId || b.workspaceId !== p.tenantId) continue;
			const grant = b.grants.find(
				(g) =>
					g.actorId === p.actorId && g.actions.includes('deploy') && g.actions.includes('read'),
			);
			if (!grant) continue;
			for (const env of grant.environments) {
				const scope = { workspaceId: b.workspaceId, workflowId: b.workflowId };
				if (
					(await this.nativeAuthorize(p, scope, 'deploy', env)) &&
					(await this.nativeAuthorize(p, scope, 'read', env))
				)
					return true;
			}
		}
		return false;
	}
	async profile(p: GitOpsPrincipal, s: F05BridgeScope) {
		const b = this.binding(p, s);
		return await Promise.resolve(b?.grants.some((g) => g.actorId === p.actorId) ? b.profile : null);
	}
	private resolveRevisionKeySync(id: string) {
		return this.config.revisionKeys.some((k) => k.keyId === id && k.expiresAtMs > Date.now())
			? (this.revisions.get(id) ?? null)
			: null;
	}
	resolveRevisionKey = async (id: string) => await Promise.resolve(this.resolveRevisionKeySync(id));
	private secret(env: string) {
		const v = this.readSecret(env);
		if (
			!v ||
			v.length > 8192 ||
			Array.from(v).some((c) => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)
		)
			throw unavailable();
		return v;
	}
	private async request(
		service: 'policy' | 'deploy',
		p: GitOpsPrincipal,
		s: F05BridgeScope,
		purpose: string,
		request: unknown,
		signal?: AbortSignal,
	) {
		if (!this.binding(p, s) || signal?.aborted) throw denied();
		const bound = this.config[service],
			map = service === 'policy' ? this.policyKeys : this.deploymentKeys,
			ctrl = new AbortController(),
			timeout = setTimeout(() => ctrl.abort(), service === 'policy' ? 5000 : 15000),
			aborted = () => ctrl.abort(),
			requestDigest = digest(request);
		signal?.addEventListener('abort', aborted, { once: true });
		if (signal?.aborted) aborted();
		try {
			const response = await this.transport(bound.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: {
					Authorization: 'Bearer ' + this.secret(bound.tokenEnv),
					'Cache-Control': 'no-store',
					'Content-Type': 'application/json',
					Accept: 'application/json',
				},
				body: canonicalNrj8nJson({ principal: p, scope: s, request }),
				redirect: 'error',
				signal: ctrl.signal,
			});
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const raw = Signed.parse(await readJson(response)),
				b = raw.body,
				signer = map.get(b.keyId);
			if (
				!signer ||
				!bound.keys.some((k) => k.keyId === b.keyId && k.expiresAtMs > Date.now()) ||
				b.service !== service ||
				b.purpose !== purpose ||
				b.requestDigest !== requestDigest ||
				digest(b.principal) !== digest(p) ||
				digest(b.scope) !== digest(s) ||
				b.expiresAtMs <= Date.now() ||
				b.expiresAtMs > Date.now() + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f05-native-v1', b])),
					signer,
					Buffer.from(raw.signature, 'hex'),
				)
			)
				throw denied();
			return b.result;
		} catch (error) {
			if (error instanceof GitOpsVersioningError) throw error;
			throw unavailable();
		} finally {
			clearTimeout(timeout);
			signal?.removeEventListener('abort', aborted);
		}
	}
	async verifyShadowEvidence(p: GitOpsPrincipal, s: F05BridgeScope, evidence: F05ShadowEvidence) {
		const bound = this.config.shadowEvidence;
		if (!bound || !this.binding(p, s)) return false;
		const ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), 5000);
		try {
			const response = await this.transport(bound.base.replace(/\/$/, '') + '/evaluation/read', {
				method: 'POST',
				headers: {
					Authorization: 'Bearer ' + this.secret(bound.tokenEnv),
					Accept: 'application/json',
					'Content-Type': 'application/json',
					'Cache-Control': 'no-store',
				},
				body: canonicalNrj8nJson({ principal: p, scope: s, request: evidence }),
				redirect: 'error',
				signal: ctrl.signal,
			});
			if (!response.ok) return false;
			const wire = ShadowWire.parse(await readJson(response)),
				b = wire.body,
				r = b.result,
				key = this.shadowKeys.get(b.keyId);
			if (
				!key ||
				!bound.keys.some((k) => k.keyId === b.keyId && k.expiresAtMs > Date.now()) ||
				digest(b.principal) !== digest(p) ||
				b.workspaceId !== s.workspaceId ||
				b.workflowId !== s.workflowId ||
				b.requestDigest !== digest(evidence) ||
				b.expiresAtMs <= Date.now() ||
				b.expiresAtMs > Date.now() + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f46-evidence-v1', b])),
					key,
					Buffer.from(wire.signature, 'hex'),
				)
			)
				return false;
			return (
				digest({
					runId: r.runId,
					evidenceDigest: r.evidenceDigest,
					snapshotDigest: r.snapshotDigest,
					baselineRevision: r.baselineRevision,
					candidateRevision: r.candidateRevision,
					summaryDigest: r.summaryDigest,
				}) === digest(evidence) && r.passRateBps >= r.passThresholdBps
			);
		} catch {
			return false;
		} finally {
			clearTimeout(timer);
		}
	}
	policy: GitOpsPolicyEvaluator = async (_db, p, workflowId, definition) => {
		const s = { workspaceId: p.tenantId, workflowId },
			contentDigest = digest(definition),
			raw = Checks.parse(
				await this.request('policy', p, s, 'workflow/verify', { contentDigest, definition }),
			);
		if (raw.contentDigest !== contentDigest) throw denied();
		return raw.checks;
	};
	async exportAllowed(
		p: GitOpsPrincipal,
		s: F05BridgeScope,
		request: Parameters<F05NativeAuthority['exportAllowed']>[2],
	) {
		const profile = await this.profile(p, s);
		if (
			!profile ||
			profile.repository !== request.repository ||
			profile.artifactPath !== request.artifactPath ||
			digest(request.definition) !== request.contentDigest
		)
			return false;
		return Decision.parse(await this.request('policy', p, s, 'workflow/export-authorize', request))
			.allowed;
	}
	async importAllowed(
		p: GitOpsPrincipal,
		s: F05BridgeScope,
		profile: F05BridgeProfile,
		request: F05ImportRequest,
	) {
		const current = await this.profile(p, s);
		if (
			!current ||
			digest(current) !== digest(profile) ||
			digest(request.definition) !== request.contentDigest
		)
			return false;
		return Decision.parse(
			await this.request('policy', p, s, 'workflow/import-authorize', {
				repository: profile.repository,
				artifactPath: profile.artifactPath,
				...request,
			}),
		).allowed;
	}
	async reviewAllowed(
		p: GitOpsPrincipal,
		s: F05BridgeScope,
		governance: F05Governance,
		revision: { contentDigest: string; definition: Record<string, unknown> },
		phase: 'queue' | 'deploy',
	) {
		const profile = await this.profile(p, s);
		if (
			!profile ||
			governance.repository !== profile.repository ||
			governance.artifactPath !== profile.artifactPath ||
			digest(revision.definition) !== revision.contentDigest
		)
			return false;
		// Independent policy service must fetch the current GitHub PR/head,
		// reviewer/author and pinned preview-check results and verify exact
		// artifact bytes/content and R22 workflow promotion authorization.
		const result = ReviewDecision.parse(
			await this.request('policy', p, s, 'workflow/review-authorize', {
				governance,
				revision,
				phase,
				profile,
			}),
		);
		return (
			Object.is(result.allowed, true) &&
			result.revisionDigest === governance.revisionDigest &&
			result.reviewDigest === governance.reviewDigest
		);
	}
	deploy: GitOpsDeployAdapter = async (request) => {
		const { signal, ...input } = request,
			p = request.principal,
			s = { workspaceId: p.tenantId, workflowId: request.manifest.workflowId };
		const result = Deployment.parse(
			await this.request('deploy', p, s, 'workflow/apply-cas', input, signal),
		);
		if (
			result.operationId !== request.operationId ||
			result.promotionId !== request.promotionId ||
			result.revisionDigest !== request.revisionDigest ||
			result.environment !== request.environment
		)
			throw denied();
		return result;
	};
}
