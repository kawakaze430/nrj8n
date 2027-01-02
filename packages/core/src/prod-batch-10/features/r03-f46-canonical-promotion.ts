import {
	createHash,
	createPrivateKey,
	createPublicKey,
	sign,
	verify,
	timingSafeEqual,
	type KeyObject,
} from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	ShadowEvalError,
	ShadowPromotionEvidenceSchema,
	ShadowMeasuredEvidenceSchema,
	ShadowCanonicalQueueSchema,
	ShadowCanonicalStatusSchema,
	type ShadowCanonicalPromotionAuthority,
	type ShadowCanonicalPromotionRequest,
	type ShadowMeasuredEvidence,
} from './r03-f46-shadow-eval';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Sha = z.string().regex(/^[a-f0-9]{40}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/),
	Sig = z.string().regex(/^[a-f0-9]{128}$/);
const Principal = z.object({ tenantId: Ref, actorId: Ref }).strict();
type Principal = z.infer<typeof Principal>;
const Scope = z.object({ workspaceId: Ref, workflowId: Ref }).strict();
type Scope = z.infer<typeof Scope>;
const Url = z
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
	.object({ keyId: Digest, pem: z.string().max(512), expiresAtMs: z.number().int().positive() })
	.strict();
const Transport = z
	.object({ base: Url, tokenEnv: Env, keys: z.array(Key).min(1).max(20) })
	.strict();
export const ShadowPromotionConfigSchema = z
	.object({ review: Transport, gitops: Transport, evidencePrivateKeyEnv: Env })
	.strict();
type Config = z.infer<typeof ShadowPromotionConfigSchema>;
const Review = z
	.object({
		repository: z.string().regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/),
		pullNumber: z.number().int().positive(),
		baseCommit: Sha,
		headCommit: Sha,
		artifactDigest: Digest,
		approvedReviewerIds: z.array(z.number().int().positive()).min(1).max(100),
		requiredChecks: z
			.array(
				z
					.object({
						name: z.string().min(1).max(128),
						appId: z.number().int().positive(),
						success: z.boolean(),
					})
					.strict(),
			)
			.min(1)
			.max(30),
		approved: z.literal(true),
		observedAtMs: z.number().int().positive(),
	})
	.strict();
const Reviewed = z
	.object({ allowed: z.literal(true), reviewDigest: Digest, review: Review })
	.strict();
const ReviewWire = z
	.object({
		body: z
			.object({
				principal: Principal,
				scope: Scope,
				purpose: z.literal('shadow/review-authorize'),
				requestDigest: Digest,
				keyId: Digest,
				expiresAtMs: z.number().int().positive(),
				result: Reviewed,
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const BridgeBinding = z
	.object({ tenantId: Ref, actorId: Ref, workspaceId: Ref, workflowId: Ref, keyId: Digest })
	.strict();
const MetadataWire = z
	.object({
		body: BridgeBinding.extend({
			requestDigest: Digest,
			revisionId: Ref,
			revisionDigest: Digest,
			contentDigest: Digest,
			expiresAtMs: z.number().int().positive(),
		}).strict(),
		signature: Sig,
	})
	.strict();
const QueueWire = z
	.object({
		body: BridgeBinding.extend({
			operationRef: Ref,
			requestDigest: Digest,
			promotionId: Ref,
			revisionDigest: Digest,
			status: z.literal('queued'),
		}).strict(),
		signature: Sig,
	})
	.strict();
const StatusWire = z
	.object({
		body: BridgeBinding.extend({
			requestDigest: Digest,
			promotionId: Ref,
			operationRef: Ref,
			revisionDigest: Digest,
			expectedActiveDigest: Digest,
			environment: z.literal('production'),
			action: z.literal('promote'),
			status: z.enum(['queued', 'applied']),
			receiptDigest: Digest.nullable(),
			currentActiveDigest: Digest.nullable(),
			pendingPromotionId: Ref.nullable(),
			shadowEvidenceDigest: Digest,
			expiresAtMs: z.number().int().positive(),
		}).strict(),
		signature: Sig,
	})
	.strict();
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const publicId = (k: KeyObject) => {
	if (k.type !== 'public' || k.asymmetricKeyType !== 'ed25519') throw unavailable();
	return createHash('sha256')
		.update(k.export({ type: 'spki', format: 'der' }))
		.digest('hex');
};
const denied = () =>
	new ShadowEvalError(
		403,
		'SHADOW_CANONICAL_PROMOTION_DENIED',
		'Canonical reviewed promotion denied.',
	);
const unavailable = () =>
	new ShadowEvalError(
		503,
		'SHADOW_CANONICAL_PROMOTION_UNAVAILABLE',
		'Canonical promotion or review authority unavailable.',
	);
const reviewHash = (r: z.infer<typeof Review>) =>
	hash({
		repository: r.repository,
		pullNumber: r.pullNumber,
		baseCommit: r.baseCommit,
		headCommit: r.headCommit,
		artifactDigest: r.artifactDigest,
		approvedReviewerIds: r.approvedReviewerIds,
		requiredChecks: r.requiredChecks,
		approved: r.approved,
	});
async function readJson(response: Response) {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const row = await reader.read();
			if (row.done) break;
			size += row.value.length;
			if (size > 2 * 1024 * 1024) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(row.value);
		}
	} finally {
		reader.releaseLock();
	}
	return JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
	) as unknown;
}
/** F46 may request a production promotion only with the exact durable measured
 * evidence and independently approved review. F05 is the only deployment owner. */
export class ConfiguredShadowCanonicalPromotion implements ShadowCanonicalPromotionAuthority {
	private readonly reviewKeys = new Map<string, KeyObject>();
	private readonly gitopsKeys = new Map<string, KeyObject>();
	private readonly evidenceKey: KeyObject;
	private readonly evidenceKeyId: string;
	constructor(
		private readonly config: Config,
		private readonly secret: (name: string) => string | undefined,
		private readonly authorize: (p: Principal, w: string) => Promise<boolean>,
		private readonly transport: typeof fetch,
		alreadyTrusted: ReadonlySet<string>,
	) {
		const raw = secret(config.evidencePrivateKeyEnv);
		if (!raw) throw unavailable();
		this.evidenceKey = createPrivateKey(raw);
		this.evidenceKeyId = publicId(createPublicKey(this.evidenceKey));
		const all = new Set(alreadyTrusted);
		if (all.has(this.evidenceKeyId)) throw unavailable();
		all.add(this.evidenceKeyId);
		for (const [records, map] of [
			[config.review.keys, this.reviewKeys],
			[config.gitops.keys, this.gitopsKeys],
		] as const) {
			for (const record of records) {
				if (all.has(record.keyId) || !record.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw unavailable();
				const key = createPublicKey(record.pem);
				if (publicId(key) !== record.keyId) throw unavailable();
				all.add(record.keyId);
				map.set(record.keyId, key);
			}
		}
	}
	private checkKey(service: 'review' | 'gitops', id: string) {
		const keys = service === 'review' ? this.reviewKeys : this.gitopsKeys;
		return this.config[service].keys.some((k) => k.keyId === id && k.expiresAtMs > Date.now())
			? keys.get(id)
			: undefined;
	}
	private verify(
		service: 'review' | 'gitops',
		purpose: string,
		body: Record<string, unknown>,
		signature: string,
		id: string,
	) {
		const key = this.checkKey(service, id);
		if (
			!key ||
			!verify(
				null,
				Buffer.from(canonicalNrj8nJson([purpose, body])),
				key,
				Buffer.from(signature, 'hex'),
			)
		)
			throw denied();
	}
	private scope(p: Principal, r: ShadowCanonicalPromotionRequest) {
		return { workspaceId: p.tenantId, workflowId: r.workflowId };
	}
	private checkEvidence(r: ShadowCanonicalPromotionRequest) {
		const e = ShadowPromotionEvidenceSchema.parse(r.shadow),
			m = r.summary;
		if (
			!m.promotionEligible ||
			m.externalWrites !== 0 ||
			m.sampleCount !== 1000 ||
			hash(m) !== e.summaryDigest ||
			e.baselineRevision === e.candidateRevision ||
			!Ref.safeParse(r.operationRef).success
		)
			throw denied();
	}
	private async request(
		service: 'review' | 'gitops',
		p: Principal,
		s: Scope,
		purpose: string,
		request: Record<string, unknown>,
		flat = false,
	) {
		const config = this.config[service],
			token = this.secret(config.tokenEnv);
		if (!token || !/^[!-~]{32,8192}$/.test(token)) throw unavailable();
		const ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), service === 'review' ? 5000 : 15000);
		try {
			const body = flat
				? { principal: p, scope: s, ...request }
				: { principal: p, scope: s, request };
			const response = await this.transport(config.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: {
					Authorization: 'Bearer ' + token,
					Accept: 'application/json',
					'Content-Type': 'application/json',
					'Cache-Control': 'no-store',
				},
				body: canonicalNrj8nJson(body),
				redirect: 'error',
				signal: ctrl.signal,
			});
			if (response.status === 403 || response.status === 404) throw denied();
			if (!response.ok) throw unavailable();
			return await readJson(response);
		} catch (e) {
			if (e instanceof ShadowEvalError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	private exactBridge(p: Principal, s: Scope, b: z.infer<typeof BridgeBinding>) {
		if (
			b.tenantId !== p.tenantId ||
			b.actorId !== p.actorId ||
			b.workspaceId !== s.workspaceId ||
			b.workflowId !== s.workflowId
		)
			throw denied();
	}
	private fresh(expiry: number) {
		if (expiry <= Date.now() || expiry > Date.now() + 300000) throw denied();
	}
	async queue(p: Principal, r: ShadowCanonicalPromotionRequest) {
		this.checkEvidence(r);
		if (!(await this.authorize(p, r.workflowId))) throw denied();
		const s = this.scope(p, r),
			metadataRequest = { revisionDigest: r.shadow.candidateRevision };
		const meta = MetadataWire.parse(
			await this.request('gitops', p, s, 'revision/metadata', metadataRequest, true),
		);
		this.exactBridge(p, s, meta.body);
		this.fresh(meta.body.expiresAtMs);
		this.verify(
			'gitops',
			'f05-canonical-revision-metadata-v1',
			meta.body,
			meta.signature,
			meta.body.keyId,
		);
		if (
			meta.body.requestDigest !== hash(metadataRequest) ||
			meta.body.revisionDigest !== r.shadow.candidateRevision
		)
			throw denied();
		const reviewRequest = {
			operationRef: r.operationRef,
			shadow: r.shadow,
			summary: r.summary,
			revisionId: meta.body.revisionId,
			contentDigest: meta.body.contentDigest,
		};
		const review = ReviewWire.parse(
				await this.request('review', p, s, 'shadow/review-authorize', reviewRequest),
			),
			b = review.body,
			decision = b.result;
		this.fresh(b.expiresAtMs);
		this.verify('review', 'nrj8n-f46-review-v1', b, review.signature, b.keyId);
		if (
			hash(b.principal) !== hash(p) ||
			hash(b.scope) !== hash(s) ||
			b.requestDigest !== hash(reviewRequest) ||
			decision.reviewDigest !== reviewHash(decision.review) ||
			Math.abs(Date.now() - decision.review.observedAtMs) > 60000
		)
			throw denied();
		const request = {
			operationRef: r.operationRef,
			revisionId: meta.body.revisionId,
			revisionDigest: r.shadow.candidateRevision,
			expectedActiveDigest: r.shadow.baselineRevision,
			reviewDigest: decision.reviewDigest,
			review: decision.review,
			shadow: r.shadow,
		};
		const queued = QueueWire.parse(await this.request('gitops', p, s, 'promotion/queue', request));
		this.exactBridge(p, s, queued.body);
		this.verify(
			'gitops',
			'f53-canonical-promotion-v1',
			queued.body,
			queued.signature,
			queued.body.keyId,
		);
		const identity = {
			operationRef: request.operationRef,
			revisionId: request.revisionId,
			revisionDigest: request.revisionDigest,
			expectedActiveDigest: request.expectedActiveDigest,
			reviewDigest: request.reviewDigest,
			shadow: request.shadow,
		};
		if (
			queued.body.requestDigest !== hash(identity) ||
			queued.body.operationRef !== r.operationRef ||
			queued.body.revisionDigest !== r.shadow.candidateRevision
		)
			throw denied();
		return ShadowCanonicalQueueSchema.parse({
			promotionId: queued.body.promotionId,
			operationRef: r.operationRef,
			revisionDigest: r.shadow.candidateRevision,
			shadowEvidenceDigest: r.shadow.evidenceDigest,
			status: 'queued',
		});
	}
	async status(p: Principal, r: ShadowCanonicalPromotionRequest, promotionId: string) {
		this.checkEvidence(r);
		if (!(await this.authorize(p, r.workflowId))) throw denied();
		const s = this.scope(p, r),
			request = {
				promotionId,
				operationRef: r.operationRef,
				revisionDigest: r.shadow.candidateRevision,
				expectedActiveDigest: r.shadow.baselineRevision,
				shadowEvidenceDigest: r.shadow.evidenceDigest,
			};
		const wire = StatusWire.parse(await this.request('gitops', p, s, 'promotion/status', request));
		this.exactBridge(p, s, wire.body);
		this.fresh(wire.body.expiresAtMs);
		this.verify(
			'gitops',
			'f05-canonical-promotion-status-v1',
			wire.body,
			wire.signature,
			wire.body.keyId,
		);
		const b = wire.body;
		if (
			b.requestDigest !== hash(request) ||
			b.promotionId !== promotionId ||
			b.operationRef !== r.operationRef ||
			b.revisionDigest !== r.shadow.candidateRevision ||
			b.expectedActiveDigest !== r.shadow.baselineRevision ||
			b.shadowEvidenceDigest !== r.shadow.evidenceDigest ||
			(b.status === 'applied') !== (b.receiptDigest !== null)
		)
			throw denied();
		return ShadowCanonicalStatusSchema.parse({
			promotionId: b.promotionId,
			operationRef: b.operationRef,
			revisionDigest: b.revisionDigest,
			expectedActiveDigest: b.expectedActiveDigest,
			environment: b.environment,
			action: b.action,
			status: b.status,
			receiptDigest: b.receiptDigest,
			currentActiveDigest: b.currentActiveDigest,
			pendingPromotionId: b.pendingPromotionId,
			shadowEvidenceDigest: b.shadowEvidenceDigest,
		});
	}
	authenticateEvidence(token: string, envName: string) {
		const secret = this.secret(envName);
		if (
			!secret ||
			secret.length < 32 ||
			token.length > 8192 ||
			!timingSafeEqual(
				createHash('sha256').update(secret).digest(),
				createHash('sha256').update(token).digest(),
			)
		)
			throw denied();
	}
	signEvidence(
		p: Principal,
		s: Scope,
		request: z.infer<typeof ShadowPromotionEvidenceSchema>,
		result: ShadowMeasuredEvidence,
	) {
		const body = {
			principal: p,
			...s,
			purpose: 'evaluation/read',
			requestDigest: hash(request),
			keyId: this.evidenceKeyId,
			expiresAtMs: Date.now() + 60000,
			result: ShadowMeasuredEvidenceSchema.parse(result),
		};
		return {
			body,
			signature: sign(
				null,
				Buffer.from(canonicalNrj8nJson(['nrj8n-f46-evidence-v1', body])),
				this.evidenceKey,
			).toString('hex'),
		};
	}
}
