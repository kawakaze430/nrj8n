import { sign, createPublicKey, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson, Nrj8nMutationCoordinator, type Nrj8nJson } from '../db/nrj8n-mutation';
import type { SqlQueryExecutor } from '../db/postgres-repository';
import {
	createGitOpsRevisionTransaction,
	queueGitOpsPromotionTransaction,
	readVerifiedGitOpsRevision,
	readVerifiedGitOpsRevisionById,
	listGitOpsRevisionMetadata,
	readGitOpsEnvironment,
	readGitOpsPromotionMetadata,
	readGitOpsPromotionEvidence,
	dispatchGitOpsPromotion,
	GitOpsVersioningError,
	type GitOpsAuthorizer,
	type GitOpsPolicyEvaluator,
	type GitOpsKeyResolver,
	type GitOpsEnvironment,
	type GitOpsPrincipal,
	type GitOpsDeployAdapter,
	CreateGitOpsVersionSchema,
	UpdateGitOpsVersionSchema,
} from './r03-f05-gitops-versioning';
import { digestHex, publicKeyId } from './r03-f05-manifest';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Sha = z.string().regex(/^[a-f0-9]{40}$/),
	Key = z.string().min(1).max(255);
export const F05BridgeScopeSchema = z.object({ workspaceId: Ref, workflowId: Ref }).strict();
export type F05BridgeScope = z.infer<typeof F05BridgeScopeSchema>;
export const F05BridgePrincipalSchema = z.object({ tenantId: Ref, actorId: Ref }).strict();
const Repository = z.string().regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/),
	Artifact = z.string().regex(/^workflows\/[A-Za-z0-9_-]{1,160}\.(yaml|ts)$/);
export const F05ReviewSchema = z
	.object({
		repository: Repository,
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
export type F05Review = z.infer<typeof F05ReviewSchema>;
export const F05BridgeProfileSchema = z
	.object({
		repository: Repository,
		artifactPath: Artifact,
		requesterProviderId: z.number().int().positive(),
		allowedReviewerIds: z.array(z.number().int().positive()).min(1).max(100),
		minimumApprovals: z.number().int().min(1).max(10),
		requiredChecks: z
			.array(
				z.object({ name: z.string().min(1).max(128), appId: z.number().int().positive() }).strict(),
			)
			.min(1)
			.max(30),
	})
	.strict();
export type F05BridgeProfile = z.infer<typeof F05BridgeProfileSchema>;
export const F05BridgeReadSchema = z
	.object({
		principal: F05BridgePrincipalSchema,
		scope: F05BridgeScopeSchema,
		revisionDigest: Digest,
	})
	.strict();
export const F05BridgeExportSchema = z
	.object({
		principal: F05BridgePrincipalSchema,
		scope: F05BridgeScopeSchema,
		repository: Repository,
		artifactPath: Artifact,
		revisionDigest: Digest,
		contentDigest: Digest,
	})
	.strict();
export const F05ShadowEvidenceSchema = z
	.object({
		runId: Ref,
		evidenceDigest: Digest,
		snapshotDigest: Digest,
		baselineRevision: Digest,
		candidateRevision: Digest,
		summaryDigest: Digest,
	})
	.strict();
export type F05ShadowEvidence = z.infer<typeof F05ShadowEvidenceSchema>;
export const F05BridgeStatusSchema = z
	.object({
		principal: F05BridgePrincipalSchema,
		scope: F05BridgeScopeSchema,
		request: z
			.object({
				promotionId: Ref,
				operationRef: Ref,
				revisionDigest: Digest,
				expectedActiveDigest: Digest.nullable(),
				shadowEvidenceDigest: Digest.optional(),
			})
			.strict(),
	})
	.strict();
export const F05BridgePromotionSchema = z
	.object({
		principal: F05BridgePrincipalSchema,
		scope: F05BridgeScopeSchema,
		request: z
			.object({
				operationRef: Ref,
				revisionId: Ref,
				revisionDigest: Digest,
				expectedActiveDigest: Digest.nullable(),
				reviewDigest: Digest,
				review: F05ReviewSchema,
				shadow: F05ShadowEvidenceSchema.optional(),
			})
			.strict(),
	})
	.strict();
export const F05BridgeImportSchema = z
	.object({
		principal: F05BridgePrincipalSchema,
		scope: F05BridgeScopeSchema,
		request: z
			.object({
				operationRef: Ref,
				parentRevisionDigest: Digest,
				sourceCommit: Sha,
				artifactDigest: Digest,
				definition: z.record(z.string(), z.unknown()),
				contentDigest: Digest,
			})
			.strict(),
	})
	.strict();
export type F05PromotionRequest = z.infer<typeof F05BridgePromotionSchema>['request'];
export type F05ImportRequest = z.infer<typeof F05BridgeImportSchema>['request'];
export const F05GovernanceSchema = z
	.object({
		action: z.enum(['promote', 'rollback']).default('promote'),
		operationRef: Ref,
		revisionDigest: Digest,
		reviewDigest: Digest,
		review: F05ReviewSchema,
		repository: Repository,
		artifactPath: Artifact,
		shadow: F05ShadowEvidenceSchema.optional(),
	})
	.strict();
export type F05Governance = z.infer<typeof F05GovernanceSchema>;
export type F05NativeAction =
	| 'create'
	| 'read'
	| 'promote'
	| 'rollback'
	| 'deploy'
	| 'export'
	| 'import'
	| 'review';
export interface F05NativeAuthority {
	authorize(
		principal: GitOpsPrincipal,
		scope: F05BridgeScope,
		action: F05NativeAction,
		environment?: GitOpsEnvironment,
	): Promise<boolean>;
	policy: GitOpsPolicyEvaluator;
	resolveRevisionKey: GitOpsKeyResolver;
	profile(principal: GitOpsPrincipal, scope: F05BridgeScope): Promise<F05BridgeProfile | null>;
	exportAllowed(
		principal: GitOpsPrincipal,
		scope: F05BridgeScope,
		request: {
			revisionDigest: string;
			contentDigest: string;
			repository: string;
			artifactPath: string;
			definition: Record<string, unknown>;
		},
	): Promise<boolean>;
	importAllowed(
		principal: GitOpsPrincipal,
		scope: F05BridgeScope,
		profile: F05BridgeProfile,
		request: F05ImportRequest,
	): Promise<boolean>;
	reviewAllowed(
		principal: GitOpsPrincipal,
		scope: F05BridgeScope,
		governance: F05Governance,
		revision: { contentDigest: string; definition: Record<string, unknown> },
		phase: 'queue' | 'deploy',
	): Promise<boolean>;
	verifyShadowEvidence?(
		principal: GitOpsPrincipal,
		scope: F05BridgeScope,
		evidence: F05ShadowEvidence,
	): Promise<boolean>;
	deploy: GitOpsDeployAdapter;
}
const digest = (v: unknown) => digestHex(canonicalNrj8nJson(v));
const denied = () =>
	new GitOpsVersioningError(
		403,
		'GITOPS_BRIDGE_DENIED',
		'Native canonical GitOps scope or policy denied.',
	);
const conflict = () =>
	new GitOpsVersioningError(
		409,
		'GITOPS_BRIDGE_CONFLICT',
		'Native GitOps revision or review evidence mismatch.',
	);
const json = (v: unknown) => JSON.parse(canonicalNrj8nJson(v)) as Nrj8nJson;
const binding = (p: GitOpsPrincipal, s: F05BridgeScope) => ({
	tenantId: p.tenantId,
	actorId: p.actorId,
	workspaceId: s.workspaceId,
	workflowId: s.workflowId,
});
export function f05ReviewDecisionDigest(r: F05Review) {
	return digest({
		repository: r.repository,
		pullNumber: r.pullNumber,
		baseCommit: r.baseCommit,
		headCommit: r.headCommit,
		artifactDigest: r.artifactDigest,
		approvedReviewerIds: r.approvedReviewerIds,
		requiredChecks: r.requiredChecks,
		approved: r.approved,
	});
}
function validateProfile(p: F05BridgeProfile) {
	const validated = F05BridgeProfileSchema.parse(p),
		reviewers = new Set(validated.allowedReviewerIds),
		checks = new Set(validated.requiredChecks.map((c) => c.name + ':' + c.appId));
	if (
		reviewers.size !== validated.allowedReviewerIds.length ||
		checks.size !== validated.requiredChecks.length ||
		validated.minimumApprovals >
			validated.allowedReviewerIds.filter((id) => id !== validated.requesterProviderId).length ||
		!validated.requiredChecks.some((c) => c.name === 'NRJ8N Ephemeral Workflow Preview')
	)
		throw denied();
	return validated;
}
export function validateF05Review(
	r: F05Review,
	p: F05BridgeProfile,
	reviewDigest: string,
	now = Date.now(),
	fresh = true,
) {
	F05ReviewSchema.parse(r);
	validateProfile(p);
	if (
		r.repository !== p.repository ||
		r.baseCommit === r.headCommit ||
		f05ReviewDecisionDigest(r) !== reviewDigest ||
		(fresh && Math.abs(now - r.observedAtMs) > 60000) ||
		new Set(r.approvedReviewerIds).size !== r.approvedReviewerIds.length ||
		r.approvedReviewerIds.length < p.minimumApprovals ||
		r.approvedReviewerIds.some(
			(id) => id === p.requesterProviderId || !p.allowedReviewerIds.includes(id),
		)
	)
		throw denied();
	if (
		r.requiredChecks.length !== p.requiredChecks.length ||
		p.requiredChecks.some(
			(c) =>
				r.requiredChecks.filter((x) => x.name === c.name && x.appId === c.appId && x.success)
					.length !== 1,
		)
	)
		throw denied();
	return r;
}
export class NativeF05BridgeService {
	private readonly bridgeKeyId: string;
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly encryptionKey: string,
		private readonly revisionKey: KeyObject,
		private readonly bridgeKey: KeyObject,
		private readonly authority: F05NativeAuthority,
	) {
		if (
			!/^[a-f0-9]{64}$/i.test(encryptionKey) ||
			revisionKey.type !== 'private' ||
			revisionKey.asymmetricKeyType !== 'ed25519' ||
			bridgeKey.type !== 'private' ||
			bridgeKey.asymmetricKeyType !== 'ed25519'
		)
			throw denied();
		// Derive key IDs from native public SPKI, never trust a caller-supplied key ID.
		this.bridgeKeyId = publicKeyId(createPublicKey(bridgeKey));
		if (this.bridgeKeyId === publicKeyId(createPublicKey(revisionKey))) throw denied();
	}
	private async allow(
		p: GitOpsPrincipal,
		s: F05BridgeScope,
		action: F05NativeAction,
		environment?: GitOpsEnvironment,
	) {
		F05BridgePrincipalSchema.parse(p);
		F05BridgeScopeSchema.parse(s);
		if (
			p.tenantId !== s.workspaceId ||
			!(await this.authority.authorize(p, s, action, environment))
		)
			throw denied();
	}
	private authorizer(s: F05BridgeScope): GitOpsAuthorizer {
		return async (p, w, action, environment) =>
			p.tenantId === s.workspaceId &&
			w === s.workflowId &&
			(await this.authority.authorize(p, s, action, environment));
	}
	private async profile(p: GitOpsPrincipal, s: F05BridgeScope) {
		const profile = await this.authority.profile(p, s);
		if (!profile) throw denied();
		return validateProfile(profile);
	}
	private signed<T extends Record<string, unknown>>(purpose: string, body: T) {
		const value = { ...body, keyId: this.bridgeKeyId };
		return {
			body: value,
			signature: sign(
				null,
				Buffer.from(canonicalNrj8nJson([purpose, value])),
				this.bridgeKey,
			).toString('hex'),
		};
	}
	async revisionRead(raw: unknown) {
		const { principal: p, scope: s, revisionDigest } = F05BridgeReadSchema.parse(raw);
		await this.allow(p, s, 'read');
		return await readVerifiedGitOpsRevision(
			this.db,
			p,
			s.workflowId,
			revisionDigest,
			this.encryptionKey,
			this.authority.resolveRevisionKey,
			this.authorizer(s),
		);
	}
	async revisionMetadataBridge(raw: unknown) {
		const { principal: p, scope: s, revisionDigest } = F05BridgeReadSchema.parse(raw);
		const actual = await this.revisionRead({ principal: p, scope: s, revisionDigest });
		return this.signed('f05-canonical-revision-metadata-v1', {
			...binding(p, s),
			requestDigest: digest({ revisionDigest }),
			expiresAtMs: Date.now() + 60000,
			revisionId: actual.revisionId,
			revisionDigest: actual.revisionDigest,
			contentDigest: actual.manifest.contentDigest,
		});
	}
	async promotionStatusBridge(raw: unknown) {
		const { principal: p, scope: s, request: i } = F05BridgeStatusSchema.parse(raw);
		await this.allow(p, s, 'read');
		const evidence = await readGitOpsPromotionEvidence(
			this.db,
			p,
			s.workflowId,
			i.promotionId,
			this.authorizer(s),
		);
		const g = F05GovernanceSchema.parse(evidence.governance);
		if (
			evidence.requestedBy !== p.actorId ||
			g.operationRef !== i.operationRef ||
			g.revisionDigest !== i.revisionDigest ||
			evidence.revisionDigest !== i.revisionDigest ||
			evidence.expectedActiveDigest !== i.expectedActiveDigest ||
			evidence.environment !== 'production' ||
			g.action !== evidence.action ||
			(g.shadow?.evidenceDigest ?? undefined) !== i.shadowEvidenceDigest ||
			(evidence.status === 'applied') !== (evidence.receiptDigest !== null)
		)
			throw denied();
		const env = await readGitOpsEnvironment(
			this.db,
			p,
			s.workflowId,
			'production',
			this.authorizer(s),
		);
		return this.signed('f05-canonical-promotion-status-v1', {
			...binding(p, s),
			requestDigest: digest(i),
			expiresAtMs: Date.now() + 60000,
			promotionId: evidence.id,
			operationRef: g.operationRef,
			revisionDigest: evidence.revisionDigest,
			expectedActiveDigest: evidence.expectedActiveDigest,
			environment: evidence.environment,
			action: evidence.action,
			status: evidence.status,
			receiptDigest: evidence.receiptDigest,
			currentActiveDigest: env.activeDigest,
			pendingPromotionId: env.pendingPromotionId,
			shadowEvidenceDigest: g.shadow?.evidenceDigest ?? null,
		});
	}
	async exportAuthorize(raw: unknown) {
		const i = F05BridgeExportSchema.parse(raw),
			p = i.principal,
			s = i.scope;
		await this.allow(p, s, 'export');
		const profile = await this.profile(p, s);
		if (profile.repository !== i.repository || profile.artifactPath !== i.artifactPath)
			throw denied();
		const revision = await this.revisionRead({
			principal: p,
			scope: s,
			revisionDigest: i.revisionDigest,
		});
		if (revision.manifest.contentDigest !== i.contentDigest) throw conflict();
		const allowed = await this.authority.exportAllowed(p, s, {
			revisionDigest: i.revisionDigest,
			contentDigest: i.contentDigest,
			repository: i.repository,
			artifactPath: i.artifactPath,
			definition: revision.definition,
		});
		return this.signed('f53-export-decision-v1', {
			...binding(p, s),
			revisionDigest: i.revisionDigest,
			contentDigest: i.contentDigest,
			repository: i.repository,
			artifactPath: i.artifactPath,
			allowed: Object.is(allowed, true),
			expiresAtMs: Date.now() + 60000,
		});
	}
	async promotionQueue(raw: unknown) {
		return await this.queueReviewed(raw, 'promote');
	}
	async rollbackQueue(raw: unknown) {
		return await this.queueReviewed(raw, 'rollback');
	}
	private async queueReviewed(raw: unknown, action: 'promote' | 'rollback') {
		const { principal: p, scope: s, request: i } = F05BridgePromotionSchema.parse(raw);
		await this.allow(p, s, 'review', 'production');
		await this.allow(p, s, action, 'production');
		const profile = await this.profile(p, s);
		validateF05Review(i.review, profile, i.reviewDigest);
		const actual = await readVerifiedGitOpsRevisionById(
			this.db,
			p,
			s.workflowId,
			i.revisionId,
			this.encryptionKey,
			this.authority.resolveRevisionKey,
			this.authorizer(s),
		);
		if (actual.revisionDigest !== i.revisionDigest) throw conflict();
		if (
			i.shadow &&
			(action !== 'promote' ||
				i.shadow.baselineRevision !== i.expectedActiveDigest ||
				i.shadow.candidateRevision !== i.revisionDigest ||
				!this.authority.verifyShadowEvidence ||
				!(await this.authority.verifyShadowEvidence(p, s, i.shadow)))
		)
			throw denied();
		const governance: F05Governance = {
			action,
			...(i.shadow ? { shadow: i.shadow } : {}),
			operationRef: i.operationRef,
			revisionDigest: i.revisionDigest,
			reviewDigest: i.reviewDigest,
			review: i.review,
			repository: profile.repository,
			artifactPath: profile.artifactPath,
		};
		// A valid client receipt and expected reviewers are insufficient on their
		// own. The trusted independent reviewer policy must verify exact PR head,
		// artifact content, current native approval and required CI checks.
		if (
			!(await this.authority.reviewAllowed(
				p,
				s,
				governance,
				{ definition: actual.definition, contentDigest: actual.manifest.contentDigest },
				'queue',
			))
		)
			throw denied();
		const result = await queueGitOpsPromotionTransaction(
			this.db,
			this.coordinator,
			p,
			i.revisionId,
			i.operationRef,
			{ action, targetEnvironment: 'production', expectedActiveDigest: i.expectedActiveDigest },
			this.encryptionKey,
			this.authority.resolveRevisionKey,
			this.authorizer(s),
			this.authority.policy,
			json(governance),
		);
		return this.signed(
			action === 'promote' ? 'f53-canonical-promotion-v1' : 'f05-reviewed-rollback-v1',
			{
				...binding(p, s),
				operationRef: i.operationRef,
				requestDigest: digest({
					operationRef: i.operationRef,
					revisionId: i.revisionId,
					revisionDigest: i.revisionDigest,
					expectedActiveDigest: i.expectedActiveDigest,
					reviewDigest: i.reviewDigest,
					...(i.shadow ? { shadow: i.shadow } : {}),
					...(action === 'rollback' ? { action } : {}),
				}),
				promotionId: result.result.promotionId,
				revisionDigest: i.revisionDigest,
				status: 'queued' as const,
			},
		);
	}
	async revisionImport(raw: unknown) {
		const { principal: p, scope: s, request: i } = F05BridgeImportSchema.parse(raw);
		await this.allow(p, s, 'import');
		await this.allow(p, s, 'create');
		const profile = await this.profile(p, s);
		if (
			digest(i.definition) !== i.contentDigest ||
			(i.definition.id !== undefined && i.definition.id !== s.workflowId)
		)
			throw conflict();
		await this.revisionRead({ principal: p, scope: s, revisionDigest: i.parentRevisionDigest });
		if (!(await this.authority.importAllowed(p, s, profile, i))) throw denied();
		const result = await createGitOpsRevisionTransaction(
			this.coordinator,
			p,
			i.operationRef,
			{
				workflowId: s.workflowId,
				branch: 'gitops/import/' + i.sourceCommit,
				semver: '1.0.0',
				parentDigest: i.parentRevisionDigest,
				workflowDefinition: i.definition,
			},
			this.encryptionKey,
			this.revisionKey,
			this.authority.resolveRevisionKey,
			this.authorizer(s),
			this.authority.policy,
		);
		return this.signed('f53-canonical-import-v1', {
			...binding(p, s),
			operationRef: i.operationRef,
			requestDigest: digest({
				operationRef: i.operationRef,
				parentRevisionDigest: i.parentRevisionDigest,
				sourceCommit: i.sourceCommit,
				artifactDigest: i.artifactDigest,
				contentDigest: i.contentDigest,
			}),
			revisionId: result.result.revisionId,
			revisionDigest: result.result.revisionDigest,
			contentDigest: i.contentDigest,
			status: 'revision-registered' as const,
		});
	}
	async createRevision(p: GitOpsPrincipal, s: F05BridgeScope, key: string, raw: unknown) {
		Key.parse(key);
		await this.allow(p, s, 'create');
		const input = CreateGitOpsVersionSchema.parse(raw);
		if (
			input.workflowId !== s.workflowId ||
			(input.workflowDefinition.id !== undefined && input.workflowDefinition.id !== s.workflowId)
		)
			throw denied();
		return await createGitOpsRevisionTransaction(
			this.coordinator,
			p,
			key,
			input,
			this.encryptionKey,
			this.revisionKey,
			this.authority.resolveRevisionKey,
			this.authorizer(s),
			this.authority.policy,
		);
	}
	async list(p: GitOpsPrincipal, s: F05BridgeScope) {
		await this.allow(p, s, 'read');
		const auth = this.authorizer(s),
			[revisions, staging, production] = await Promise.all([
				listGitOpsRevisionMetadata(
					this.db,
					p,
					s.workflowId,
					this.encryptionKey,
					this.authority.resolveRevisionKey,
					auth,
				),
				readGitOpsEnvironment(this.db, p, s.workflowId, 'staging', auth),
				readGitOpsEnvironment(this.db, p, s.workflowId, 'production', auth),
			]);
		return { workspaceId: s.workspaceId, workflowId: s.workflowId, revisions, staging, production };
	}
	async readMetadata(p: GitOpsPrincipal, s: F05BridgeScope, digest: string) {
		const actual = await this.revisionRead({ principal: p, scope: s, revisionDigest: digest });
		return {
			revisionId: actual.revisionId,
			revisionDigest: actual.revisionDigest,
			manifest: actual.manifest,
			commitSignatureHex: actual.commitSignatureHex,
		};
	}
	async stage(p: GitOpsPrincipal, s: F05BridgeScope, id: string, key: string, raw: unknown) {
		Key.parse(key);
		const i = UpdateGitOpsVersionSchema.parse(raw);
		if (i.targetEnvironment !== 'staging') throw denied();
		await this.allow(p, s, i.action, 'staging');
		await readVerifiedGitOpsRevisionById(
			this.db,
			p,
			s.workflowId,
			id,
			this.encryptionKey,
			this.authority.resolveRevisionKey,
			this.authorizer(s),
		);
		return await queueGitOpsPromotionTransaction(
			this.db,
			this.coordinator,
			p,
			id,
			key,
			i,
			this.encryptionKey,
			this.authority.resolveRevisionKey,
			this.authorizer(s),
			this.authority.policy,
		);
	}
	async promotionMetadata(p: GitOpsPrincipal, s: F05BridgeScope, id: string) {
		await this.allow(p, s, 'read');
		return await readGitOpsPromotionMetadata(this.db, p, s.workflowId, id, this.authorizer(s));
	}
	async dispatch(worker: GitOpsPrincipal) {
		const authorizer: GitOpsAuthorizer = async (p, w, action, environment) =>
			p.tenantId === worker.tenantId &&
			(await this.authority.authorize(
				p,
				{ workspaceId: p.tenantId, workflowId: w },
				action,
				environment,
			));
		const deploy: GitOpsDeployAdapter = async (request) => {
			const s = {
				workspaceId: request.principal.tenantId,
				workflowId: request.manifest.workflowId,
			};
			if (s.workspaceId !== worker.tenantId) throw denied();
			if (request.environment === 'production') {
				const governance = F05GovernanceSchema.parse(request.governance),
					profile = await this.profile(request.principal, s);
				if (
					governance.revisionDigest !== request.revisionDigest ||
					governance.repository !== profile.repository ||
					governance.artifactPath !== profile.artifactPath ||
					request.action !== governance.action
				)
					throw denied();
				validateF05Review(governance.review, profile, governance.reviewDigest, Date.now(), false);
				if (
					governance.shadow &&
					(request.action !== 'promote' ||
						governance.shadow.baselineRevision !== request.expectedActiveDigest ||
						governance.shadow.candidateRevision !== request.revisionDigest ||
						!this.authority.verifyShadowEvidence ||
						!(await this.authority.verifyShadowEvidence(request.principal, s, governance.shadow)))
				)
					throw denied();
				if (
					!(await this.authority.reviewAllowed(
						request.principal,
						s,
						governance,
						{ contentDigest: request.manifest.contentDigest, definition: request.definition },
						'deploy',
					))
				)
					throw denied();
			}
			return await this.authority.deploy(request);
		};
		return await dispatchGitOpsPromotion(
			this.db,
			this.coordinator,
			worker,
			this.encryptionKey,
			this.authority.resolveRevisionKey,
			authorizer,
			this.authority.policy,
			deploy,
		);
	}
}
