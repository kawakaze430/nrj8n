import { randomUUID, createHash } from 'node:crypto';
import { z } from 'zod';
import {
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
	type MutationResult,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { buildCloudEventEnvelope } from '../../prod-batch-1/shared/resilience-and-crypto';
import {
	serializeGitOpsArtifact,
	parseGitOpsArtifact,
	computeGitOpsDiff,
	validateGitOpsWorkflow,
	type GitOpsWorkflowDefinition,
} from './r03-f53-artifact-codec';
import {
	GitProviderProfileSchema,
	previewBranchFor,
	type GitProviderProfile,
	type GitPreviewIntent,
	type GitPreviewReceipt,
	type GitReviewEvidence,
} from './r03-f53-github-app';
export const GITOPS_WORKFLOW_EVENT_TYPE =
	'com.kestrel.r03.gitops_workflow_as_code_branch_previews_pr_diff.v1';
const PreviewTopic = 'nrj8n.f53.preview',
	PromotionTopic = 'nrj8n.f53.promotion';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Sha = z.string().regex(/^[a-f0-9]{40}$/);
export const CreateGitOpsWorkflowSchema = z
	.object({
		workspaceId: Ref,
		workflowId: Ref,
		profileRef: Ref,
		baseRevisionDigest: Digest,
		targetRevisionDigest: Digest,
	})
	.strict();
export const UpdateGitOpsWorkflowSchema = z
	.object({
		version: z.number().int().positive(),
		expectedActiveDigest: Digest.nullable(),
		action: z.literal('request-promotion'),
	})
	.strict();
export const ImportGitOpsWorkflowSchema = z
	.object({ version: z.number().int().positive(), expectedHead: Sha })
	.strict();
type P = { tenantId: string; actorId: string };
type Scope = { workspaceId: string; workflowId: string };
export type GitOpsAction = 'preview' | 'read' | 'import' | 'promote' | 'worker';
export type CanonicalRevision = {
	revisionId: string;
	revisionDigest: string;
	contentDigest: string;
	definition: GitOpsWorkflowDefinition;
};
export interface GitOpsProvider {
	baseHead(): Promise<string>;
	lookupPreview(
		i: GitPreviewIntent,
	): Promise<
		| { state: 'absent' }
		| { state: 'partial'; headCommit: string }
		| { state: 'found'; receipt: GitPreviewReceipt }
	>;
	createPreview(i: GitPreviewIntent, artifact: string): Promise<GitPreviewReceipt>;
	review(i: GitPreviewIntent, expected: GitPreviewReceipt): Promise<GitReviewEvidence>;
	readPullArtifact(
		i: GitPreviewIntent,
		expected: GitPreviewReceipt,
	): Promise<{ artifact: string; artifactDigest: string; headCommit: string }>;
}
export interface GitOpsAuthority {
	authorize(p: P, s: Scope, action: GitOpsAction): Promise<boolean>;
	resolveProfile(p: P, s: Scope, profileRef: string): Promise<GitProviderProfile | null>;
	provider(p: P, s: Scope, profile: GitProviderProfile): Promise<GitOpsProvider | null>;
	/** Use F05 as the sole canonical immutable workflow revision registry. */
	readCanonicalRevision(p: P, s: Scope, digest: string): Promise<CanonicalRevision | null>;
	authorizeExport(
		p: P,
		s: Scope,
		profile: GitProviderProfile,
		revision: CanonicalRevision,
	): Promise<boolean>;
	/** Native F05 transaction must be idempotent on this operation reference and
	 * enforce actual staged deployment, native policy and current approval. */
	queueCanonicalPromotion(
		p: P,
		s: Scope,
		request: {
			operationRef: string;
			revisionId: string;
			revisionDigest: string;
			expectedActiveDigest: string | null;
			reviewDigest: string;
			review: GitReviewEvidence;
		},
	): Promise<{ promotionId: string; revisionDigest: string; status: 'queued' }>;
	registerCanonicalImport(
		p: P,
		s: Scope,
		request: {
			operationRef: string;
			parentRevisionDigest: string;
			sourceCommit: string;
			artifactDigest: string;
			definition: GitOpsWorkflowDefinition;
			contentDigest: string;
		},
	): Promise<{
		revisionId: string;
		revisionDigest: string;
		contentDigest: string;
		status: 'revision-registered';
	}>;
}
export class GitOpsWorkflowError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'GitOpsWorkflowError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new GitOpsWorkflowError(status, code, message);
const denied = () => fail('GITOPS_SCOPE_DENIED', 'GitOps workflow or preview unavailable.', 404);
const unavailable = () =>
	fail('GITOPS_PROVIDER_UNAVAILABLE', 'Native Git or F05 canonical service unavailable.', 503);
const digest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
const reviewDecisionDigest = (r: GitReviewEvidence) =>
	digest({
		repository: r.repository,
		pullNumber: r.pullNumber,
		baseCommit: r.baseCommit,
		headCommit: r.headCommit,
		artifactDigest: r.artifactDigest,
		approvedReviewerIds: r.approvedReviewerIds,
		requiredChecks: r.requiredChecks,
		approved: r.approved,
	});
const json = (v: unknown) => JSON.parse(canonicalNrj8nJson(v)) as Nrj8nJson;
type Diff = ReturnType<typeof computeGitOpsDiff>;
type Row = {
	id: string;
	actor_id: string;
	workspace_id: string;
	workflow_id: string;
	profile_ref: string;
	profile_json: GitProviderProfile;
	profile_digest: string;
	base_revision_digest: string;
	target_revision_digest: string;
	target_revision_id: string;
	intent_json: GitPreviewIntent;
	diff_json: Diff;
	status: 'queued' | 'preview_open' | 'promotion_requested' | 'promotion_queued';
	version: number;
	receipt_json: GitPreviewReceipt | null;
	review_json: GitReviewEvidence | null;
	promotion_json: { promotionId: string; revisionDigest: string; status: 'queued' } | null;
	expected_active_digest: string | null;
};
export class GitOpsWorkflowService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly tx: Nrj8nMutationCoordinator,
		private readonly authority: GitOpsAuthority,
	) {}
	private async allow(p: P, s: Scope, action: GitOpsAction) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		Ref.parse(s.workspaceId);
		Ref.parse(s.workflowId);
		if (!(await this.authority.authorize(p, s, action))) throw denied();
	}
	private scope(r: Row): Scope {
		return { workspaceId: r.workspace_id, workflowId: r.workflow_id };
	}
	private async read(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
		const table = qualifyNrj8nTable(db, 'nrj8n_gitops_workflow_branches_f53'),
			r = (
				await db.query<Row>(
					`SELECT * FROM ${table} WHERE tenant_id=$1 AND id=$2 ${lock ? 'FOR UPDATE' : ''}`,
					[tenantId, id],
				)
			).rows[0];
		if (
			!r ||
			digest(r.profile_json) !== r.profile_digest ||
			r.intent_json.repository !== r.profile_json.repository ||
			r.intent_json.previewBranch !== previewBranchFor(r.profile_json, r.intent_json.operationId)
		)
			throw denied();
		return r;
	}
	private async canonical(p: P, s: Scope, revisionDigest: string) {
		const result = await this.authority.readCanonicalRevision(p, s, revisionDigest);
		if (
			!result ||
			result.revisionDigest !== revisionDigest ||
			!Ref.safeParse(result.revisionId).success
		)
			throw denied();
		const validated = validateGitOpsWorkflow(result.definition);
		if (validated.contentDigest !== result.contentDigest)
			throw fail(
				'GITOPS_CANONICAL_DIGEST_CONFLICT',
				'Canonical F05 revision digest does not match workflow bytes.',
			);
		return { ...result, definition: validated.definition };
	}
	private async artifact(
		p: P,
		s: Scope,
		profile: GitProviderProfile,
		baseDigest: string,
		targetDigest: string,
	) {
		const [before, after] = await Promise.all([
			this.canonical(p, s, baseDigest),
			this.canonical(p, s, targetDigest),
		]);
		if (
			!(await this.authority.authorizeExport(p, s, profile, before)) ||
			!(await this.authority.authorizeExport(p, s, profile, after))
		)
			throw fail(
				'GITOPS_EXPORT_DENIED',
				'Native export policy or DLP did not authorize exact workflow content.',
				403,
			);
		const artifact = serializeGitOpsArtifact(after.definition, profile.format);
		if (
			parseGitOpsArtifact(artifact.artifact, profile.format).contentDigest !== after.contentDigest
		)
			throw fail('GITOPS_ROUND_TRIP_FAILED', 'Canonical artifact round trip failed.');
		return {
			before,
			after,
			artifact,
			diff: computeGitOpsDiff(before.definition, after.definition),
		};
	}
	private async provider(p: P, s: Scope, profile: GitProviderProfile) {
		const provider = await this.authority.provider(p, s, profile);
		if (!provider) throw unavailable();
		return provider;
	}
	private async event(
		db: SqlQueryExecutor,
		p: P,
		id: string,
		kind: string,
		data: Nrj8nJson,
		started: number,
	) {
		const event = buildCloudEventEnvelope({
			type: GITOPS_WORKFLOW_EVENT_TYPE,
			source: '/nrj8n/gitops/workflow-as-code',
			subject: id,
			tenantId: p.tenantId,
			data: { kind, detail: data },
		});
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: 'f53:' + id + ':' + kind + ':' + digest(data),
			topic: GITOPS_WORKFLOW_EVENT_TYPE,
			payload: json(event),
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F53',
			entityId: id,
			action: kind,
			latencyMs: Math.max(0, Date.now() - started),
		});
	}
	async create(
		p: P,
		key: string,
		raw: unknown,
	): Promise<
		MutationResult<{ id: string; previewBranch: string; artifactDigest: string; status: 'queued' }>
	> {
		const i = CreateGitOpsWorkflowSchema.parse(raw),
			s = { workspaceId: i.workspaceId, workflowId: i.workflowId };
		await this.allow(p, s, 'preview');
		const resolved = await this.authority.resolveProfile(p, s, i.profileRef);
		if (!resolved) throw denied();
		const profile = GitProviderProfileSchema.parse(resolved);
		const candidate = await this.artifact(
				p,
				s,
				profile,
				i.baseRevisionDigest,
				i.targetRevisionDigest,
			),
			provider = await this.provider(p, s, profile),
			baseCommit = Sha.parse(await provider.baseHead());
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f53.preview',
				idempotencyKey: key,
				request: json(i),
			},
			async (db) => {
				const started = Date.now(),
					id = randomUUID(),
					operationId = digest([
						p.tenantId,
						p.actorId,
						id,
						candidate.artifact.artifactDigest,
						baseCommit,
					]),
					previewBranch = previewBranchFor(profile, operationId),
					intent: GitPreviewIntent = {
						operationId,
						repository: profile.repository,
						baseBranch: profile.baseBranch,
						previewBranch,
						baseCommit,
						artifactPath: profile.artifactPath,
						artifactDigest: candidate.artifact.artifactDigest,
						format: profile.format,
					};
				await db.query(
					`INSERT INTO ${qualifyNrj8nTable(db, 'nrj8n_gitops_workflow_branches_f53')}(tenant_id,id,actor_id,workspace_id,workflow_id,profile_ref,profile_json,profile_digest,base_revision_digest,target_revision_digest,target_revision_id,intent_json,operation_id,diff_json,status,version) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11,$12::jsonb,$13,$14::jsonb,'queued',1)`,
					[
						p.tenantId,
						id,
						p.actorId,
						s.workspaceId,
						s.workflowId,
						i.profileRef,
						canonicalNrj8nJson(profile),
						digest(profile),
						i.baseRevisionDigest,
						i.targetRevisionDigest,
						candidate.after.revisionId,
						canonicalNrj8nJson(intent),
						operationId,
						canonicalNrj8nJson(candidate.diff),
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f53:preview:' + operationId,
					topic: PreviewTopic,
					payload: { id },
				});
				await this.event(
					db,
					p,
					id,
					'preview_queued',
					{
						operationId,
						artifactDigest: intent.artifactDigest,
						baseCommit,
						targetRevisionDigest: i.targetRevisionDigest,
					},
					started,
				);
				return { id, previewBranch, artifactDigest: intent.artifactDigest, status: 'queued' };
			},
		);
	}
	async getById(p: P, id: string) {
		Id.parse(id);
		const r = await this.read(this.db, p.tenantId, id),
			s = this.scope(r);
		await this.allow(p, s, 'read');
		return {
			id,
			status: r.status,
			version: r.version,
			workflowId: r.workflow_id,
			workspaceId: r.workspace_id,
			artifactDigest: r.intent_json.artifactDigest,
			previewBranch: r.intent_json.previewBranch,
			baseCommit: r.intent_json.baseCommit,
			receipt: r.receipt_json,
			review: r.review_json,
			promotion: r.promotion_json,
			diff: r.diff_json,
		};
	}
	async readDiff(p: P, id: string) {
		Id.parse(id);
		const r = await this.read(this.db, p.tenantId, id),
			s = this.scope(r);
		await this.allow(p, s, 'read');
		const a = await this.artifact(
			p,
			s,
			r.profile_json,
			r.base_revision_digest,
			r.target_revision_digest,
		);
		if (
			a.artifact.artifactDigest !== r.intent_json.artifactDigest ||
			digest(a.diff) !== digest(r.diff_json)
		)
			throw fail('GITOPS_ARTIFACT_CHANGED', 'Canonical revision or preview evidence changed.');
		return {
			id,
			workspaceId: r.workspace_id,
			workflowId: r.workflow_id,
			baseArtifact: serializeGitOpsArtifact(a.before.definition, r.intent_json.format).artifact,
			source: a.before.definition,
			target: a.after.definition,
			sourceDigest: a.before.contentDigest,
			targetDigest: a.after.contentDigest,
			diff: a.diff,
			artifact: a.artifact.artifact,
			format: a.artifact.format,
		};
	}
	private proof(r: Row, receipt: GitPreviewReceipt) {
		const i = r.intent_json;
		if (
			receipt.operationId !== i.operationId ||
			receipt.repository !== i.repository ||
			receipt.baseBranch !== i.baseBranch ||
			receipt.previewBranch !== i.previewBranch ||
			receipt.baseCommit !== i.baseCommit ||
			receipt.artifactDigest !== i.artifactDigest ||
			!Sha.safeParse(receipt.headCommit).success ||
			!Number.isSafeInteger(receipt.pullNumber) ||
			receipt.pullNumber < 1
		)
			throw fail('GITOPS_PROVIDER_PROOF_INVALID', 'Native preview receipt scope invalid.');
		return receipt;
	}
	async previewNext(worker: P) {
		Ref.parse(worker.tenantId);
		Ref.parse(worker.actorId);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(worker.tenantId, 1, 120, PreviewTopic);
		if (!claim) return null;
		try {
			const { id } = z.object({ id: Id }).strict().parse(claim.payload),
				r = await this.read(this.db, worker.tenantId, id),
				s = this.scope(r);
			await this.allow(worker, s, 'worker');
			if (r.status !== 'queued') {
				await box.complete(worker.tenantId, claim.id, claim.leaseId);
				return { id, status: r.status };
			}
			const p = { tenantId: worker.tenantId, actorId: r.actor_id };
			await this.allow(p, s, 'preview');
			const a = await this.artifact(
				p,
				s,
				r.profile_json,
				r.base_revision_digest,
				r.target_revision_digest,
			);
			if (
				a.artifact.artifactDigest !== r.intent_json.artifactDigest ||
				digest(a.diff) !== digest(r.diff_json)
			)
				throw fail('GITOPS_ARTIFACT_CHANGED', 'Canonical content changed.');
			const provider = await this.provider(p, s, r.profile_json),
				existing = await provider.lookupPreview(r.intent_json),
				receipt = this.proof(
					r,
					existing.state === 'found'
						? existing.receipt
						: await provider.createPreview(r.intent_json, a.artifact.artifact),
				);
			const answer = await this.tx.execute(
				{
					tenantId: worker.tenantId,
					actorId: worker.actorId,
					operation: 'f53.preview-result',
					idempotencyKey: digest([claim.id, claim.leaseId]),
					request: json({ id, receipt }),
				},
				async (db) => {
					const started = Date.now(),
						current = await this.read(db, worker.tenantId, id, true);
					if (
						current.status !== 'queued' ||
						current.intent_json.operationId !== receipt.operationId ||
						!(await new PostgresNrj8nOutbox(db).complete(worker.tenantId, claim.id, claim.leaseId))
					)
						throw fail('GITOPS_PREVIEW_LEASE_LOST', 'Preview lease or intent changed.');
					await db.query(
						`UPDATE ${qualifyNrj8nTable(db, 'nrj8n_gitops_workflow_branches_f53')} SET status='preview_open',version=version+1,receipt_json=$3::jsonb WHERE tenant_id=$1 AND id=$2`,
						[worker.tenantId, id, canonicalNrj8nJson(receipt)],
					);
					await this.event(
						db,
						worker,
						id,
						'preview_opened',
						{
							pullNumber: receipt.pullNumber,
							headCommit: receipt.headCommit,
							artifactDigest: receipt.artifactDigest,
						},
						started,
					);
					return { id, status: 'preview_open' };
				},
			);
			return answer.result;
		} catch (error) {
			await box.retry(
				worker.tenantId,
				claim.id,
				claim.leaseId,
				Math.min(300, 2 ** Math.min(claim.attempts, 8)),
			);
			throw error;
		}
	}
	private async review(p: P, r: Row) {
		const s = this.scope(r);
		if (!r.receipt_json) throw fail('GITOPS_PREVIEW_REQUIRED', 'No native PR preview receipt.');
		const provider = await this.provider(p, s, r.profile_json),
			review = await provider.review(r.intent_json, this.proof(r, r.receipt_json));
		const expected = r.receipt_json,
			required = r.profile_json.requiredChecks,
			allowed = new Set(r.profile_json.allowedReviewerIds);
		if (
			review.repository !== expected.repository ||
			review.pullNumber !== expected.pullNumber ||
			review.headCommit !== expected.headCommit ||
			review.baseCommit !== expected.baseCommit ||
			review.artifactDigest !== expected.artifactDigest ||
			!Number.isSafeInteger(review.observedAtMs) ||
			Math.abs(Date.now() - review.observedAtMs) > 60000 ||
			new Set(review.approvedReviewerIds).size !== review.approvedReviewerIds.length ||
			review.approvedReviewerIds.some(
				(id) =>
					!allowed.has(id) || id === r.profile_json.requesterProviderId || id === expected.authorId,
			) ||
			review.requiredChecks.length !== required.length ||
			required.some(
				(c) =>
					review.requiredChecks.filter(
						(v) => v.name === c.name && v.appId === c.appId && Object.is(v.success, true),
					).length !== 1,
			) ||
			review.approvedReviewerIds.length < r.profile_json.requiredApprovals ||
			!Object.is(review.approved, true)
		)
			throw fail(
				'GITOPS_REVIEW_REQUIRED',
				'Exact-head independent review and required preview checks have not passed.',
			);
		return review;
	}
	async requestPromotion(
		p: P,
		key: string,
		id: string,
		raw: unknown,
	): Promise<MutationResult<{ id: string; status: 'promotion_requested'; version: number }>> {
		Id.parse(id);
		const input = UpdateGitOpsWorkflowSchema.parse(raw),
			r = await this.read(this.db, p.tenantId, id),
			s = this.scope(r);
		await this.allow(p, s, 'promote');
		if (r.status !== 'preview_open' || r.version !== input.version)
			throw fail('GITOPS_STATE_CONFLICT', 'Preview version or state changed.');
		const review = await this.review(p, r);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f53.promotion-request',
				idempotencyKey: key,
				request: json({ id, input }),
			},
			async (db) => {
				const started = Date.now(),
					current = await this.read(db, p.tenantId, id, true);
				if (current.status !== 'preview_open' || current.version !== input.version)
					throw fail('GITOPS_STATE_CONFLICT', 'Preview version or state changed.');
				await db.query(
					`UPDATE ${qualifyNrj8nTable(db, 'nrj8n_gitops_workflow_branches_f53')} SET status='promotion_requested',version=version+1,review_json=$3::jsonb,expected_active_digest=$4,promotion_requested_by=$5 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, canonicalNrj8nJson(review), input.expectedActiveDigest, p.actorId],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f53:promotion:' + current.intent_json.operationId,
					topic: PromotionTopic,
					payload: { id },
				});
				await this.event(
					db,
					p,
					id,
					'promotion_requested',
					{
						headCommit: review.headCommit,
						reviewDigest: reviewDecisionDigest(review),
						expectedActiveDigest: input.expectedActiveDigest,
					},
					started,
				);
				return { id, status: 'promotion_requested', version: input.version + 1 };
			},
		);
	}
	async promotionNext(worker: P) {
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(worker.tenantId, 1, 120, PromotionTopic);
		if (!claim) return null;
		try {
			const { id } = z.object({ id: Id }).strict().parse(claim.payload),
				r = await this.read(this.db, worker.tenantId, id),
				s = this.scope(r);
			await this.allow(worker, s, 'worker');
			if (r.status !== 'promotion_requested') {
				await box.complete(worker.tenantId, claim.id, claim.leaseId);
				return { id, status: r.status };
			}
			const requester = (
				await this.db.query<{ promotion_requested_by: string }>(
					`SELECT promotion_requested_by FROM ${qualifyNrj8nTable(this.db, 'nrj8n_gitops_workflow_branches_f53')} WHERE tenant_id=$1 AND id=$2`,
					[worker.tenantId, id],
				)
			).rows[0]?.promotion_requested_by;
			if (!requester) throw denied();
			const p = { tenantId: worker.tenantId, actorId: requester };
			await this.allow(p, s, 'promote');
			const review = await this.review(p, r),
				revision = await this.canonical(p, s, r.target_revision_digest);
			if (revision.revisionId !== r.target_revision_id)
				throw fail('GITOPS_CANONICAL_DIGEST_CONFLICT', 'Target revision changed.');
			const operationRef = 'f53-promotion:' + r.intent_json.operationId;
			const canonical = await this.authority.queueCanonicalPromotion(p, s, {
				operationRef,
				revisionId: revision.revisionId,
				revisionDigest: r.target_revision_digest,
				expectedActiveDigest: r.expected_active_digest,
				reviewDigest: reviewDecisionDigest(review),
				review,
			});
			if (
				canonical.status !== 'queued' ||
				canonical.revisionDigest !== r.target_revision_digest ||
				!Ref.safeParse(canonical.promotionId).success
			)
				throw fail(
					'GITOPS_CANONICAL_PROOF_INVALID',
					'F05 did not return a queued canonical promotion receipt.',
				);
			const answer = await this.tx.execute(
				{
					tenantId: worker.tenantId,
					actorId: worker.actorId,
					operation: 'f53.promotion-result',
					idempotencyKey: digest([claim.id, claim.leaseId]),
					request: json({ id, canonical, review }),
				},
				async (db) => {
					const started = Date.now(),
						current = await this.read(db, worker.tenantId, id, true);
					if (
						current.status !== 'promotion_requested' ||
						!(await new PostgresNrj8nOutbox(db).complete(worker.tenantId, claim.id, claim.leaseId))
					)
						throw fail('GITOPS_PROMOTION_LEASE_LOST', 'Promotion lease or state changed.');
					await db.query(
						`UPDATE ${qualifyNrj8nTable(db, 'nrj8n_gitops_workflow_branches_f53')} SET status='promotion_queued',version=version+1,promotion_json=$3::jsonb WHERE tenant_id=$1 AND id=$2`,
						[worker.tenantId, id, canonicalNrj8nJson(canonical)],
					);
					await this.event(
						db,
						worker,
						id,
						'canonical_promotion_queued',
						{
							promotionId: canonical.promotionId,
							revisionDigest: canonical.revisionDigest,
							reviewDigest: reviewDecisionDigest(review),
						},
						started,
					);
					return { id, status: 'promotion_queued' };
				},
			);
			return answer.result;
		} catch (error) {
			await box.retry(
				worker.tenantId,
				claim.id,
				claim.leaseId,
				Math.min(300, 2 ** Math.min(claim.attempts, 8)),
			);
			throw error;
		}
	}
	async importFromPreview(
		p: P,
		key: string,
		id: string,
		raw: unknown,
	): Promise<
		MutationResult<{
			revisionId: string;
			revisionDigest: string;
			contentDigest: string;
			status: 'revision-registered';
		}>
	> {
		Id.parse(id);
		const input = ImportGitOpsWorkflowSchema.parse(raw),
			r = await this.read(this.db, p.tenantId, id),
			s = this.scope(r);
		await this.allow(p, s, 'import');
		if (r.status !== 'preview_open' || r.version !== input.version || !r.receipt_json)
			throw fail(
				'GITOPS_STATE_CONFLICT',
				'Only an open unpromoted preview can import a new revision.',
			);
		const provider = await this.provider(p, s, r.profile_json),
			pulled = await provider.readPullArtifact(r.intent_json, this.proof(r, r.receipt_json));
		if (pulled.headCommit !== input.expectedHead || pulled.headCommit === r.receipt_json.headCommit)
			throw fail(
				'GITOPS_IMPORT_CONFLICT',
				'Current preview Git head differs from the requested new revision.',
			);
		const parsed = parseGitOpsArtifact(pulled.artifact, r.intent_json.format);
		if (
			(parsed.definition.id !== undefined && parsed.definition.id !== s.workflowId) ||
			parsed.artifactDigest !== pulled.artifactDigest
		)
			throw fail('GITOPS_IMPORT_CONFLICT', 'Imported artifact checksum mismatch.');
		const operationRef =
				'f53-import:' + digest([p.tenantId, id, pulled.headCommit, parsed.artifactDigest]),
			canonical = await this.authority.registerCanonicalImport(p, s, {
				operationRef,
				parentRevisionDigest: r.target_revision_digest,
				sourceCommit: pulled.headCommit,
				artifactDigest: parsed.artifactDigest,
				definition: parsed.definition,
				contentDigest: parsed.contentDigest,
			});
		if (
			canonical.status !== 'revision-registered' ||
			canonical.contentDigest !== parsed.contentDigest ||
			!Digest.safeParse(canonical.revisionDigest).success ||
			!Ref.safeParse(canonical.revisionId).success
		)
			throw fail('GITOPS_CANONICAL_PROOF_INVALID', 'F05 did not verify imported revision.');
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f53.import',
				idempotencyKey: key,
				request: json({ id, input, artifactDigest: parsed.artifactDigest }),
			},
			async (db) => {
				const started = Date.now(),
					current = await this.read(db, p.tenantId, id, true);
				if (current.status !== 'preview_open' || current.version !== input.version)
					throw fail('GITOPS_STATE_CONFLICT', 'Preview changed during import.');
				const table = qualifyNrj8nTable(db, 'nrj8n_f53_imports'),
					existing = await db.query(
						`INSERT INTO ${table}(tenant_id,preview_id,source_commit,artifact_digest,canonical_revision_id,canonical_revision_digest,content_digest) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING RETURNING source_commit`,
						[
							p.tenantId,
							id,
							pulled.headCommit,
							parsed.artifactDigest,
							canonical.revisionId,
							canonical.revisionDigest,
							canonical.contentDigest,
						],
					);
				if (existing.rowCount === 1)
					await this.event(
						db,
						p,
						id,
						'canonical_import_registered',
						{
							sourceCommit: pulled.headCommit,
							revisionDigest: canonical.revisionDigest,
							contentDigest: canonical.contentDigest,
						},
						started,
					);
				else {
					const prior = (
						await db.query<{ canonical_revision_digest: string; artifact_digest: string }>(
							`SELECT canonical_revision_digest,artifact_digest FROM ${table} WHERE tenant_id=$1 AND preview_id=$2 AND source_commit=$3`,
							[p.tenantId, id, pulled.headCommit],
						)
					).rows[0];
					if (
						!prior ||
						prior.canonical_revision_digest !== canonical.revisionDigest ||
						prior.artifact_digest !== parsed.artifactDigest
					)
						throw fail('GITOPS_IMPORT_CONFLICT', 'Imported revision identity changed.');
				}
				return canonical;
			},
		);
	}
}
