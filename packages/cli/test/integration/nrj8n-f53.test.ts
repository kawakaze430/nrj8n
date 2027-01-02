import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomUUID } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	GitOpsWorkflowService,
	serializeGitOpsArtifact,
	validateGitOpsWorkflow,
	type CanonicalRevision,
	type GitOpsAuthority,
	type GitPreviewIntent,
	type GitPreviewReceipt,
	type GitReviewEvidence,
	type GitProviderProfile,
} from 'n8n-core';

describe('F53 PostgreSQL GitOps exact artifact, native review and canonical promotion', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('stores immutable scoped previews, recovers Git receipt and delegates only verified exact-head promotion to F05', async () => {
		const ds = Container.get(DataSource);
		if (ds.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(ds.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			workspaceId = 'workspace',
			workflowId = 'flow',
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
				{
					async query(sql, params, useStructuredResult) {
						const runner = ds.createQueryRunner();
						try {
							return await runner.query(sql, params, useStructuredResult);
						} finally {
							await runner.release();
						}
					},
				},
				prefix,
			),
			tx = new Nrj8nMutationCoordinator({
				databaseType: ds.options.type,
				createRunner: () => ds.createQueryRunner(),
				tablePrefix: prefix,
			});
		const before = validateGitOpsWorkflow({
				id: workflowId,
				name: 'Before',
				active: false,
				nodes: [
					{
						id: 'a',
						name: 'A',
						type: 'n8n-nodes-base.set',
						parameters: { value: 'original' },
						position: [0, 0],
					},
				],
				connections: {},
				settings: { executionOrder: 'v1' },
			}),
			after = validateGitOpsWorkflow({
				...before.definition,
				name: 'After',
				nodes: [
					{
						id: 'a',
						name: 'A',
						type: 'n8n-nodes-base.set',
						parameters: { value: 'changed', multiline: 'first\nsecond' },
						position: [0, 0],
					},
				],
			});
		const revision = (id: string, digest: string, v: typeof before): CanonicalRevision => ({
			revisionId: id,
			revisionDigest: digest,
			contentDigest: v.contentDigest,
			definition: v.definition,
		});
		const base = revision('base', 'a'.repeat(64), before),
			target = revision('target', 'b'.repeat(64), after);
		const profile: GitProviderProfile = {
			repository: 'test/workflows',
			baseBranch: 'main',
			previewPrefix: 'previews',
			artifactPath: 'workflows/flow.yaml',
			format: 'yaml',
			requiredApprovals: 2,
			requesterProviderId: 1,
			allowedReviewerIds: [2, 3],
			requiredChecks: [{ name: 'NRJ8N Ephemeral Workflow Preview', appId: 7 }],
		};
		let receipt: GitPreviewReceipt | undefined,
			creates = 0,
			promotions = 0,
			approved = false,
			correctApp = true,
			exportAllowed = true;
		const provider = {
			baseHead: async () => await Promise.resolve('1'.repeat(40)),
			lookupPreview: async () =>
				await Promise.resolve(
					receipt ? { state: 'found' as const, receipt } : { state: 'absent' as const },
				),
			createPreview: async (i: GitPreviewIntent, artifact: string) => {
				creates++;
				expect(artifact).toBe(serializeGitOpsArtifact(after.definition, 'yaml').artifact);
				receipt = {
					operationId: i.operationId,
					repository: i.repository,
					baseBranch: i.baseBranch,
					previewBranch: i.previewBranch,
					baseCommit: i.baseCommit,
					headCommit: '2'.repeat(40),
					artifactDigest: i.artifactDigest,
					pullNumber: 12,
					pullUrl: 'https://github.com/test/workflows/pull/12',
					authorId: 1,
				};
				return await Promise.resolve(receipt);
			},
			review: async (i: GitPreviewIntent, r: GitPreviewReceipt): Promise<GitReviewEvidence> =>
				await Promise.resolve({
					repository: i.repository,
					pullNumber: r.pullNumber,
					baseCommit: i.baseCommit,
					headCommit: r.headCommit,
					artifactDigest: i.artifactDigest,
					approvedReviewerIds: approved ? [2, 3] : [2],
					requiredChecks: [
						{
							name: 'NRJ8N Ephemeral Workflow Preview',
							appId: correctApp ? 7 : 999,
							success: true,
						},
					],
					approved,
					observedAtMs: Date.now(),
				}),
			readPullArtifact: async () => {
				const next = serializeGitOpsArtifact({ ...after.definition, name: 'Git edit' }, 'yaml');
				return await Promise.resolve({ ...next, headCommit: '3'.repeat(40) });
			},
		};
		const authority: GitOpsAuthority = {
			authorize: async (p, s, action) =>
				await Promise.resolve(
					p.tenantId === tenantId &&
						s.workspaceId === workspaceId &&
						s.workflowId === workflowId &&
						((p.actorId === 'owner' && action !== 'worker') ||
							(p.actorId === 'worker' && action === 'worker')),
				),
			resolveProfile: async (_p, _s, ref) =>
				await Promise.resolve(ref === 'profile' ? profile : null),
			provider: async () => await Promise.resolve(provider),
			readCanonicalRevision: async (_p, _s, d) =>
				await Promise.resolve(
					d === base.revisionDigest ? base : d === target.revisionDigest ? target : null,
				),
			authorizeExport: async () => await Promise.resolve(exportAllowed),
			queueCanonicalPromotion: async (_p, _s, r) => {
				promotions++;
				expect(r.revisionId).toBe('target');
				expect(r.review.approvedReviewerIds).toEqual([2, 3]);
				return await Promise.resolve({
					promotionId: 'canonical-promotion',
					revisionDigest: r.revisionDigest,
					status: 'queued' as const,
				});
			},
			registerCanonicalImport: async (_p, _s, r) => {
				expect(r.definition.name).toBe('Git edit');
				return await Promise.resolve({
					revisionId: 'git-import',
					revisionDigest: 'c'.repeat(64),
					contentDigest: r.contentDigest,
					status: 'revision-registered' as const,
				});
			},
		};
		const svc = new GitOpsWorkflowService(db, tx, authority),
			input = {
				workspaceId,
				workflowId,
				profileRef: 'profile',
				baseRevisionDigest: base.revisionDigest,
				targetRevisionDigest: target.revisionDigest,
			};
		await expect(svc.create(owner, 'fake', { ...input, reviewApproved: true })).rejects.toThrow();
		await expect(svc.create(other, 'other', input)).rejects.toMatchObject({
			code: 'GITOPS_SCOPE_DENIED',
		});
		exportAllowed = false;
		await expect(svc.create(owner, 'denied', input)).rejects.toMatchObject({
			code: 'GITOPS_EXPORT_DENIED',
		});
		exportAllowed = true;
		const result = await svc.create(owner, 'create', input),
			id = result.result.id;
		expect(result.result.status).toBe('queued');
		expect((await svc.create(owner, 'create', input)).deduplicated).toBe(true);
		expect(creates).toBe(0);
		await expect(svc.getById(other, id)).rejects.toMatchObject({ code: 'GITOPS_SCOPE_DENIED' });
		expect(await svc.readDiff(owner, id)).toMatchObject({
			source: before.definition,
			target: after.definition,
		});
		expect(await svc.previewNext(worker)).toMatchObject({ id, status: 'preview_open' });
		expect(creates).toBe(1);
		expect(await svc.previewNext(worker)).toBeNull();
		const promotion = {
			version: 2,
			expectedActiveDigest: base.revisionDigest,
			action: 'request-promotion',
		};
		await expect(svc.requestPromotion(owner, 'no-review', id, promotion)).rejects.toMatchObject({
			code: 'GITOPS_REVIEW_REQUIRED',
		});
		approved = true;
		correctApp = false;
		await expect(svc.requestPromotion(owner, 'wrong-app', id, promotion)).rejects.toMatchObject({
			code: 'GITOPS_REVIEW_REQUIRED',
		});
		correctApp = true;
		await expect(
			svc.importFromPreview(owner, 'stale-git', id, { version: 2, expectedHead: '2'.repeat(40) }),
		).rejects.toMatchObject({ code: 'GITOPS_IMPORT_CONFLICT' });
		expect(
			(
				await svc.importFromPreview(owner, 'import', id, {
					version: 2,
					expectedHead: '3'.repeat(40),
				})
			).result.status,
		).toBe('revision-registered');
		expect((await svc.requestPromotion(owner, 'promote', id, promotion)).result.status).toBe(
			'promotion_requested',
		);
		expect(promotions).toBe(0);
		expect(await svc.promotionNext(worker)).toMatchObject({ id, status: 'promotion_queued' });
		expect(promotions).toBe(1);
		expect(await svc.getById(owner, id)).toMatchObject({
			status: 'promotion_queued',
			version: 4,
			promotion: { status: 'queued' },
		});
		expect(await svc.promotionNext(worker)).toBeNull();
	}, 60000);
});
