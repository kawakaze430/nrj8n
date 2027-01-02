import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { generateKeyPairSync, randomUUID, createHash, verify } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	NativeF05BridgeService,
	GITOPS_GENESIS,
	publicKeyId,
	verifyGitOpsManifest,
	f05ReviewDecisionDigest,
	type F05NativeAuthority,
	type F05BridgeProfile,
	type F05Review,
} from 'n8n-core';
function canonical(v: unknown): string {
	if (v === null || typeof v !== 'object') return JSON.stringify(v);
	if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
	const r = v as Record<string, unknown>;
	return (
		'{' +
		Object.keys(r)
			.sort()
			.map((k) => JSON.stringify(k) + ':' + canonical(r[k]))
			.join(',') +
		'}'
	);
}
const digest = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex');

describe('Native canonical F05–F53 bridge against real PostgreSQL', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('reads native signed revision, authorizes exact export/import, queues reviewed staging-verified promotion and rechecks independent review at dispatch', async () => {
		const ds = Container.get(DataSource);
		if (ds.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(ds.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			scope = { workspaceId: tenantId, workflowId: 'workflow' },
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
		const revisionKey = generateKeyPairSync('ed25519'),
			bridgeKey = generateKeyPairSync('ed25519'),
			keyId = publicKeyId(revisionKey.publicKey),
			profile: F05BridgeProfile = {
				repository: 'team/workflows',
				artifactPath: 'workflows/flow.yaml',
				requesterProviderId: 1,
				allowedReviewerIds: [2, 3],
				minimumApprovals: 2,
				requiredChecks: [{ name: 'NRJ8N Ephemeral Workflow Preview', appId: 20 }],
			};
		let exportAllowed = true,
			importAllowed = true,
			reviewAllowed = true,
			deployReviewAllowed = true,
			shadowAllowed = true,
			deploys = 0;
		const authority: F05NativeAuthority = {
			authorize: async (p, s, action) =>
				await Promise.resolve(
					p.tenantId === tenantId &&
						s.workspaceId === tenantId &&
						s.workflowId === 'workflow' &&
						((p.actorId === 'owner' && action !== 'deploy') ||
							(p.actorId === 'worker' && ['read', 'deploy'].includes(action))),
				),
			policy: async () =>
				await Promise.resolve([
					{ name: 'schema', passed: true, artifactDigest: 'a'.repeat(64) },
					{ name: 'lint', passed: true, artifactDigest: 'b'.repeat(64) },
					{ name: 'security', passed: true, artifactDigest: 'c'.repeat(64) },
				]),
			resolveRevisionKey: async (id) =>
				await Promise.resolve(id === keyId ? revisionKey.publicKey : null),
			profile: async (p, s) =>
				await Promise.resolve(
					p.tenantId === tenantId && s.workflowId === 'workflow' ? profile : null,
				),
			exportAllowed: async (_p, _s, r) =>
				await Promise.resolve(
					exportAllowed &&
						r.repository === profile.repository &&
						r.artifactPath === profile.artifactPath &&
						digest(r.definition) === r.contentDigest,
				),
			importAllowed: async (_p, _s, p, r) =>
				await Promise.resolve(
					importAllowed &&
						p.repository === profile.repository &&
						digest(r.definition) === r.contentDigest,
				),
			reviewAllowed: async (_p, _s, g, r, phase) =>
				await Promise.resolve(
					(phase === 'queue' ? reviewAllowed : deployReviewAllowed) &&
						g.repository === profile.repository &&
						digest(r.definition) === r.contentDigest,
				),
			verifyShadowEvidence: async (p, s, evidence) =>
				await Promise.resolve(
					shadowAllowed &&
						p.tenantId === tenantId &&
						s.workflowId === 'workflow' &&
						evidence.runId === 'shadow-run',
				),
			deploy: async (r) => {
				deploys++;
				expect(r.manifest.workflowId).toBe(scope.workflowId);
				if (r.environment === 'production')
					expect(r.governance).toMatchObject({
						repository: 'team/workflows',
						reviewDigest: expect.any(String),
					});
				return await Promise.resolve({
					operationId: r.operationId,
					promotionId: r.promotionId,
					environment: r.environment,
					revisionDigest: r.revisionDigest,
					applied: true,
					receiptId: 'verified-fixture-' + deploys,
				});
			},
		};
		const bridge = new NativeF05BridgeService(
				db,
				tx,
				'9a'.repeat(32),
				revisionKey.privateKey,
				bridgeKey.privateKey,
				authority,
			),
			definition = {
				id: 'workflow',
				name: 'private-base',
				nodes: [{ id: 'a', name: 'Start', type: 'n8n-nodes-base.manualTrigger', parameters: {} }],
				connections: {},
			};
		const first = await bridge.createRevision(owner, scope, 'create', {
				workflowId: 'workflow',
				branch: 'main',
				semver: '1.0.0',
				parentDigest: GITOPS_GENESIS,
				workflowDefinition: definition,
			}),
			v1 = first.result;
		expect(await bridge.list(owner, scope)).toMatchObject({
			revisions: [{ revisionDigest: v1.revisionDigest }],
			production: { activeDigest: null },
		});
		const metadata = await bridge.readMetadata(owner, scope, v1.revisionDigest);
		expect(metadata).not.toHaveProperty('definition');
		expect(metadata).not.toHaveProperty('encryptedDefinition');
		const revision = await bridge.revisionRead({
			principal: owner,
			scope,
			revisionDigest: v1.revisionDigest,
		});
		expect(revision.definition).toEqual(definition);
		expect(
			verifyGitOpsManifest(
				revision.manifest,
				revision.revisionDigest,
				revision.commitSignatureHex,
				revisionKey.publicKey,
			),
		).toBe(true);
		await expect(
			bridge.revisionRead({ principal: other, scope, revisionDigest: v1.revisionDigest }),
		).rejects.toMatchObject({ code: 'GITOPS_BRIDGE_DENIED' });
		const check = (purpose: string, signed: { body: Record<string, unknown>; signature: string }) =>
			expect(
				verify(
					null,
					Buffer.from(canonical([purpose, signed.body])),
					bridgeKey.publicKey,
					Buffer.from(signed.signature, 'hex'),
				),
			).toBe(true);
		const exportRequest = {
			principal: owner,
			scope,
			repository: profile.repository,
			artifactPath: profile.artifactPath,
			revisionDigest: v1.revisionDigest,
			contentDigest: revision.manifest.contentDigest,
		};
		const exported = await bridge.exportAuthorize(exportRequest);
		check('f53-export-decision-v1', exported);
		expect(exported.body.allowed).toBe(true);
		exportAllowed = false;
		expect((await bridge.exportAuthorize(exportRequest)).body.allowed).toBe(false);
		exportAllowed = true;
		await expect(
			bridge.exportAuthorize({ ...exportRequest, repository: 'evil/workflows' }),
		).rejects.toMatchObject({ code: 'GITOPS_BRIDGE_DENIED' });
		const edited = { ...definition, name: 'imported-change' },
			importRequest = {
				principal: owner,
				scope,
				request: {
					operationRef: 'f53-import:' + digest('operation'),
					parentRevisionDigest: v1.revisionDigest,
					sourceCommit: 'b'.repeat(40),
					artifactDigest: digest('git-artifact'),
					definition: edited,
					contentDigest: digest(edited),
				},
			};
		importAllowed = false;
		await expect(bridge.revisionImport(importRequest)).rejects.toMatchObject({
			code: 'GITOPS_BRIDGE_DENIED',
		});
		importAllowed = true;
		const imported = await bridge.revisionImport(importRequest);
		check('f53-canonical-import-v1', imported);
		expect(imported.body.contentDigest).toBe(digest(edited));
		expect((await bridge.revisionImport(importRequest)).body.revisionId).toBe(
			imported.body.revisionId,
		);
		expect(
			(
				await bridge.revisionRead({
					principal: owner,
					scope,
					revisionDigest: imported.body.revisionDigest,
				})
			).definition,
		).toEqual(edited);
		const review: F05Review = {
			repository: profile.repository,
			pullNumber: 12,
			baseCommit: '1'.repeat(40),
			headCommit: '2'.repeat(40),
			artifactDigest: importRequest.request.artifactDigest,
			approvedReviewerIds: [2, 3],
			requiredChecks: [{ name: 'NRJ8N Ephemeral Workflow Preview', appId: 20, success: true }],
			approved: true,
			observedAtMs: Date.now(),
		};
		const request = {
			principal: owner,
			scope,
			request: {
				operationRef: 'f53-promotion:' + digest('promotion'),
				revisionId: imported.body.revisionId,
				revisionDigest: imported.body.revisionDigest,
				expectedActiveDigest: null,
				reviewDigest: f05ReviewDecisionDigest(review),
				review,
			},
		};
		await expect(bridge.promotionQueue(request)).rejects.toMatchObject({
			code: 'GITOPS_STAGING_REQUIRED',
		});
		await expect(
			bridge.stage(owner, scope, imported.body.revisionId, 'bypass', {
				action: 'promote',
				targetEnvironment: 'production',
				expectedActiveDigest: null,
			}),
		).rejects.toMatchObject({ code: 'GITOPS_BRIDGE_DENIED' });
		const stage = await bridge.stage(owner, scope, imported.body.revisionId, 'stage', {
			action: 'promote',
			targetEnvironment: 'staging',
			expectedActiveDigest: null,
		});
		expect((await bridge.promotionMetadata(owner, scope, stage.result.promotionId)).status).toBe(
			'queued',
		);
		expect(await bridge.dispatch(worker)).toMatchObject({ result: { status: 'applied' } });
		expect(deploys).toBe(1);
		const bad = { ...review, approvedReviewerIds: [1, 2] };
		await expect(
			bridge.promotionQueue({
				...request,
				request: { ...request.request, review: bad, reviewDigest: f05ReviewDecisionDigest(bad) },
			}),
		).rejects.toMatchObject({ code: 'GITOPS_BRIDGE_DENIED' });
		reviewAllowed = false;
		await expect(bridge.promotionQueue(request)).rejects.toMatchObject({
			code: 'GITOPS_BRIDGE_DENIED',
		});
		reviewAllowed = true;
		const queued = await bridge.promotionQueue(request);
		check('f53-canonical-promotion-v1', queued);
		expect(queued.body.status).toBe('queued');
		const retry = await bridge.promotionQueue({
			...request,
			request: { ...request.request, review: { ...review, observedAtMs: Date.now() + 1 } },
		});
		expect(retry.body.promotionId).toBe(queued.body.promotionId);
		expect((await bridge.list(owner, scope)).production).toMatchObject({
			activeDigest: null,
			pendingPromotionId: queued.body.promotionId,
		});
		deployReviewAllowed = false;
		expect(await bridge.dispatch(worker)).toMatchObject({ result: { status: 'retrying' } });
		expect(deploys).toBe(1);
		await sleep(5200);
		deployReviewAllowed = true;
		expect(await bridge.dispatch(worker)).toMatchObject({ result: { status: 'applied' } });
		expect(deploys).toBe(2);
		expect((await bridge.list(owner, scope)).production).toMatchObject({
			activeDigest: imported.body.revisionDigest,
			pendingPromotionId: null,
		});
		const rollbackReview: F05Review = {
			...review,
			artifactDigest: digest('reviewed-rollback-artifact'),
			headCommit: '3'.repeat(40),
			observedAtMs: Date.now(),
		};
		const rollback = {
			principal: owner,
			scope,
			request: {
				operationRef: 'f05-rollback:' + digest('rollback'),
				revisionId: v1.revisionId,
				revisionDigest: v1.revisionDigest,
				expectedActiveDigest: imported.body.revisionDigest,
				reviewDigest: f05ReviewDecisionDigest(rollbackReview),
				review: rollbackReview,
			},
		};
		reviewAllowed = false;
		await expect(bridge.rollbackQueue(rollback)).rejects.toMatchObject({
			code: 'GITOPS_BRIDGE_DENIED',
		});
		reviewAllowed = true;
		const rollbackReceipt = await bridge.rollbackQueue(rollback);
		check('f05-reviewed-rollback-v1', rollbackReceipt);
		expect(rollbackReceipt.body.status).toBe('queued');
		expect(await bridge.dispatch(worker)).toMatchObject({
			result: { status: 'applied', activeDigest: v1.revisionDigest },
		});
		expect(deploys).toBe(3);
		expect((await bridge.list(owner, scope)).production.activeDigest).toBe(v1.revisionDigest);
		const shadow = {
			runId: 'shadow-run',
			evidenceDigest: digest('evaluation'),
			snapshotDigest: digest('snapshot'),
			baselineRevision: v1.revisionDigest,
			candidateRevision: imported.body.revisionDigest,
			summaryDigest: digest('summary'),
		};
		const shadowReview = { ...review, observedAtMs: Date.now() },
			shadowRequest = {
				principal: owner,
				scope,
				request: {
					operationRef: 'f46-promotion:' + digest('evaluation'),
					revisionId: imported.body.revisionId,
					revisionDigest: imported.body.revisionDigest,
					expectedActiveDigest: v1.revisionDigest,
					reviewDigest: f05ReviewDecisionDigest(shadowReview),
					review: shadowReview,
					shadow,
				},
			};
		shadowAllowed = false;
		await expect(bridge.promotionQueue(shadowRequest)).rejects.toMatchObject({
			code: 'GITOPS_BRIDGE_DENIED',
		});
		shadowAllowed = true;
		const shadowQueue = await bridge.promotionQueue(shadowRequest);
		check('f53-canonical-promotion-v1', shadowQueue);
		const statusRequest = {
			principal: owner,
			scope,
			request: {
				promotionId: shadowQueue.body.promotionId,
				operationRef: shadowRequest.request.operationRef,
				revisionDigest: shadow.candidateRevision,
				expectedActiveDigest: shadow.baselineRevision,
				shadowEvidenceDigest: shadow.evidenceDigest,
			},
		};
		const pending = await bridge.promotionStatusBridge(statusRequest);
		check('f05-canonical-promotion-status-v1', pending);
		expect(pending.body).toMatchObject({
			status: 'queued',
			receiptDigest: null,
			currentActiveDigest: v1.revisionDigest,
		});
		await expect(
			bridge.promotionStatusBridge({
				...statusRequest,
				request: { ...statusRequest.request, shadowEvidenceDigest: digest('wrong') },
			}),
		).rejects.toMatchObject({ code: 'GITOPS_BRIDGE_DENIED' });
		shadowAllowed = false;
		expect(await bridge.dispatch(worker)).toMatchObject({ result: { status: 'retrying' } });
		expect(deploys).toBe(3);
		await sleep(5200);
		shadowAllowed = true;
		expect(await bridge.dispatch(worker)).toMatchObject({
			result: { status: 'applied', activeDigest: shadow.candidateRevision },
		});
		const applied = await bridge.promotionStatusBridge(statusRequest);
		check('f05-canonical-promotion-status-v1', applied);
		expect(applied.body).toMatchObject({
			status: 'applied',
			receiptDigest: expect.stringMatching(/^[a-f0-9]{64}$/),
			currentActiveDigest: shadow.candidateRevision,
			shadowEvidenceDigest: shadow.evidenceDigest,
		});
		expect(deploys).toBe(4);
	}, 60000);
});
