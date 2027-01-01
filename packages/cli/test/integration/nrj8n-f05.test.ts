import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createGitOpsRevisionTransaction,
	createNrj8nQueryExecutor,
	dispatchGitOpsPromotion,
	GITOPS_GENESIS,
	type GitOpsAuthorizer,
	type GitOpsDeployAdapter,
	type GitOpsKeyResolver,
	type GitOpsPolicyEvaluator,
	type GitOpsVersionPayload,
	Nrj8nMutationCoordinator,
	PostgresFeatureStateRepository,
	publicKeyId,
	queueGitOpsPromotionTransaction,
	readGitOpsEnvironment,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

describe('F05 immutable signed GitOps revisions and receipt-bound promotion', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('validates signed parent and policy; stages before production, binds actual deployment receipt and rolls back to ancestor', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const tenantId = randomUUID(),
			principal = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const keys = generateKeyPairSync('ed25519'),
			keyId = publicKeyId(keys.publicKey),
			encryptionKey = 'ab'.repeat(32);
		const resolveKey: GitOpsKeyResolver = async (id) =>
			Promise.resolve(id === keyId ? keys.publicKey : null);
		const authorize: GitOpsAuthorizer = async (actor, workflow) =>
			Promise.resolve(
				actor.tenantId === tenantId &&
					workflow === 'workflow' &&
					['owner', 'worker'].includes(actor.actorId),
			);
		// Trusted fixture of verified policy artifact identities. Actual native policy
		// provider and checks must be bound before commercial deployment.
		const policy: GitOpsPolicyEvaluator = async () =>
			Promise.resolve([
				{ name: 'schema', passed: true, artifactDigest: 'a'.repeat(64) },
				{ name: 'lint', passed: true, artifactDigest: 'b'.repeat(64) },
				{ name: 'security', passed: true, artifactDigest: 'c'.repeat(64) },
			]);
		const blocked: GitOpsPolicyEvaluator = async () => Promise.resolve([]);
		const input = {
			workflowId: 'workflow',
			branch: 'main',
			semver: '1.0.0',
			parentDigest: GITOPS_GENESIS,
			workflowDefinition: {
				name: 'private-snapshot',
				nodes: [{ id: 'a', name: 'Start', type: 'n8n-nodes-base.manualTrigger' }],
				connections: {},
			},
		};
		await expect(
			createGitOpsRevisionTransaction(
				coordinator,
				principal,
				'bad-policy',
				input,
				encryptionKey,
				keys.privateKey,
				resolveKey,
				authorize,
				blocked,
			),
		).rejects.toMatchObject({ code: 'GITOPS_POLICY_FAILED' });
		const created = await Promise.all(
			Array.from(
				{ length: 3 },
				async () =>
					await createGitOpsRevisionTransaction(
						coordinator,
						principal,
						'one',
						input,
						encryptionKey,
						keys.privateKey,
						resolveKey,
						authorize,
						policy,
					),
			),
		);
		expect(created.filter((result) => !result.deduplicated)).toHaveLength(1);
		const v1 = created[0].result;
		expect(new Set(created.map((result) => result.result.revisionId)).size).toBe(1);
		await expect(
			createGitOpsRevisionTransaction(
				coordinator,
				principal,
				'one',
				{ ...input, semver: '1.0.1' },
				encryptionKey,
				keys.privateKey,
				resolveKey,
				authorize,
				policy,
			),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		await expect(
			createGitOpsRevisionTransaction(
				coordinator,
				principal,
				'stale-parent',
				{ ...input, semver: '2.0.0' },
				encryptionKey,
				keys.privateKey,
				resolveKey,
				authorize,
				policy,
			),
		).rejects.toMatchObject({ code: 'GITOPS_PARENT_CONFLICT' });
		const v2 = (
			await createGitOpsRevisionTransaction(
				coordinator,
				principal,
				'two',
				{ ...input, semver: '2.0.0', parentDigest: v1.revisionDigest },
				encryptionKey,
				keys.privateKey,
				resolveKey,
				authorize,
				policy,
			)
		).result;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const queryRunner = source.createQueryRunner();
					try {
						return await queryRunner.query(sql, params, useStructuredResult);
					} finally {
						await queryRunner.release();
					}
				},
			},
			prefix,
		);
		const repo = new PostgresFeatureStateRepository<GitOpsVersionPayload>(
				db,
				'nrj8n_core_f05_state_f05',
			);
		const stored = await repo.findById(tenantId, v1.revisionId);
		expect(stored?.payload.commitSignatureHex).toHaveLength(128);
		expect(JSON.stringify(stored)).not.toContain('private-snapshot');
		expect(await repo.findById(randomUUID(), v1.revisionId)).toBeNull();
		await expect(
			queueGitOpsPromotionTransaction(
				db,
				coordinator,
				principal,
				v1.revisionId,
				'prod-before-stage',
				{ action: 'promote', targetEnvironment: 'production', expectedActiveDigest: null },
				encryptionKey,
				resolveKey,
				authorize,
				policy,
			),
		).rejects.toMatchObject({ code: 'GITOPS_STAGING_REQUIRED' });
		const stage1 = (
			await queueGitOpsPromotionTransaction(
				db,
				coordinator,
				principal,
				v1.revisionId,
				'stage1',
				{ action: 'promote', targetEnvironment: 'staging', expectedActiveDigest: null },
				encryptionKey,
				resolveKey,
				authorize,
				policy,
			)
		).result;
		expect(await readGitOpsEnvironment(db, principal, 'workflow', 'staging', authorize)).toEqual({
			activeDigest: null,
			pendingPromotionId: stage1.promotionId,
		});
		let calls = 0;
		const actualAdapter: GitOpsDeployAdapter = async (request) => {
			calls += 1;
			expect(request.definition.name).toBe('private-snapshot');
			expect(request.signatureHex).toHaveLength(128);
			return Promise.resolve({
				applied: true,
				operationId: request.operationId,
				promotionId: request.promotionId,
				environment: request.environment,
				revisionDigest: request.revisionDigest,
				receiptId: `receipt-${calls}`,
			});
		};
		// A fabricated/mismatched receipt cannot activate environment.
		const invalid: GitOpsDeployAdapter = async (request) =>
			Promise.resolve({
				applied: true,
				operationId: request.operationId,
				promotionId: request.promotionId,
				environment: request.environment,
				revisionDigest: 'd'.repeat(64),
				receiptId: 'wrong',
			});
		const retry = await dispatchGitOpsPromotion(
			db,
			coordinator,
			worker,
			encryptionKey,
			resolveKey,
			authorize,
			policy,
			invalid,
		);
		expect(retry?.result.status).toBe('retrying');
		expect(
			(await readGitOpsEnvironment(db, principal, 'workflow', 'staging', authorize)).activeDigest,
		).toBeNull();
		await sleep(5200);
		await dispatchGitOpsPromotion(
			db,
			coordinator,
			worker,
			encryptionKey,
			resolveKey,
			authorize,
			policy,
			actualAdapter,
		);
		expect(
			(await readGitOpsEnvironment(db, principal, 'workflow', 'staging', authorize)).activeDigest,
		).toBe(v1.revisionDigest);
		const prod1 = await queueGitOpsPromotionTransaction(
			db,
			coordinator,
			principal,
			v1.revisionId,
			'prod1',
			{ action: 'promote', targetEnvironment: 'production', expectedActiveDigest: null },
			encryptionKey,
			resolveKey,
			authorize,
			policy,
		);
		expect(prod1.result.activeDigest).toBeNull();
		await expect(
			queueGitOpsPromotionTransaction(
				db,
				coordinator,
				principal,
				v2.revisionId,
				'stage-during-prod',
				{
					action: 'promote',
					targetEnvironment: 'staging',
					expectedActiveDigest: v1.revisionDigest,
				},
				encryptionKey,
				resolveKey,
				authorize,
				policy,
			),
		).rejects.toMatchObject({ code: 'GITOPS_PRODUCTION_PENDING' });
		await dispatchGitOpsPromotion(
			db,
			coordinator,
			worker,
			encryptionKey,
			resolveKey,
			authorize,
			policy,
			actualAdapter,
		);
		await queueGitOpsPromotionTransaction(
			db,
			coordinator,
			principal,
			v2.revisionId,
			'stage2',
			{
				action: 'promote',
				targetEnvironment: 'staging',
				expectedActiveDigest: v1.revisionDigest,
			},
			encryptionKey,
			resolveKey,
			authorize,
			policy,
		);
		await dispatchGitOpsPromotion(
			db,
			coordinator,
			worker,
			encryptionKey,
			resolveKey,
			authorize,
			policy,
			actualAdapter,
		);
		await queueGitOpsPromotionTransaction(
			db,
			coordinator,
			principal,
			v2.revisionId,
			'prod2',
			{
				action: 'promote',
				targetEnvironment: 'production',
				expectedActiveDigest: v1.revisionDigest,
			},
			encryptionKey,
			resolveKey,
			authorize,
			policy,
		);
		await dispatchGitOpsPromotion(
			db,
			coordinator,
			worker,
			encryptionKey,
			resolveKey,
			authorize,
			policy,
			actualAdapter,
		);
		expect(
			(await readGitOpsEnvironment(db, principal, 'workflow', 'production', authorize))
				.activeDigest,
		).toBe(v2.revisionDigest);
		await queueGitOpsPromotionTransaction(
			db,
			coordinator,
			principal,
			v1.revisionId,
			'rollback',
			{
				action: 'rollback',
				targetEnvironment: 'production',
				expectedActiveDigest: v2.revisionDigest,
			},
			encryptionKey,
			resolveKey,
			authorize,
			policy,
		);
		await dispatchGitOpsPromotion(
			db,
			coordinator,
			worker,
			encryptionKey,
			resolveKey,
			authorize,
			policy,
			actualAdapter,
		);
		expect(
			(await readGitOpsEnvironment(db, principal, 'workflow', 'production', authorize))
				.activeDigest,
		).toBe(v1.revisionDigest);
		expect(calls).toBe(5);
		await expect(repo.deleteById(tenantId, v1.revisionId)).rejects.toThrow(
			'Signed GitOps revision is immutable',
		);
	});
});
