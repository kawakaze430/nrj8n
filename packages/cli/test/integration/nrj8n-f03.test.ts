import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createHitlApprovalTransaction,
	createNrj8nQueryExecutor,
	decideHitlApprovalTransaction,
	readF03CardSnapshot,
	commitF03CardDecisionInTransaction,
	type HitlApprovalPayload,
	type HitlWorkflowAuthorizer,
	Nrj8nMutationCoordinator,
	PostgresFeatureStateRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F03 PostgreSQL approval transaction', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());

	it('deduplicates creation, enforces assignments and merges concurrent distinct approval deltas', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID();
		const owner = { tenantId, actorId: 'owner' };
		const a = { tenantId, actorId: 'reviewer-a' };
		const b = { tenantId, actorId: 'reviewer-b' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		// Trusted test authorization fixture. Production must bind the equivalent
		// callback to actual project/workflow ACL and active approver membership.
		const authorize: HitlWorkflowAuthorizer = async (_db, principal, workflowId, approvers) =>
			principal.tenantId === tenantId &&
			workflowId === 'owned-workflow' &&
			approvers.every((id) => ['reviewer-a', 'reviewer-b'].includes(id));
		const input = {
			workflowId: 'owned-workflow',
			nodeId: 'pause-node',
			title: 'Human gate',
			approvers: ['reviewer-a', 'reviewer-b'],
			requiredQuorum: 2,
			expiresInSeconds: 3600,
		};
		await expect(
			createHitlApprovalTransaction(
				coordinator,
				owner,
				'forbidden',
				{
					...input,
					workflowId: 'wrong-workflow',
				},
				authorize,
			),
		).rejects.toMatchObject({ code: 'WORKFLOW_TARGET_FORBIDDEN' });

		const created = await Promise.all(
			Array.from(
				{ length: 4 },
				async () =>
					await createHitlApprovalTransaction(coordinator, owner, 'one', input, authorize),
			),
		);
		expect(created.filter((result) => !result.deduplicated)).toHaveLength(1);
		expect(new Set(created.map((result) => result.result.approvalId)).size).toBe(1);
		const id = created[0].result.approvalId;
		await expect(
			createHitlApprovalTransaction(
				coordinator,
				owner,
				'one',
				{
					...input,
					title: 'Changed',
				},
				authorize,
			),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });

		const vote = { version: 1, decision: 'approve' as const, lamportClock: 0 };
		await expect(
			decideHitlApprovalTransaction(
				coordinator,
				{ ...a, tenantId: randomUUID() },
				id,
				'wrong-tenant',
				vote,
				authorize,
			),
		).rejects.toMatchObject({ code: 'HITL_APPROVAL_NOT_FOUND' });
		await expect(
			decideHitlApprovalTransaction(coordinator, owner, id, 'unassigned', vote, authorize),
		).rejects.toMatchObject({ code: 'HITL_APPROVAL_NOT_FOUND' });
		const decisions = await Promise.all([
			decideHitlApprovalTransaction(coordinator, a, id, 'vote-a', vote, authorize),
			decideHitlApprovalTransaction(coordinator, b, id, 'vote-b', vote, authorize),
		]);
		expect(decisions.map((result) => result.result.status).sort()).toEqual(['approved', 'pending']);
		const replay = await decideHitlApprovalTransaction(
			coordinator,
			a,
			id,
			'vote-a',
			vote,
			authorize,
		);
		expect(replay.deduplicated).toBe(true);
		await expect(
			decideHitlApprovalTransaction(
				coordinator,
				a,
				id,
				'vote-a',
				{
					...vote,
					decision: 'reject',
				},
				authorize,
			),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		await expect(
			decideHitlApprovalTransaction(
				coordinator,
				b,
				id,
				'late',
				{
					...vote,
					decision: 'reject',
				},
				authorize,
			),
		).rejects.toMatchObject({ code: 'HITL_APPROVAL_TERMINAL' });

		const runner = source.createQueryRunner();
		try {
			await runner.connect();
			const db = createNrj8nQueryExecutor(runner, prefix);
			const repo = new PostgresFeatureStateRepository<HitlApprovalPayload>(
				db,
				'nrj8n_core_f03_state_f03',
			);
			const row = await repo.findById(tenantId, id);
			expect(row).toMatchObject({
				status: 'approved',
				version: 3,
				payload: { quorumMet: true, rejected: false, lamportClock: 2 },
			});
			expect(row?.payload.decisions).toHaveLength(2);
			expect(await repo.findById(randomUUID(), id)).toBeNull();
			expect(await new PostgresUsageLedgerRepository(db).listByTenant(tenantId)).toHaveLength(3);
			const outbox = await new PostgresNrj8nOutbox(db).claim(tenantId, 10);
			expect(outbox).toHaveLength(3);
			expect(outbox.map((record) => record.topic).sort()).toEqual([
				'nrj8n.hitl.approval.created',
				'nrj8n.hitl.approval.decision',
				'nrj8n.hitl.approval.decision',
			]);
			await expect(repo.deleteById(tenantId, id)).rejects.toThrow('Approval history is immutable');
		} finally {
			await runner.release();
		}
	});
	it('shares the canonical transaction for signed card votes and rejects the original gate on edit', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') return;
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			reviewer = { tenantId, actorId: 'reviewer' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const authorize: HitlWorkflowAuthorizer = async (_db, p, w, a) =>
			p.tenantId === tenantId && w === 'workflow' && a.every((id) => id === 'reviewer');
		const input = {
			workflowId: 'workflow',
			nodeId: 'node',
			title: 'Signed card',
			approvers: ['reviewer'],
			requiredQuorum: 1,
			expiresInSeconds: 3600,
		};
		const approved = (
			await createHitlApprovalTransaction(coordinator, owner, 'card-1', input, authorize)
		).result.approvalId;
		const edited = (
			await createHitlApprovalTransaction(coordinator, owner, 'card-2', input, authorize)
		).result.approvalId;
		const binding = {
			approvalId: approved,
			approvalVersion: 1,
			recipientActorId: reviewer.actorId,
			previewDigest: 'a'.repeat(64),
		};
		const decide = async (
			id: string,
			action: 'approve' | 'reject' | 'edit',
			key: string,
			version = 1,
		) =>
			await coordinator.execute(
				{
					...reviewer,
					operation: 'f54.fixture',
					idempotencyKey: key,
					request: { id, action, version },
				},
				async (db) =>
					await commitF03CardDecisionInTransaction(
						db,
						reviewer,
						{ ...binding, approvalId: id, approvalVersion: version },
						action,
						action === 'edit' ? 'Correct draft amount' : null,
						authorize,
					),
			);
		await expect(decide(approved, 'approve', 'wrong-version', 2)).rejects.toMatchObject({
			code: 'VERSION_CONFLICT',
		});
		const result = await decide(approved, 'approve', 'vote');
		expect(result.result).toMatchObject({
			approvalId: approved,
			approvalVersion: 2,
			outcome: 'approved',
		});
		const edit = await decide(edited, 'edit', 'edit');
		expect(edit.result).toMatchObject({
			approvalId: edited,
			approvalVersion: 2,
			outcome: 'edit_requested',
		});
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, true);
					} finally {
						await runner.release();
					}
				},
			},
			prefix,
		);
		expect(await readF03CardSnapshot(db, tenantId, edited, reviewer.actorId)).toMatchObject({
			status: 'rejected',
			recipientHasVoted: true,
		});
		const delivery = await new PostgresNrj8nOutbox(db).claim(tenantId, 20);
		expect(
			delivery.filter((event) => event.topic === 'nrj8n.hitl.approval.edit-requested'),
		).toHaveLength(1);
		expect(JSON.stringify(delivery)).not.toContain('Correct draft amount');
	});
});
