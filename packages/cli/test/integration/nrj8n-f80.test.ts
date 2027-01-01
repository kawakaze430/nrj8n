import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createAutonomousJobTransaction,
	createNrj8nQueryExecutor,
	dispatchAutonomousPhase,
	Nrj8nMutationCoordinator,
	PostgresBatch16FeatureRepository,
	queueAutonomousPhaseTransaction,
	type AutonomousNlExecPayload,
	type AutonomousAuthorizer,
	type AutonomousPolicy,
	type AutonomousPhaseAdapter,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F80 actual budget-reserved phase receipts and independent approval', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('does not fabricate plan/shadow/promotion and preserves hard budgets and approval evidence', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			principal = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			key = 'ab'.repeat(32);
		const prefix = Container.get(DatabaseConfig).tablePrefix,
			coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
		const authorize: AutonomousAuthorizer = async (actor) =>
			actor.tenantId === tenantId && ['owner', 'worker'].includes(actor.actorId);
		let approver = 'owner';
		const policy: AutonomousPolicy = {
			prepareBrief: async (_actor, brief) => brief,
			classify: async (_actor, plan) =>
				plan.nodes.map((node) => ({ nodeId: node.id, effect: 'read' })),
			resolveApproval: async (actor, approvalId, planDigest) => ({
				approvalId,
				tenantId: actor.tenantId,
				planDigest,
				approverId: approver,
				status: 'approved',
				expiresAt: new Date(Date.now() + 60_000).toISOString(),
			}),
		};
		const input = {
			naturalLanguageBrief: 'Private autonomous workflow brief',
			mcpToolSurface: ['synthesize_workflow_dag' as const, 'trigger_durable_workflow' as const],
			maxBudgetCents: 30,
			maxLoopSteps: 10,
			planningBudgetCents: 10,
			planningSteps: 2,
		};
		const created = await Promise.all(
			Array.from(
				{ length: 3 },
				async () =>
					await createAutonomousJobTransaction(
						coordinator,
						principal,
						'one',
						input,
						key,
						authorize,
					),
			),
		);
		expect(created.filter((x) => !x.deduplicated)).toHaveLength(1);
		const id = created[0].result.jobId;
		await expect(
			createAutonomousJobTransaction(
				coordinator,
				principal,
				'one',
				{ ...input, naturalLanguageBrief: 'Changed private workflow brief' },
				key,
				authorize,
			),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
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
		{
			const repo = new PostgresBatch16FeatureRepository<AutonomousNlExecPayload>(
				db,
				'nrj8n_autonomous_nl_exec_f80',
			);
			const initial = await repo.findById(tenantId, id);
			expect(initial?.payload).toMatchObject({
				executionStatus: 'planning_queued',
				spentCents: 0,
				reservedCents: 10,
			});
			expect(JSON.stringify(initial)).not.toContain(input.naturalLanguageBrief);
			expect(await repo.findById(randomUUID(), id)).toBeNull();
			const nodes = [
				{ id: 'a', tool: 'synthesize_workflow_dag', dependsOn: [], inputRef: 'ref-a' },
				{ id: 'b', tool: 'trigger_durable_workflow', dependsOn: ['a'], inputRef: 'ref-b' },
			];
			let calls = 0;
			const run: AutonomousPhaseAdapter = async (request) => {
				calls += 1;
				expect(request.brief).toBe(request.phase === 'plan' ? input.naturalLanguageBrief : null);
				const base = {
					operationId: request.operationId,
					receiptId: `receipt-${calls}`,
					costCents: 2,
					steps: 1,
					phase: request.phase,
				};
				if (request.phase === 'plan') return { ...base, nodes };
				if (request.phase === 'shadow')
					return {
						...base,
						planDigest: request.plan?.planDigest,
						schemaEvidence: 'a'.repeat(64),
						mockEvidence: 'b'.repeat(64),
						shadowEvidence: 'c'.repeat(64),
					};
				expect(request.approval?.approverId).toBe('independent');
				if (request.phase === 'promote')
					return {
						...base,
						planDigest: request.plan?.planDigest,
						shadowEvidenceDigest: request.shadowEvidenceDigest,
						applied: true,
						deploymentDigest: 'd'.repeat(64),
					};
				return {
					...base,
					planDigest: request.plan?.planDigest,
					priorDeploymentReceiptDigest: request.deploymentReceiptDigest,
					rolledBack: true,
					rollbackDigest: 'e'.repeat(64),
				};
			};
			await dispatchAutonomousPhase(db, coordinator, worker, key, authorize, policy, run);
			let row = await repo.findById(tenantId, id);
			if (!row) throw new Error('Missing plan.');
			expect(row.payload).toMatchObject({
				executionStatus: 'planned',
				requiresApproval: true,
				spentCents: 2,
				reservedCents: 0,
			});
			await expect(
				queueAutonomousPhaseTransaction(
					db,
					coordinator,
					principal,
					id,
					'overspend',
					{ version: row.version, action: 'shadow', reserveBudgetCents: 29, reserveSteps: 2 },
					authorize,
					policy,
				),
			).rejects.toThrow();
			await queueAutonomousPhaseTransaction(
				db,
				coordinator,
				principal,
				id,
				'shadow',
				{ version: row.version, action: 'shadow', reserveBudgetCents: 5, reserveSteps: 2 },
				authorize,
				policy,
			);
			await dispatchAutonomousPhase(db, coordinator, worker, key, authorize, policy, run);
			row = await repo.findById(tenantId, id);
			if (!row) throw new Error('Missing shadow evidence.');
			expect(row.payload).toMatchObject({ executionStatus: 'awaiting_hitl', spentCents: 4 });
			const promote = {
				version: row.version,
				action: 'promote' as const,
				reserveBudgetCents: 5,
				reserveSteps: 2,
			};
			await expect(
				queueAutonomousPhaseTransaction(
					db,
					coordinator,
					principal,
					id,
					'no-approval',
					promote,
					authorize,
					policy,
				),
			).rejects.toMatchObject({ code: 'HITL_APPROVAL_REQUIRED' });
			await expect(
				queueAutonomousPhaseTransaction(
					db,
					coordinator,
					principal,
					id,
					'self-approval',
					{ ...promote, approvalId: 'approval' },
					authorize,
					policy,
				),
			).rejects.toMatchObject({ code: 'HITL_APPROVAL_DENIED' });
			approver = 'independent';
			await queueAutonomousPhaseTransaction(
				db,
				coordinator,
				principal,
				id,
				'promote',
				{ ...promote, approvalId: 'approval' },
				authorize,
				policy,
			);
			expect((await repo.findById(tenantId, id))?.payload.executionStatus).toBe('promotion_queued');
			await dispatchAutonomousPhase(db, coordinator, worker, key, authorize, policy, run);
			row = await repo.findById(tenantId, id);
			if (!row) throw new Error('Missing deployed receipt.');
			expect(row.payload.executionStatus).toBe('promoted');
			expect(row.payload.approvalEvidenceDigest).toHaveLength(64);
			await queueAutonomousPhaseTransaction(
				db,
				coordinator,
				principal,
				id,
				'rollback',
				{
					version: row.version,
					action: 'rollback',
					reserveBudgetCents: 5,
					reserveSteps: 2,
					approvalId: 'rollback-approval',
				},
				authorize,
				policy,
			);
			await dispatchAutonomousPhase(db, coordinator, worker, key, authorize, policy, run);
			expect((await repo.findById(tenantId, id))?.payload).toMatchObject({
				executionStatus: 'rolled_back',
				spentCents: 8,
				stepsUsed: 4,
				reservedCents: 0,
			});
			expect(calls).toBe(4);
			await expect(repo.deleteById(tenantId, id)).rejects.toThrow(
				'Autonomous job receipt history is immutable',
			);

			const over = await createAutonomousJobTransaction(
				coordinator,
				principal,
				'over',
				{ ...input, maxBudgetCents: 5, planningBudgetCents: 3 },
				key,
				authorize,
			);
			const excessive: AutonomousPhaseAdapter = async (request) => ({
				phase: 'plan',
				operationId: request.operationId,
				receiptId: 'over',
				costCents: 4,
				steps: 1,
				nodes,
			});
			await dispatchAutonomousPhase(db, coordinator, worker, key, authorize, policy, excessive);
			expect((await repo.findById(tenantId, over.result.jobId))?.payload).toMatchObject({
				executionStatus: 'budget_review',
				spentCents: 0,
				reservedCents: 3,
			});
		}
	});
});
