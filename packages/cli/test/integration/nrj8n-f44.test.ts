import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	RunawayBreakerService,
	Nrj8nMutationCoordinator,
	type RunawayAuthorizer,
	type RuntimePolicyProvider,
	type RuntimeStepQuoteProvider,
	type RuntimeReceiptProvider,
	type StepReceipt,
	type HaltReceipt,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F44 distributed runtime step admission and receipt settlement', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('atomically caps competing executions, records actual overage and requires real halt receipt', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' };
		const authorizer: RunawayAuthorizer = async (p, _executionId, action) =>
			(
				p.tenantId === tenantId &&
					(p.actorId === 'owner'
						? ['create', 'read'].includes(action)
						: p.actorId === 'worker' && !['create', 'read'].includes(action))
			);
		let cap = 100;
		const policy: RuntimePolicyProvider = async (p, executionId) => ({
				tenantId: p.tenantId,
				executionId,
				limits: {
					maxSteps: 5,
					maxDepth: 2,
					maxWallClockMs: executionId === 'short' ? 1000 : 60000,
					maxSpendMicros: 80,
					maxTokens: 100,
				},
				tenantLimitMicros: cap,
				tenantLimitTokens: 100,
				alertChannel: 'slack',
			});
		const quotes: RuntimeStepQuoteProvider = async (p, executionId, stepId) => ({
				tenantId: p.tenantId,
				executionId,
				stepId,
				scopeDigest: 'a'.repeat(64),
				depth: 1,
				maxSpendMicros: stepId === 'first' ? 60 : stepId === 'cancel' ? 10 : 30,
				maxTokens: 5,
				maxDurationMs: executionId === 'short' ? 2000 : 10000,
			});
		const stepReceipts = new Map<string, StepReceipt>(),
			haltReceipts = new Map<string, HaltReceipt>();
		const receipts: RuntimeReceiptProvider = {
			readStep: async (_p, _e, _s, _a, id) => stepReceipts.get(id) ?? null,
			readHalt: async (_p, _e, _t, id) => haltReceipts.get(id) ?? null,
		};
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
		const coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
		const service = new RunawayBreakerService(
			db,
			coordinator,
			authorizer,
			policy,
			quotes,
			receipts,
		);
		const a = (await service.create(owner, 'a', { executionId: 'exec-a' })).result,
			b = (await service.create(owner, 'b', { executionId: 'exec-b' })).result;
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, a.id)).toBeNull();
		expect((await service.create(owner, 'a', { executionId: 'exec-a' })).deduplicated).toBe(true);
		await expect(service.create(owner, 'a', { executionId: 'different' })).rejects.toMatchObject({
			code: 'IDEMPOTENCY_PAYLOAD_CONFLICT',
		});
		await expect(service.admit(owner, a.id, 'bad', 'first')).rejects.toMatchObject({
			code: 'BREAKER_ACCESS_DENIED',
		});
		const results = await Promise.all(
			[a, b].map(async (execution) => ({
				execution,
				result: await service.admit(worker, execution.id, 'admit-' + execution.id, 'first'),
			})),
		);
		const allowed = results.filter((r) => r.result?.result.allowed);
		expect(allowed).toHaveLength(1);
		expect(results.filter((r) => !r.result?.result.allowed)[0].result?.result.reason).toBe(
			'tenant_spend_ceiling',
		);
		const winner = allowed[0].execution,
			permit = allowed[0].result?.result.admissionId;
		if (!permit) throw new Error('Missing admitted step');
		const budgetTable =
			'"' + (prefix + 'nrj8n_breaker_tenant_budget_f44').replace(/"/g, '""') + '"';
		const execTable =
			'"' + (prefix + 'nrj8n_runaway_circuit_breakers_f44').replace(/"/g, '""') + '"';
		const stepTable = '"' + (prefix + 'nrj8n_breaker_steps_f44').replace(/"/g, '""') + '"';
		const currentBudget = async () => {
			const r = await db.query<{ spent_micros: string; reserved_micros: string }>(
				`SELECT spent_micros,reserved_micros FROM ${budgetTable} WHERE tenant_id=$1`,
				[tenantId],
			);
			return {
				spent: Number(r.rows[0].spent_micros),
				reserved: Number(r.rows[0].reserved_micros),
			};
		};
		expect(await currentBudget()).toEqual({ spent: 0, reserved: 60 });
		expect(
			(await service.startStep(worker, winner.id, 'first', permit, 'start'))?.result.allowed,
		).toBe(true);
		await expect(
			service.cancelStep(worker, winner.id, 'first', permit, 'cancel-started'),
		).rejects.toMatchObject({ code: 'BREAKER_STEP_NOT_CANCELLABLE' });
		await expect(
			service.settle(worker, winner.id, 'first', permit, 'missing', 'settle-missing'),
		).rejects.toMatchObject({ code: 'BREAKER_RECEIPT_MISSING' });
		const firstReceipt: StepReceipt = {
			tenantId,
			executionId: winner.executionId,
			stepId: 'first',
			admissionId: permit,
			scopeDigest: 'a'.repeat(64),
			receiptId: 'receipt-first',
			actualSpendMicros: 40,
			actualTokens: 3,
			finishedAtMs: Date.now(),
		};
		stepReceipts.set(firstReceipt.receiptId, firstReceipt);
		expect(
			(await service.settle(worker, winner.id, 'first', permit, firstReceipt.receiptId, 'settle'))
				?.result.counters.spentMicros,
		).toBe(40);
		expect(
			(await service.settle(worker, winner.id, 'first', permit, firstReceipt.receiptId, 'settle'))
				?.deduplicated,
		).toBe(true);
		expect(await currentBudget()).toEqual({ spent: 40, reserved: 0 });
		const cancelled = (await service.admit(worker, winner.id, 'cancel-admit', 'cancel'))?.result
			.admissionId;
		if (!cancelled) throw new Error('Missing unstarted step');
		await service.cancelStep(worker, winner.id, 'cancel', cancelled, 'cancel-reserved');
		expect(await currentBudget()).toEqual({ spent: 40, reserved: 0 });
		const next = (await service.admit(worker, winner.id, 'next-admit', 'next'))?.result
			.admissionId;
		if (!next) throw new Error('Missing second step');
		expect(
			(await service.startStep(worker, winner.id, 'next', next, 'start-next'))?.result.allowed,
		).toBe(true);
		const overage: StepReceipt = {
			...firstReceipt,
			stepId: 'next',
			admissionId: next,
			receiptId: 'receipt-overage',
			actualSpendMicros: 45,
			actualTokens: 6,
			finishedAtMs: Date.now(),
		};
		stepReceipts.set(overage.receiptId, overage);
		const settled = await service.settle(
			worker,
			winner.id,
			'next',
			next,
			overage.receiptId,
			'settle-next',
		);
		expect(settled?.result).toMatchObject({
			status: 'suspend_requested',
			overBudgetSpendMicros: 5,
			stepReceipt: { overReservedMicros: 15, overReservedTokens: 1 },
		});
		expect(await currentBudget()).toEqual({ spent: 85, reserved: 0 });
		const trip = settled?.result.tripId;
		if (!trip) throw new Error('Missing trip request');
		const persisted = await db.query<{ tripped_at_ms: string }>(
			`SELECT tripped_at_ms FROM ${execTable} WHERE tenant_id=$1 AND id=$2`,
			[tenantId, winner.id],
		);
		const stoppedAtMs = Math.max(Date.now(), Number(persisted.rows[0].tripped_at_ms));
		const halt: HaltReceipt = {
			tenantId,
			executionId: winner.executionId,
			tripId: trip,
			receiptId: 'halt',
			engineStopped: true,
			stoppedAtMs,
			alertDelivered: false,
			alertReceiptId: null,
		};
		haltReceipts.set('halt', halt);
		expect((await service.observeHalt(worker, winner.id, 'halt', 'halt'))?.result).toMatchObject({
			status: 'suspended',
			haltReceipt: {
				alertDelivered: false,
				haltLatencyMs: stoppedAtMs - Number(persisted.rows[0].tripped_at_ms),
			},
		});
		cap = 1000;
		const third = (await service.create(owner, 'third', { executionId: 'third' })).result;
		expect((await service.admit(worker, third.id, 'budget-review', 'next'))?.result.reason).toBe(
			'tenant_budget_review',
		);
		expect(await currentBudget()).toEqual({ spent: 85, reserved: 0 });
		await expect(
			db.query(`DELETE FROM ${stepTable} WHERE tenant_id=$1 AND breaker_id=$2`, [
				tenantId,
				winner.id,
			]),
		).rejects.toThrow('Runtime step history is immutable');
	}, 60_000);
});
