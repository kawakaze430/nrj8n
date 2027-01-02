import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	AiRouterDlpService,
	Nrj8nMutationCoordinator,
	type AiRouteAuthorizer,
	type AiQuoteProvider,
	type AiBudgetProvider,
	type AiDlpProvider,
	type R38Gateway,
	type ModelExecutionReceipt,
} from 'n8n-core';
import { randomBytes, randomUUID } from 'node:crypto';

describe('F10 DLP-bound AI routing and durable budget settlement', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('reserves before dispatch, recovers lost receipts, guards outputs and freezes new spend on provider overage', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			workflowId = 'workflow-a';
		let creatorRevoked = false;
		const authorizer: AiRouteAuthorizer = async (p, w, action) =>
			p.tenantId === tenantId &&
			w === workflowId &&
			(p.actorId === 'owner'
				? action !== 'dispatch' && !(creatorRevoked && action === 'route')
				: p.actorId === 'worker' && action === 'dispatch');
		let cap = 10000,
			quoteCost = 5000,
			providerCalls = 0,
			guardCalls = 0;
		const budget: AiBudgetProvider = async (t) => (t === tenantId ? cap : 0);
		const quotes: AiQuoteProvider = async (_p, scope, limits) => [
			{
				...scope,
				quoteId: randomUUID(),
				modelId: 'fixture-model',
				modelRevisionDigest: 'a'.repeat(64),
				tier: limits.tier,
				execution: 'external',
				costCeilingMicros: quoteCost,
				maxOutputTokens: limits.maxOutputTokens,
				estimatedLatencyMs: 1000,
				expiresAtMs: Date.now() + 60_000,
				policyDigest: 'b'.repeat(64),
			},
		];
		const guarded = new Map<string, string>();
		const dlp: AiDlpProvider = {
			prepare: async (_p, scope, operationId, purpose, text) => {
				guardCalls++;
				const runId = purpose + '-' + operationId,
					blocked = text.includes('BLOCK');
				if (!blocked)
					guarded.set(
						runId,
						purpose === 'input' ? 'sanitized-input-fixture' : 'sanitized-output-fixture',
					);
				return {
					...scope,
					operationId,
					runId,
					purpose,
					destinationType: 'r38_llm',
					status: blocked ? 'blocked' : 'ready',
					policyDigest: 'c'.repeat(64),
					expiresAtMs: Date.now() + 300_000,
				};
			},
			readSanitized: async (_p, receipt) => {
				const safe = guarded.get(receipt.runId);
				if (!safe) throw new Error('DLP value unavailable');
				return Buffer.from(safe);
			},
		};
		const receipts = new Map<string, ModelExecutionReceipt>();
		const gateway: R38Gateway = {
			lookup: async (_p, request) => receipts.get(request.operationId) ?? null,
			apply: async (_p, request, sanitized) => {
				providerCalls++;
				expect(sanitized.toString()).toBe('sanitized-input-fixture');
				expect(request.maxCostMicros).toBe(5000);
				const receipt: ModelExecutionReceipt = {
					tenantId,
					workflowId,
					operationId: request.operationId,
					quoteId: request.quote.quoteId,
					modelRevisionDigest: request.quote.modelRevisionDigest,
					receiptId: randomUUID(),
					completed: true,
					billedMicros: providerCalls === 1 ? 4000 : 6000,
					elapsedMs: 1000,
					outputTokens: 30,
					outputText: 'private-provider-output-fixture',
				};
				receipts.set(request.operationId, receipt);
				if (providerCalls === 1) throw new Error('provider response lost');
				return receipt;
			},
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
		const service = new AiRouterDlpService(
			db,
			coordinator,
			authorizer,
			dlp,
			quotes,
			budget,
			gateway,
			randomBytes(32),
		);
		const input = {
			workflowId,
			tier: 'balanced',
			prompt: 'private-input-secret-fixture',
			maxCostMicros: 5000,
			maxLatencyMs: 5000,
			maxOutputTokens: 100,
		};
		expect(
			(await service.create(owner, 'blocked', { ...input, prompt: 'BLOCK' })).result.status,
		).toBe('blocked_dlp');
		expect(providerCalls).toBe(0);
		const attempts = await Promise.all(
			Array.from({ length: 3 }, async (_, i) => await service.create(owner, 'request-' + i, input)),
		);
		const queued = attempts.filter((r) => r.result.status === 'queued');
		expect(queued).toHaveLength(2);
		expect(attempts.filter((r) => r.result.status === 'blocked_budget')).toHaveLength(1);
		const beforeReplayGuardCalls = guardCalls;
		const replay = await service.create(owner, 'request-0', input);
		expect(replay.deduplicated).toBe(true);
		expect(replay.result.id).toBe(attempts[0].result.id);
		await expect(
			service.create(owner, 'request-0', { ...input, prompt: 'changed-input-fixture' }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		expect(guardCalls).toBe(beforeReplayGuardCalls);
		expect(providerCalls).toBe(0);
		const first = queued[0].result,
			second = queued[1].result;
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, first.id)).toBeNull();
		await expect(service.dispatch(owner, first.id)).rejects.toMatchObject({
			code: 'AI_ROUTE_DENIED',
		});
		const routeTable = '"' + (prefix + 'nrj8n_ai_routing_traces_f10').replace(/"/g, '""') + '"';
		const budgetTable = '"' + (prefix + 'nrj8n_ai_daily_budget_f10').replace(/"/g, '""') + '"';
		const state = async () => {
			const r = await db.query<{ spent_micros: string; reserved_micros: string }>(
				`SELECT spent_micros,reserved_micros FROM ${budgetTable} WHERE tenant_id=$1`,
				[tenantId],
			);
			return {
				spent: Number(r.rows[0].spent_micros),
				reserved: Number(r.rows[0].reserved_micros),
			};
		};
		expect(await state()).toEqual({ spent: 0, reserved: 10000 });
		await expect(service.dispatch(worker, first.id)).rejects.toThrow('provider response lost');
		expect(providerCalls).toBe(1);
		expect(await state()).toEqual({ spent: 0, reserved: 10000 });
		await db.query(
			`UPDATE ${routeTable} SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND id=$2`,
			[tenantId, first.id],
		);
		expect(await service.dispatch(worker, first.id)).toMatchObject({
			status: 'completed',
			receipt: { billedMicros: 4000 },
		});
		expect(providerCalls).toBe(1);
		expect(await state()).toEqual({ spent: 4000, reserved: 5000 });
		const safe = await service.readOutput(owner, first.id);
		expect(safe.toString()).toBe('sanitized-output-fixture');
		safe.fill(0);
		expect(await service.dispatch(worker, first.id)).toBeNull();
		quoteCost = 1000;
		const cheap = await service.create(owner, 'cheap', { ...input, maxCostMicros: 1000 });
		expect(cheap.result.status).toBe('queued');
		expect(await state()).toEqual({ spent: 4000, reserved: 6000 });
		expect((await service.remove(owner, cheap.result.id, 'cancel', 1))?.result.status).toBe(
			'cancelled',
		);
		expect(await state()).toEqual({ spent: 4000, reserved: 5000 });
		const revoked = await service.create(owner, 'revoked-request', {
			...input,
			maxCostMicros: 1000,
		});
		expect(revoked.result.status).toBe('queued');
		expect(await state()).toEqual({ spent: 4000, reserved: 6000 });
		creatorRevoked = true;
		expect(await service.dispatch(worker, revoked.result.id)).toMatchObject({
			status: 'blocked_dlp',
		});
		expect(await state()).toEqual({ spent: 4000, reserved: 5000 });
		expect(providerCalls).toBe(1);
		creatorRevoked = false;
		quoteCost = 5000;
		expect(await service.dispatch(worker, second.id)).toMatchObject({
			status: 'review_required',
			receipt: { billedMicros: 6000, overBudget: true },
		});
		expect(await state()).toEqual({ spent: 4000, reserved: 5000 });
		cap = 20000;
		expect((await service.create(owner, 'after-overage', input)).result.status).toBe(
			'blocked_budget',
		);
		expect(providerCalls).toBe(2);
		await expect(service.readOutput(owner, second.id)).rejects.toMatchObject({
			code: 'AI_OUTPUT_UNAVAILABLE',
		});
		const persisted = JSON.stringify(
			(await db.query(`SELECT * FROM ${routeTable} WHERE tenant_id=$1`, [tenantId])).rows,
		);
		expect(persisted).not.toContain(input.prompt);
		expect(persisted).not.toContain('private-provider-output-fixture');
	}, 60_000);
});
