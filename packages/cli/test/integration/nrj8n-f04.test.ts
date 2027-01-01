import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	type AgentOrchestrationPayload,
	type AgentRunAuthorizer,
	cancelAgentRunTransaction,
	createAgentRunTransaction,
	createNrj8nQueryExecutor,
	dispatchAgentRunBatch,
	type McpReadOnlyToolAdapter,
	Nrj8nMutationCoordinator,
	PostgresFeatureStateRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
	readAgentExtraction,
	type R38InferenceFn,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F04 durable grounded extraction worker', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());

	it('queues encrypted work exactly once then runs an authorized read-only tool and grounds results', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const tenantId = randomUUID();
		const principal = { tenantId, actorId: 'creator' };
		const worker = { tenantId, actorId: 'worker' };
		const encryptionKey = 'ab'.repeat(32);
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		// Trusted test fixture: the production host must supply native tenant/model
		// and actual read-only MCP registry authorization.
		const authorize: AgentRunAuthorizer = async (actor, _route, tools) =>
			Promise.resolve(
				actor.tenantId === tenantId &&
					actor.actorId === principal.actorId &&
					tools.every((tool) => tool === 'lookup'),
			);
		const input = {
			agentName: 'structured',
			prompt: 'city: AlphanumericSecretDelhi',
			allowedTools: ['lookup'],
			outputSchemaKeys: ['city'],
			maxIterations: 3,
			modelRoute: 'r38-primary' as const,
		};
		const created = await Promise.all(
			Array.from(
				{ length: 4 },
				async () =>
					await createAgentRunTransaction(
						coordinator,
						principal,
						'one',
						input,
						encryptionKey,
						authorize,
					),
			),
		);
		expect(created.filter((run) => !run.deduplicated)).toHaveLength(1);
		expect(new Set(created.map((item) => item.result.runId)).size).toBe(1);
		const id = created[0].result.runId;
		await expect(
			createAgentRunTransaction(
				coordinator,
				principal,
				'one',
				{
					...input,
					prompt: 'city: Changed',
				},
				encryptionKey,
				authorize,
			),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		await expect(
			createAgentRunTransaction(
				coordinator,
				principal,
				'bad-tool',
				{
					...input,
					allowedTools: ['unauthorized'],
				},
				encryptionKey,
				authorize,
			),
		).rejects.toMatchObject({ code: 'AGENT_RUN_FORBIDDEN' });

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
		const repo = new PostgresFeatureStateRepository<AgentOrchestrationPayload>(
			db,
			'nrj8n_core_f04_state_f04',
		);
		const queued = await repo.findById(tenantId, id);
		expect(queued).toMatchObject({ status: 'queued', version: 1 });
		expect(JSON.stringify(queued)).not.toContain('AlphanumericSecretDelhi');
		expect(await repo.findById(randomUUID(), id)).toBeNull();

		let inferenceCalls = 0;
		let toolCalls = 0;
		const inference: R38InferenceFn = async (context) => {
			inferenceCalls += 1;
			expect(context.principal).toEqual(principal);
			expect(context.operationId).toContain(id);
			if (!context.observations.length)
				return Promise.resolve({ kind: 'tool', tool: 'lookup', args: { city: 'Delhi' } });
			expect(context.observations).toEqual([{ tool: 'lookup', output: { found: true } }]);
			return Promise.resolve({
				kind: 'result',
				fields: { city: 'AlphanumericSecretDelhi' },
				confidence: 0.91,
			});
		};
		const tools: McpReadOnlyToolAdapter = {
			authorize: async (actor, tool) =>
				Promise.resolve(actor.tenantId === tenantId && tool === 'lookup'),
			invoke: async (context) => {
				expect(context.operationId).toBe(`agent:${id}:step:0`);
				expect(context.args).toEqual({ city: 'Delhi' });
				toolCalls += 1;
				return Promise.resolve({ found: true });
			},
		};
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId,
			eventKey: 'other',
			topic: 'unrelated',
			payload: { harmless: true },
		});
		expect(
			await dispatchAgentRunBatch(
				db,
				coordinator,
				{ ...worker, tenantId: randomUUID() },
				encryptionKey,
				authorize,
				inference,
				tools,
			),
		).toHaveLength(0);
		const completed = await dispatchAgentRunBatch(
			db,
			coordinator,
			worker,
			encryptionKey,
			authorize,
			inference,
			tools,
		);
		expect(completed[0].result).toMatchObject({ runId: id, status: 'completed', version: 2 });
		expect(toolCalls).toBe(1);
		expect(inferenceCalls).toBe(2);
		expect(
			await dispatchAgentRunBatch(
				db,
				coordinator,
				worker,
				encryptionKey,
				authorize,
				inference,
				tools,
			),
		).toHaveLength(0);
		expect(inferenceCalls).toBe(2);
		const persisted = await repo.findById(tenantId, id);
		expect(persisted).toMatchObject({
			status: 'completed',
			payload: {
				confidenceScore: 1,
				effectiveModelRoute: 'r38-primary',
				degradedFallbackUsed: false,
				toolTrace: [{ tool: 'lookup', allowed: true, outcome: 'completed' }],
			},
		});
		expect(JSON.stringify(persisted)).not.toContain('AlphanumericSecretDelhi');
		if (!persisted) throw new Error('Missing stored result.');
		expect(readAgentExtraction(persisted, principal, encryptionKey)?.fields).toEqual({
			city: 'AlphanumericSecretDelhi',
		});
		expect(() =>
			readAgentExtraction(persisted, { ...principal, actorId: 'stranger' }, encryptionKey),
		).toThrow();
		expect(await new PostgresUsageLedgerRepository(db).listByTenant(tenantId)).toHaveLength(2);
		expect(await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30, 'unrelated')).toHaveLength(
			1,
		);

		const bad = await createAgentRunTransaction(
			coordinator,
			principal,
			'bad-result',
			input,
			encryptionKey,
			authorize,
		);
		const hallucination: R38InferenceFn = async () =>
			Promise.resolve({ kind: 'result', fields: { city: 'invented' }, confidence: 0.99 });
		await dispatchAgentRunBatch(db, coordinator, worker, encryptionKey, authorize, hallucination);
		const fallback = await repo.findById(tenantId, bad.result.runId);
		expect(fallback).toMatchObject({
			status: 'completed',
			payload: { effectiveModelRoute: 'local-heuristic', degradedFallbackUsed: true },
		});
		if (!fallback) throw new Error('Missing fallback result.');
		expect(readAgentExtraction(fallback, principal, encryptionKey)?.fields).toEqual({
			city: 'AlphanumericSecretDelhi',
		});

		const denied = await createAgentRunTransaction(
			coordinator,
			principal,
			'denied-tool',
			input,
			encryptionKey,
			authorize,
		);
		const disallowed: R38InferenceFn = async () =>
			Promise.resolve({ kind: 'tool', tool: 'outside', args: {} });
		await dispatchAgentRunBatch(
			db,
			coordinator,
			worker,
			encryptionKey,
			authorize,
			disallowed,
			tools,
		);
		expect((await repo.findById(tenantId, denied.result.runId))?.payload.failureCode).toBe(
			'POLICY_DENIED',
		);
		expect(toolCalls).toBe(1);

		const cancel = await createAgentRunTransaction(
			coordinator,
			principal,
			'cancel',
			input,
			encryptionKey,
			authorize,
		);
		await cancelAgentRunTransaction(
			db,
			coordinator,
			principal,
			cancel.result.runId,
			'cancel-key',
			{
				version: 1,
				status: 'cancelled',
			},
			encryptionKey,
			authorize,
		);
		await dispatchAgentRunBatch(
			db,
			coordinator,
			worker,
			encryptionKey,
			authorize,
			inference,
			tools,
		);
		expect((await repo.findById(tenantId, cancel.result.runId))?.status).toBe('cancelled');
		expect(inferenceCalls).toBe(2);
		await expect(repo.deleteById(tenantId, id)).rejects.toThrow('Agent run history is immutable');
	});
});
