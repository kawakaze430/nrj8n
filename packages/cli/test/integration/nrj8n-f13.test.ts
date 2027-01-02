import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createCloudEventsBridgeRule,
	createNrj8nQueryExecutor,
	CloudEventsBridgeService,
	type CloudEventsBridgePayload,
	enqueueCloudEventsBridgeEvent,
	Nrj8nMutationCoordinator,
	PostgresBatch3FeatureRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from 'n8n-core';

describe('F13 registered PostgreSQL bridge', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());

	it('registers a scoped rule and atomically deduplicates event identity across actors', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const [project, other] = await Promise.all([createTeamProject(), createTeamProject()]);
		const principal = { tenantId: project.id, actorId: 'actor-a' };
		const reviewer = { tenantId: project.id, actorId: 'actor-b' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		// The production CLI adapter must supply its native project/workflow authorization.
		const authorize = async (_db: SqlQueryExecutor, tenantId: string, workflowId: string) =>
			tenantId === project.id && workflowId === 'authorized-target';
		const input = {
			sourceEventType: 'workflow.completed',
			targetWorkflowId: 'authorized-target',
			filterExpression: '{"path":"status","equals":"complete"}',
		};
		await expect(
			createCloudEventsBridgeRule(
				coordinator,
				principal,
				'forbidden',
				{
					...input,
					targetWorkflowId: 'unauthorized-target',
				},
				authorize,
			),
		).rejects.toMatchObject({ code: 'WORKFLOW_TARGET_FORBIDDEN' });
		const rule = await createCloudEventsBridgeRule(
			coordinator,
			principal,
			'rule-one',
			input,
			authorize,
		);
		const ruleId = rule.result.ruleId;
		const event = {
			specversion: '1.0',
			id: 'event-one',
			source: '/source',
			type: input.sourceEventType,
			tenantid: project.id,
			data: { status: 'complete' },
		};
		await expect(
			enqueueCloudEventsBridgeEvent(
				coordinator,
				principal,
				ruleId,
				{
					...event,
					tenantid: other.id,
				},
				authorize,
			),
		).rejects.toMatchObject({ code: 'EVENT_TENANT_MISMATCH' });

		const results = await Promise.all([
			enqueueCloudEventsBridgeEvent(coordinator, principal, ruleId, event, authorize),
			enqueueCloudEventsBridgeEvent(coordinator, reviewer, ruleId, event, authorize),
		]);
		expect(results.every((result) => result.result.matched)).toBe(true);
		expect(new Set(results.map((result) => result.result.outboxId)).size).toBe(1);
		await expect(
			enqueueCloudEventsBridgeEvent(
				coordinator,
				{
					tenantId: project.id,
					actorId: 'actor-c',
				},
				ruleId,
				{ ...event, data: { status: 'changed' } },
				authorize,
			),
		).rejects.toMatchObject({ code: 'EVENT_IDENTITY_CONFLICT' });
		const unmatched = await enqueueCloudEventsBridgeEvent(
			coordinator,
			principal,
			ruleId,
			{
				...event,
				id: 'unmatched',
				data: { status: 'pending' },
			},
			authorize,
		);
		expect(unmatched.result).toEqual({ matched: false, outboxId: null });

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
		const repo = new PostgresBatch3FeatureRepository<CloudEventsBridgePayload>(
			db,
			'nrj8n_cloudevents_bridge_f13',
		);
		const ledger = new PostgresUsageLedgerRepository(db);
		expect(await ledger.listByTenant(project.id)).toHaveLength(2);
		const claims = await new PostgresNrj8nOutbox(db).claim(project.id);
		expect(claims).toHaveLength(1);
		expect(claims[0].topic).toBe('nrj8n.cloudevents.bridge.dispatch');
		expect(await repo.findById(other.id, ruleId)).toBeNull();
		const service = new CloudEventsBridgeService(repo, ledger);
		const paused = await service.update(principal, ruleId, { version: 1, status: 'paused' });
		expect(paused.status).toBe('paused');
		await expect(
			enqueueCloudEventsBridgeEvent(
				coordinator,
				principal,
				ruleId,
				{
					...event,
					id: 'while-paused',
				},
				authorize,
			),
		).rejects.toMatchObject({ code: 'BRIDGE_RULE_INACTIVE' });
	});
});
