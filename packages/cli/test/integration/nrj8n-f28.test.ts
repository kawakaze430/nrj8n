import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createLightRagGraphTransaction,
	createNrj8nQueryExecutor,
	type GraphAuthorizer,
	type LightRagGraphPayload,
	Nrj8nMutationCoordinator,
	PostgresBatch6FeatureRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
	updateLightRagGraphTransaction,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F28 registered graph snapshot and durable enrichment intent', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('deduplicates snapshots, fails closed on scope and keeps honest local fallback', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			principal = { tenantId, actorId: 'actor' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const authorize: GraphAuthorizer = async (actor, scope) =>
			actor.tenantId === tenantId && scope.namespace === 'graph';
		const input = {
			graphNamespace: 'graph',
			seedEntityId: 'a',
			maxHops: 2,
			rejectCycles: true,
			entities: [
				{ id: 'a', label: 'A', entityType: 'person' },
				{ id: 'b', label: 'B', entityType: 'person' },
				{ id: 'c', label: 'C', entityType: 'person' },
			],
			edges: [
				{ source: 'a', target: 'b', relation: 'knows', weight: 1 },
				{ source: 'b', target: 'c', relation: 'knows', weight: 1 },
			],
		};
		await expect(
			createLightRagGraphTransaction(
				coordinator,
				principal,
				'forbidden',
				{ ...input, graphNamespace: 'other' },
				authorize,
			),
		).rejects.toMatchObject({ code: 'GRAPH_FORBIDDEN' });
		const results = await Promise.all(
			Array.from(
				{ length: 3 },
				async () =>
					await createLightRagGraphTransaction(coordinator, principal, 'one', input, authorize),
			),
		);
		expect(results.filter((result) => !result.deduplicated)).toHaveLength(1);
		const id = results[0].result.graphId;
		expect(new Set(results.map((result) => result.result.graphId)).size).toBe(1);
		await expect(
			createLightRagGraphTransaction(
				coordinator,
				principal,
				'one',
				{ ...input, maxHops: 3 },
				authorize,
			),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			prefix,
		);
		{
			const repo = new PostgresBatch6FeatureRepository<LightRagGraphPayload>(
				db,
				'nrj8n_graph_sync_entities_f28',
			);
			const row = await repo.findById(tenantId, id);
			expect(row?.payload).toMatchObject({
				queryMode: 'local-1hop-fallback',
				degradedFallbackUsed: true,
				slaTargetMet: null,
				visitedEntityIds: ['a', 'b'],
			});
			expect(await repo.findById(randomUUID(), id)).toBeNull();
			await expect(
				updateLightRagGraphTransaction(
					db,
					coordinator,
					principal,
					id,
					'cycle',
					{ version: 1, appendEdges: [{ source: 'c', target: 'a', relation: 'cycle', weight: 1 }] },
					authorize,
				),
			).rejects.toMatchObject({ code: 'GRAPH_CYCLE_DETECTED' });
			const updated = await updateLightRagGraphTransaction(
				db,
				coordinator,
				principal,
				id,
				'update',
				{ version: 1, maxHops: 3 },
				authorize,
			);
			expect(updated.result.version).toBe(2);
			expect(await new PostgresUsageLedgerRepository(db).listByTenant(tenantId)).toHaveLength(2);
			const claims = await new PostgresNrj8nOutbox(db).claim(tenantId);
			expect(claims).toHaveLength(2);
			expect(claims.every((claim) => claim.topic === 'nrj8n.r42.enrich')).toBe(true);
			await expect(repo.deleteById(tenantId, id)).rejects.toThrow(
				'Graph snapshot history is immutable',
			);
		}
	});
});
