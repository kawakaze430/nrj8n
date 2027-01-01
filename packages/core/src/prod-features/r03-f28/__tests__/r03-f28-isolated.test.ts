import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-6/features/r03-f28-lightrag-graph';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F28 (lightrag-graph) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000012800-CreateNrj8nR03F28Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_graph_sync_entities_f28');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-6/features/r03-f28-lightrag-graph.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F28 bounded graph fallback and real adapter contract', () => {
	const entities = [
		{ id: 'a', label: 'A', entityType: 'person' },
		{ id: 'b', label: 'B', entityType: 'person' },
		{ id: 'c', label: 'C', entityType: 'person' },
	];
	const edges = [
		{ source: 'a', target: 'b', relation: 'knows', weight: 1 },
		{ source: 'b', target: 'c', relation: 'knows', weight: 1 },
	];
	it('validates duplicates and dangling edges, bounds hops, and preserves deterministic digests', () => {
		const one = FeatureModule.traverseBoundedMultiHop(entities, edges, 'a', 1);
		const two = FeatureModule.traverseBoundedMultiHop(entities, edges, 'a', 2);
		expect(one.visitedEntityIds).toEqual(['a', 'b']);
		expect(two.visitedEntityIds).toEqual(['a', 'b', 'c']);
		expect(
			FeatureModule.traverseBoundedMultiHop([...entities].reverse(), [...edges].reverse(), 'a', 2)
				.subgraphDigestSha256,
		).toBe(two.subgraphDigestSha256);
		expect(() =>
			FeatureModule.traverseBoundedMultiHop(
				[...entities, { id: 'a', label: 'A', entityType: 'person' }],
				edges,
				'a',
				2,
			),
		).toThrow();
		expect(() =>
			FeatureModule.traverseBoundedMultiHop(
				entities,
				[...edges, { source: 'a', target: 'missing', relation: 'knows', weight: 1 }],
				'a',
				2,
			),
		).toThrow();
		expect(() => FeatureModule.traverseBoundedMultiHop(entities, edges, 'a', 4)).toThrow();
		expect(
			FeatureModule.traverseBoundedMultiHop(
				entities,
				[...edges, { source: 'c', target: 'a', relation: 'cycle', weight: 1 }],
				'a',
				2,
			).hasCycle,
		).toBe(true);
	});
	it('rejects caller simulated latency and returned graph outside the authenticated scope', async () => {
		const input = {
			graphNamespace: 'graph',
			seedEntityId: 'a',
			maxHops: 2,
			entities,
			edges,
			rejectCycles: false,
		};
		expect(
			FeatureModule.CreateLightRagGraphSchema.safeParse({ ...input, simulatedQueryLatencyMs: 1 })
				.success,
		).toBe(false);
		const scope = { namespace: 'graph', seedEntityId: 'a', entities, edges };
		const principal = { tenantId: 'tenant', actorId: 'actor' };
		const authorize = () => Promise.resolve(true);
		await expect(
			FeatureModule.queryAuthorizedR42Graph(principal, scope, 2, 'key', authorize, () =>
				Promise.resolve({
					tenantId: 'other',
					graphNamespace: 'graph',
					seedEntityId: 'a',
					entities,
					edges,
				}),
			),
		).rejects.toMatchObject({ code: 'GRAPH_SCOPE_MISMATCH' });
		const value = await FeatureModule.queryAuthorizedR42Graph(
			principal,
			scope,
			2,
			'key',
			authorize,
			() =>
				Promise.resolve({
					tenantId: 'tenant',
					graphNamespace: 'graph',
					seedEntityId: 'a',
					entities,
					edges,
				}),
		);
		expect(value).toMatchObject({
			queryMode: 'hybrid-multi-hop',
			degradedFallbackUsed: false,
			visitedEntityIds: ['a', 'b', 'c'],
		});
		expect(value.queryLatencyMs).toBeGreaterThanOrEqual(0);
	});
});
