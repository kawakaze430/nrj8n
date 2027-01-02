import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-3/features/r03-f14-hybrid-search';

import {
	fuseAuthorizedRanks,
	computeReciprocalRankFusion,
} from '../../../prod-batch-3/features/r03-f14-rank-fusion';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F14 (hybrid-search) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000011400-CreateNrj8nR03F14Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_hybrid_search_index_f14');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-3/features/r03-f14-hybrid-search.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F14 deterministic ACL-filtered reciprocal rank fusion', () => {
	it('compresses denied ranks and resolves ties deterministically', () => {
		const [a, b, hidden] = ['a', 'b', 'hidden'].map((documentId) => ({
			documentId,
			revision: 'rev',
		}));
		const result = fuseAuthorizedRanks([hidden, a, b], [b, a], [a, b], 10);
		expect(result.map((x) => x.documentId)).toEqual(['a', 'b']);
		expect(result[0]).toMatchObject({ lexicalRank: 1, vectorRank: 2 });
		expect(fuseAuthorizedRanks([a, a, b], [], [a, b], 10).map((x) => x.lexicalRank)).toEqual([
			1, 2,
		]);
		expect(() => computeReciprocalRankFusion(0, 1)).toThrow();
	});
});
