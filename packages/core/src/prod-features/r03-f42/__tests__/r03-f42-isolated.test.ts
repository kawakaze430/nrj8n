import { randomBytes } from 'node:crypto';
import {
	CachedReplayCursor,
	sealReplayValue,
	openReplayValue,
	type ReplayFrame,
} from '../../../prod-batch-9/features/r03-f42-cached-replay';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-9/features/r03-f42-llm-replay';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F42 (llm-replay) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000014200-CreateNrj8nR03F42Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_llm_replay_snapshots_f42');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-9/features/r03-f42-llm-replay.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F42 cache-only replay protocol', () => {
	it('authenticates stored frames and does not advance or call a provider after divergence', () => {
		const key = randomBytes(32),
			frame: ReplayFrame = {
				stepIndex: 0,
				nodeId: 'node',
				kind: 'llm',
				providerId: 'model',
				request: { prompt: 'private' },
				response: { text: 'cached' },
			};
		const scope = ['frame', 'tenant', 'snapshot', 'execution', 0],
			sealed = sealReplayValue(frame, key, scope);
		expect(JSON.stringify(sealed)).not.toContain('private');
		expect(openReplayValue(sealed, key, scope)).toEqual(frame);
		expect(() =>
			openReplayValue(sealed, key, ['frame', 'other', 'snapshot', 'execution', 0]),
		).toThrow();
		const cursor = new CachedReplayCursor([frame], 0, null);
		expect(() => cursor.consume({ ...frame, request: { prompt: 'different' } })).toThrow(
			'live calls forbidden',
		);
		expect(cursor.consume(frame)).toEqual(frame.response);
		expect(cursor.metrics()).toMatchObject({
			cachedReads: 1,
			rejectedInvocations: 1,
			complete: true,
		});
	});
});
