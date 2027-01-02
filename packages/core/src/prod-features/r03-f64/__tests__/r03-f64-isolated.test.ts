import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-13/features/r03-f64-otel-attribution';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F64 (otel-attribution) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000016400-CreateNrj8nR03F64Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_otel_cost_attribution_f64');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-13/features/r03-f64-otel-attribution.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F64 actual W3C scope and measured trace graph', () => {
	it('rejects zero ids and refuses caller-supplied spend or export success', () => {
		expect(
			FeatureModule.parseTraceparent('00-' + '0'.repeat(32) + '-' + 'a'.repeat(16) + '-01'),
		).toBeNull();
		expect(
			FeatureModule.parseTraceparent(
				FeatureModule.formatTraceparent('a'.repeat(32), 'b'.repeat(16), 1),
			)?.sampled,
		).toBe(true);
		expect(
			FeatureModule.CreateOtelAttributionSchema.safeParse({
				workflowId: 'wf',
				executionId: 'exec',
				traceId: 'a'.repeat(32),
				revision: 1,
				costUsd: 0,
			}).success,
		).toBe(false);
		expect(
			FeatureModule.UpdateOtelAttributionSchema.safeParse({
				version: 1,
				exportStatus: 'exported_r07',
			}).success,
		).toBe(false);
	});
	it('measures rather than assumes connected trace coverage on a 1,000-span chain', () => {
		const traceId = 'a'.repeat(32),
			ids = Array.from({ length: 1000 }, (_, i) => (i + 1).toString(16).padStart(16, '0'));
		const batch: FeatureModule.TraceBatchEvidence = {
			tenantId: 'tenant',
			workflowId: 'wf',
			executionId: 'exec',
			departmentId: 'dept',
			traceId,
			rootSpanId: ids[0],
			upstreamParentId: null,
			revision: 1,
			expectedSpanIds: ids,
			spans: ids.map((id, i) => ({
				spanId: id,
				parentSpanId: i ? ids[i - 1] : null,
				traceId,
				nodeId: 'node-' + i,
				service: 'r03_worker',
				startedAtMs: 100,
				endedAtMs: 200,
				status: 'ok',
			})),
			costs: [],
		};
		expect(FeatureModule.computeAttribution(batch)).toMatchObject({
			expectedSpanCount: 1000,
			connectedSpanCount: 1000,
			continuityBasisPoints: 10000,
			rootWallTimeMs: 100,
			totalObservedWorkMs: 100000,
		});
		expect(
			FeatureModule.computeAttribution({
				...batch,
				spans: batch.spans.filter((s) => s.spanId !== ids[500]),
			}),
		).toMatchObject({
			connectedSpanCount: 500,
			continuityBasisPoints: 5000,
			missingSpanIds: [ids[500]],
		});
	});
});
