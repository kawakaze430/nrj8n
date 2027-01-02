import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { mock } from 'vitest-mock-extended';

import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../../prod-batch-1/db/postgres-repository';
import type { PostgresBatch3FeatureRepository } from '../../../prod-batch-3/db/batch3-postgres-repository';
import * as FeatureModule from '../../../prod-batch-3/features/r03-f13-cloudevents-bridge';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F13 (cloudevents-bridge) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000011300-CreateNrj8nR03F13Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_cloudevents_bridge_f13');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-3/features/r03-f13-cloudevents-bridge.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F13 safe rule and event-filter behavior', () => {
	it('evaluates only bounded own-property scalar comparisons', () => {
		const filter = '{"path":"meta.status","equals":"complete"}';
		expect(FeatureModule.matchesBridgeFilter({ meta: { status: 'complete' } }, filter)).toBe(true);
		expect(FeatureModule.matchesBridgeFilter({ meta: { status: 'pending' } }, filter)).toBe(false);
		expect(FeatureModule.matchesBridgeFilter({}, filter)).toBe(false);
		expect(
			FeatureModule.matchesBridgeFilter(
				Object.create({ status: 'complete' }),
				'{"path":"status","equals":"complete"}',
			),
		).toBe(false);
		for (const invalid of [
			'process.exit()',
			'{"path":"__proto__.status","equals":true}',
			'{"path":"constructor","equals":true}',
		]) {
			expect(() => FeatureModule.matchesBridgeFilter({}, invalid)).toThrow();
		}
	});

	it('registers a rule without inventing a workflow dispatch and rejects changed replay', async () => {
		type Payload = FeatureModule.CloudEventsBridgePayload;
		const repo = mock<PostgresBatch3FeatureRepository<Payload>>();
		const ledger = mock<PostgresUsageLedgerRepository>();
		const input = {
			sourceEventType: 'workflow.completed',
			targetWorkflowId: 'target',
			filterExpression: '{"path":"status","equals":"complete"}',
		};
		const principal = { tenantId: 'tenant-a', actorId: 'actor-a' };
		repo.findByIdempotencyKey.mockResolvedValue(null);
		repo.createIdempotent.mockImplementation(async (params) => {
			const row: FeatureStateRow<Payload> = {
				...params,
				id: 'rule-a',
				version: 1,
				createdAt: '2027-01-01T00:00:00.000Z',
				updatedAt: '2027-01-01T00:00:00.000Z',
			};
			return { record: row, deduplicated: false };
		});
		const service = new FeatureModule.CloudEventsBridgeService(repo, ledger);
		const created = await service.create(principal, 'one', input);
		expect(created.record.payload.dispatchedCount).toBe(0);
		expect(created.record.payload.cloudEvent.tenantid).toBe(principal.tenantId);
		repo.findByIdempotencyKey.mockResolvedValue(created.record);
		const replay = await service.create(principal, 'one', input);
		expect(replay.deduplicated).toBe(true);
		expect(ledger.append).toHaveBeenCalledTimes(1);
		await expect(
			service.create(principal, 'one', { ...input, targetWorkflowId: 'other' }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
	});

	it('rejects malformed or unexpected CloudEvent envelope fields', () => {
		const valid = {
			specversion: '1.0',
			id: 'event',
			source: '/source',
			type: 'workflow.completed',
			tenantid: 'tenant-a',
			data: { status: 'complete' },
		};
		expect(FeatureModule.InboundBridgeEventSchema.safeParse(valid).success).toBe(true);
		expect(
			FeatureModule.InboundBridgeEventSchema.safeParse({ ...valid, specversion: '0.3' }).success,
		).toBe(false);
		expect(
			FeatureModule.InboundBridgeEventSchema.safeParse({ ...valid, untrusted: true }).success,
		).toBe(false);
	});
});

describe('F13 bounded event evidence before durable dispatch', () => {
	it('canonicalizes a finite event and rejects unsafe keys and oversized decoded graphs', () => {
		const event = {
			specversion: '1.0',
			id: 'event',
			source: '/broker',
			type: 'workflow.completed',
			tenantid: 'tenant',
			data: { status: 'complete' },
		};
		expect(FeatureModule.canonicalBridgeEvent(event).eventDigest).toMatch(/^[a-f0-9]{64}$/);
		expect(() =>
			FeatureModule.canonicalBridgeEvent({
				...event,
				data: JSON.parse('{"__proto__":{"unsafe":true}}'),
			}),
		).toThrow();
		const cyclic: Record<string, unknown> = {};
		cyclic.self = cyclic;
		expect(() => FeatureModule.canonicalBridgeEvent({ ...event, data: cyclic })).toThrow();
		let deep: unknown = {};
		for (let i = 0; i < 40; i++) deep = { next: deep };
		expect(() => FeatureModule.canonicalBridgeEvent({ ...event, data: { deep } })).toThrow();
		expect(() =>
			FeatureModule.canonicalBridgeEvent({ ...event, data: { large: 'x'.repeat(1048577) } }),
		).toThrow();
	});
});
