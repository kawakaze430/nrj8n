import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { mock } from 'vitest-mock-extended';

import type {
	FeatureStateRow,
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
	SqlQueryExecutor,
} from '../../../prod-batch-1/db/postgres-repository';
import { PostgresNrj8nOutbox } from '../../../prod-batch-1/db/nrj8n-mutation';
import * as FeatureModule from '../../../prod-batch-1/features/r03-f02-cloudevents-bus';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F02 (cloudevents-bus) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000010200-CreateNrj8nR03F02Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_core_f02_state_f02');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-1/features/r03-f02-cloudevents-bus.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

type Payload = FeatureModule.CloudEventsBusPayload;
type Row = FeatureStateRow<Payload>;
const principal = { tenantId: 'tenant-a', actorId: 'actor-a' };
const input = {
	eventType: 'workflow.completed',
	source: '/workflow',
	subject: 'workflow-1',
	data: { count: 1 },
	targetChannel: 'internal-bus',
	maxDeliveryAttempts: 2,
} satisfies FeatureModule.CreateCloudEventInput;

function setup() {
	const repo = mock<PostgresFeatureStateRepository<Payload>>();
	const ledger = mock<PostgresUsageLedgerRepository>();
	const rows = new Map<string, Row>();
	const key = (tenantId: string, idempotencyKey: string) =>
		JSON.stringify([tenantId, idempotencyKey]);
	repo.findByIdempotencyKey.mockImplementation((tenantId, idempotencyKey) =>
		Promise.resolve(rows.get(key(tenantId, idempotencyKey)) ?? null),
	);
	repo.createIdempotent.mockImplementation((params) => {
		const id = key(params.tenantId, params.idempotencyKey);
		const old = rows.get(id);
		if (old) return Promise.resolve({ record: old, deduplicated: true });
		const record: Row = {
			...params,
			id,
			version: 1,
			createdAt: '2027-01-01T00:00:00.000Z',
			updatedAt: '2027-01-01T00:00:00.000Z',
		};
		rows.set(id, record);
		return Promise.resolve({ record, deduplicated: false });
	});
	repo.findById.mockImplementation((tenantId, id) => {
		const row = rows.get(id);
		return Promise.resolve(row?.tenantId === tenantId ? row : null);
	});
	const transport = vi.fn().mockResolvedValue(undefined);
	const service = new FeatureModule.CloudEventsBusService({
		repo,
		ledger,
		signingSecret: 'cloud-event-signing-secret-for-test-only',
		transportPublishFn: transport,
	});
	return { service, transport, ledger };
}

describe('F02 durable signed CloudEvent state', () => {
	it('persists a signed queued event without an invented transport success or attempt', async () => {
		const { service, transport } = setup();
		const result = await service.create(principal, 'one', input);
		expect(result.record.status).toBe('queued');
		expect(result.record.payload.deliveryAttempts).toBe(0);
		expect(result.record.payload.degradedFallbackUsed).toBe(true);
		expect(transport).not.toHaveBeenCalled();
		const { envelope, hmacSignatureHex } = result.record.payload;
		expect(service.verifyEnvelopeSignature(envelope, hmacSignatureHex)).toBe(true);
		expect(
			service.verifyEnvelopeSignature({ ...envelope, tenantid: 'other' }, hmacSignatureHex),
		).toBe(false);
		expect(
			service.verifyEnvelopeSignature({ ...envelope, data: { count: 2 } }, hmacSignatureHex),
		).toBe(false);
	});

	it('returns the original event identity on replay and rejects changed data', async () => {
		const { service, ledger } = setup();
		const first = await service.create(principal, 'same', input);
		const replay = await service.create(principal, 'same', input);
		expect(replay.deduplicated).toBe(true);
		expect(replay.record.payload.envelope.id).toBe(first.record.payload.envelope.id);
		expect(ledger.append).toHaveBeenCalledTimes(1);
		await expect(
			service.create(principal, 'same', { ...input, data: { count: 2 } }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
	});

	it('rejects caller-forged delivery transitions, pending deletion and non-finite data', async () => {
		const { service } = setup();
		const { record } = await service.create(principal, 'state', input);
		await expect(
			service.update(principal, record.id, { version: 1, status: 'delivered' }),
		).rejects.toMatchObject({ code: 'DELIVERY_LEASE_REQUIRED' });
		await expect(service.remove(principal, record.id)).rejects.toMatchObject({
			code: 'EVENT_DELIVERY_PENDING',
		});
		await expect(
			service.create(principal, 'bad', { ...input, data: { value: Infinity } }),
		).rejects.toMatchObject({ code: 'INVALID_EVENT_DATA' });
		expect(await service.getById('tenant-b', record.id)).toBeNull();
	});
});

it('scopes shared claims by a bound topic without changing existing unfiltered callers', async () => {
	const db = mock<SqlQueryExecutor>();
	db.query.mockResolvedValue({ rows: [], rowCount: 0 });
	const outbox = new PostgresNrj8nOutbox(db);
	await outbox.claim('tenant-a', 5, 30, FeatureModule.CLOUD_EVENTS_DELIVERY_TOPIC);
	const [sql, params] = db.query.mock.calls[0];
	expect(sql).toContain('AND topic=$5');
	expect(params?.[4]).toBe(FeatureModule.CLOUD_EVENTS_DELIVERY_TOPIC);
	await outbox.claim('tenant-a', 5, 30);
	expect(db.query.mock.calls[1][0]).not.toContain('AND topic=$5');
	expect(db.query.mock.calls[1][1]).toHaveLength(4);
	await expect(outbox.claim('tenant-a', 5, 30, '')).rejects.toThrow();
});
