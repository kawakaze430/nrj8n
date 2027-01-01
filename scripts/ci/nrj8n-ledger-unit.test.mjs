import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { test } from 'node:test';

// The monorepo uses extensionless TypeScript imports. Resolve them explicitly
// in this dependency-free native test, then release the test-only hook.
const hook = registerHooks({
	resolve(specifier, context, nextResolve) {
		if (
			specifier.startsWith('.') &&
			context.parentURL?.endsWith('.ts') &&
			!specifier.endsWith('.ts')
		) {
			return nextResolve(specifier + '.ts', context);
		}
		return nextResolve(specifier, context);
	},
});
const {
	PostgresUsageLedgerRepository,
	PostgresTenantRateLimiter,
	qualifyNrj8nTable,
	createNrj8nQueryExecutor,
} = await import('../../packages/core/src/prod-batch-1/db/postgres-repository.ts');
const { sha256Canonical } = await import(
	'../../packages/core/src/prod-batch-1/shared/resilience-and-crypto.ts'
);
const { TestPostgresSqlExecutor } = await import(
	'../../packages/core/src/prod-batch-1/__tests__/test-postgres-executor.ts'
);
const { canonicalNrj8nJson, Nrj8nMutationCoordinator } = await import(
	'../../packages/core/src/prod-batch-1/db/nrj8n-mutation.ts'
);
hook.deregister();

test('CAS retry logic preserves one chain per tenant in the test double', async () => {
	const db = new TestPostgresSqlExecutor();
	const ledger = new PostgresUsageLedgerRepository(db);
	await Promise.all(
		Array.from({ length: 50 }, (_, i) =>
			ledger.append({
				tenantId: i % 2 ? 'tenant-a' : 'tenant-b',
				actorId: 'actor',
				featureId: 'F01',
				entityId: 'entity-' + i,
				action: 'create',
				latencyMs: i + 0.6,
			}),
		),
	);
	for (const tenant of ['tenant-a', 'tenant-b']) {
		const records = await ledger.listByTenant(tenant, 50);
		assert.equal(records.length, 25);
		const byParent = new Map(records.map((record) => [record.prevChecksum, record]));
		assert.equal(byParent.size, records.length);
		let current = '0'.repeat(64);
		for (let i = 0; i < records.length; i++) {
			const item = byParent.get(current);
			assert.ok(item);
			const { entryChecksum, ...fields } = item;
			assert.equal(sha256Canonical(fields), entryChecksum);
			assert.equal(item.tenantId, tenant);
			assert.ok(Number.isSafeInteger(item.latencyMs));
			current = entryChecksum;
		}
		assert.equal(byParent.has(current), false);
	}
});

test('invalid latency fails before issuing SQL', async () => {
	const db = new TestPostgresSqlExecutor();
	const ledger = new PostgresUsageLedgerRepository(db);
	for (const latencyMs of [NaN, Infinity, -1, 2_147_483_648]) {
		await assert.rejects(
			ledger.append({
				tenantId: 'tenant',
				actorId: 'actor',
				featureId: 'F01',
				entityId: 'entity',
				action: 'create',
				latencyMs,
			}),
			RangeError,
		);
	}
	assert.equal(db.ledger.length, 0);
});

test('table qualification validates identifiers and safely quotes a host prefix', () => {
	assert.equal(qualifyNrj8nTable({}, 'nrj8n_usage_audit_ledger'), 'nrj8n_usage_audit_ledger');
	assert.equal(
		qualifyNrj8nTable({ tablePrefix: 'my"prefix_' }, 'nrj8n_usage_audit_ledger'),
		'"my""prefix_nrj8n_usage_audit_ledger"',
	);
	assert.throws(() => qualifyNrj8nTable({}, 'invalid; DROP TABLE x'));
	assert.throws(() =>
		qualifyNrj8nTable({ tablePrefix: 'x'.repeat(60) }, 'nrj8n_usage_audit_ledger'),
	);
});

test('TypeORM executor preserves structured rows, counts and parameter separation', async () => {
	let actual;
	const executor = createNrj8nQueryExecutor(
		{
			async query(...args) {
				actual = args;
				return { records: [{ id: 'row' }], affected: 1 };
			},
		},
		'workspace_',
	);
	assert.deepEqual(await executor.query('SELECT $1', ['user-value']), {
		rows: [{ id: 'row' }],
		rowCount: 1,
	});
	assert.deepEqual(actual, ['SELECT $1', ['user-value'], true]);
	assert.equal(executor.tablePrefix, 'workspace_');
	await assert.rejects(
		createNrj8nQueryExecutor({
			async query() {
				return [];
			},
		}).query('SELECT 1'),
	);
});

test('distributed limiter rejects invalid requests before SQL and validates decisions', async () => {
	const db = {
		async query() {
			throw new Error('SQL should not run');
		},
	};
	const limiter = new PostgresTenantRateLimiter(db, { capacity: 10, refillPerSecond: 1 });
	for (const cost of [-1, 0, NaN, Infinity, 11]) {
		await assert.rejects(limiter.consume('tenant', 'bucket', cost), RangeError);
	}
	await assert.rejects(limiter.consume('', 'bucket'), RangeError);
	assert.throws(() => new PostgresTenantRateLimiter(db, { capacity: -1 }), RangeError);
	await assert.rejects(
		new PostgresTenantRateLimiter({
			async query() {
				return { rows: [{ allowed: false, retry_after_seconds: 0 }], rowCount: 1 };
			},
		}).consume('tenant', 'bucket'),
		/invalid distributed rate-limit decision/,
	);
});

test('canonical idempotency JSON is order independent and rejects invalid values', () => {
	assert.equal(
		canonicalNrj8nJson({ b: 2, a: [1, true] }),
		canonicalNrj8nJson({ a: [1, true], b: 2 }),
	);
	for (const value of [NaN, Infinity, undefined, new Map(), [, 1], { invalid: undefined }]) {
		assert.throws(() => canonicalNrj8nJson(value), TypeError);
	}
	assert.throws(
		() =>
			new Nrj8nMutationCoordinator({
				databaseType: 'sqlite',
				createRunner() {
					throw new Error('runner must not be created');
				},
			}),
		/require PostgreSQL/,
	);
});
