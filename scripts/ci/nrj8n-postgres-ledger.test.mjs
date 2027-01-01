import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { registerHooks } from 'node:module';
import { after, before, test } from 'node:test';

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
const { PostgresUsageLedgerRepository, PostgresTenantRateLimiter } = await import(
	'../../packages/core/src/prod-batch-1/db/postgres-repository.ts'
);
const { sha256Canonical } = await import(
	'../../packages/core/src/prod-batch-1/shared/resilience-and-crypto.ts'
);
const { CreateNrj8nFoundationTables1796655486629 } = await import(
	'../../packages/@n8n/db/src/migrations/postgresdb/1796655486629-CreateNrj8nFoundationTables.ts'
);
const { CreateNrj8nRateLimitBuckets1796655486630 } = await import(
	'../../packages/@n8n/db/src/migrations/postgresdb/1796655486630-CreateNrj8nRateLimitBuckets.ts'
);
hook.deregister();

const container = process.env.NRJ8N_TEST_PG_CONTAINER;
if (!container || !/^[a-f0-9]{12,64}$/i.test(container)) {
	throw new Error('A disposable GitHub Actions PostgreSQL service container is required.');
}
const prefix = 'nrj8n_t_' + randomUUID().replace(/-/g, '').slice(0, 8) + '_';
const quote = (identifier) => '"' + identifier.replace(/"/g, '""') + '"';
function escapeFor(p) {
	const qualifier = (name) => quote(p + name);
	return {
		tableName: qualifier,
		indexName: qualifier,
		functionName: qualifier,
		triggerName: qualifier,
		columnName: quote,
	};
}
function psql(sql, params = []) {
	const args = [
		'exec',
		'-i',
		container,
		'psql',
		'-XqAt',
		'-U',
		'nrj8n_test',
		'-d',
		'nrj8n_test',
		'-v',
		'ON_ERROR_STOP=1',
	];
	for (let i = 0; i < params.length; i++) {
		// psql's :'name' interpolation quotes each value as an SQL literal.
		args.push('-v', 'p' + (i + 1) + '=' + String(params[i]));
	}
	const input = sql.replace(/\$(\d+)/g, (_, n) => ":'p" + n + "'") + ';\n';
	return new Promise((resolve, reject) => {
		const child = spawn('docker', args, { stdio: ['pipe', 'pipe', 'pipe'] });
		let stdout = '';
		let stderr = '';
		const timer = setTimeout(() => {
			child.kill('SIGKILL');
			reject(new Error('PostgreSQL test command timed out.'));
		}, 45_000);
		child.stdout.on('data', (chunk) => {
			stdout += chunk;
		});
		child.stderr.on('data', (chunk) => {
			stderr += chunk;
		});
		child.on('error', (error) => {
			clearTimeout(timer);
			reject(error);
		});
		child.on('close', (code) => {
			clearTimeout(timer);
			if (code === 0) resolve(stdout.trim());
			else reject(new Error('PostgreSQL: ' + stderr));
		});
		child.stdin.on('error', (error) => {
			clearTimeout(timer);
			reject(error);
		});
		child.stdin.end(input);
	});
}
async function select(sql, params = []) {
	const out = await psql(
		"SELECT COALESCE(json_agg(result), '[]'::json) FROM (" + sql + ') AS result',
		params,
	);
	return JSON.parse(out);
}
function context(p) {
	return {
		escape: escapeFor(p),
		async runQuery(sql) {
			const trimmed = sql.trim();
			if (/^(?:SELECT|WITH RECURSIVE)\b/i.test(trimmed)) return select(trimmed);
			await psql(trimmed);
			return [];
		},
	};
}
function executor(p) {
	return {
		tablePrefix: p,
		async query(sql, params = []) {
			if (sql.trimStart().startsWith('WITH advanced AS')) {
				const out = await psql(sql, params);
				const rows = out ? out.split('\n').map((id) => ({ id })) : [];
				return { rows, rowCount: rows.length };
			}
			if (sql.trimStart().startsWith('WITH instant AS')) {
				const out = await psql(sql, params);
				const [allowed, retry] = out.split('|');
				const rows = out ? [{ allowed: allowed === 't', retry_after_seconds: Number(retry) }] : [];
				return { rows, rowCount: rows.length };
			}
			const rows = await select(sql, params);
			return { rows, rowCount: rows.length };
		},
	};
}
const migration = new CreateNrj8nFoundationTables1796655486629();
const rateMigration = new CreateNrj8nRateLimitBuckets1796655486630();
const ctx = context(prefix);
const ledger = new PostgresUsageLedgerRepository(executor(prefix));
const table = ctx.escape.tableName('nrj8n_usage_audit_ledger');
const heads = ctx.escape.tableName('nrj8n_usage_audit_heads');
const failureFunction = ctx.escape.functionName('nrj8n_test_fail_insert');
const failureTrigger = ctx.escape.triggerName('nrj8n_test_fail_insert_trigger');

async function cleanup(p) {
	const esc = escapeFor(p);
	for (const name of [
		'nrj8n_rate_limit_buckets',
		'nrj8n_usage_audit_heads',
		'nrj8n_usage_audit_ledger',
		'nrj8n_api_key_hashes',
		'nrj8n_tenant_memberships',
	]) {
		await psql('DROP TABLE IF EXISTS ' + esc.tableName(name));
	}
	for (const name of [
		'nrj8n_test_fail_insert',
		'nrj8n_ledger_parent_guard',
		'nrj8n_ledger_immutable',
	]) {
		await psql('DROP FUNCTION IF EXISTS ' + esc.functionName(name) + '()');
	}
}
before(async () => {
	await migration.up(ctx);
	await rateMigration.up(ctx);
});
after(async () => {
	await cleanup(prefix);
});

function append(tenantId, entityId, action = 'create', latencyMs = 1.6) {
	return ledger.append({
		tenantId,
		actorId: 'actor',
		featureId: 'F01',
		entityId,
		action,
		latencyMs,
	});
}

test('registered migration provisions prefixed tables and clean rollback', async () => {
	const p = prefix + 'empty_';
	const c = context(p);
	try {
		await migration.up(c);
		const rows = await select('SELECT to_regclass($1) IS NOT NULL AS present', [
			p + 'nrj8n_usage_audit_ledger',
		]);
		assert.equal(rows[0].present, true);
		await migration.down(c);
		assert.equal(
			(await select('SELECT to_regclass($1) IS NULL AS gone', [p + 'nrj8n_usage_audit_ledger']))[0]
				.gone,
			true,
		);
	} finally {
		await cleanup(p);
	}
});

test('50 real PostgreSQL appends from concurrent connections produce two intact tenant chains', async () => {
	await Promise.all(
		Array.from({ length: 10 }, async (_, worker) => {
			for (let i = 0; i < 5; i++) {
				await append(worker % 2 ? 'tenant-a' : 'tenant-b', worker + '-' + i, 'create', i + 0.6);
			}
		}),
	);
	for (const tenantId of ['tenant-a', 'tenant-b']) {
		const rows = await ledger.listByTenant(tenantId, 100);
		assert.equal(rows.length, 25);
		const chain = new Map(rows.map((row) => [row.prevChecksum, row]));
		assert.equal(chain.size, 25);
		let checksum = '0'.repeat(64);
		for (let i = 0; i < rows.length; i++) {
			const row = chain.get(checksum);
			assert.ok(row);
			assert.equal(row.tenantId, tenantId);
			const { entryChecksum, ...fields } = row;
			assert.equal(sha256Canonical(fields), entryChecksum);
			assert.ok(Number.isSafeInteger(row.latencyMs));
			checksum = entryChecksum;
		}
		assert.equal(chain.has(checksum), false);
		const result = await select('SELECT entry_checksum FROM ' + heads + ' WHERE tenant_id = $1', [
			tenantId,
		]);
		assert.equal(result[0].entry_checksum, checksum);
	}
});

test('injected ledger INSERT failure rolls back head and append together', async () => {
	const first = await append('rollback-tenant', 'first');
	await psql(
		'CREATE FUNCTION ' +
			failureFunction +
			"() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'injected test failure'; END; $$ LANGUAGE plpgsql",
	);
	await psql(
		'CREATE TRIGGER ' +
			failureTrigger +
			' BEFORE INSERT ON ' +
			table +
			" FOR EACH ROW WHEN (NEW.action = 'test-fail') EXECUTE FUNCTION " +
			failureFunction +
			'()',
	);
	await assert.rejects(append('rollback-tenant', 'fail', 'test-fail'), /injected test failure/);
	const result = await select('SELECT entry_checksum FROM ' + heads + ' WHERE tenant_id = $1', [
		'rollback-tenant',
	]);
	assert.equal(result[0].entry_checksum, first.entryChecksum);
	assert.equal((await ledger.listByTenant('rollback-tenant')).length, 1);
	const next = await append('rollback-tenant', 'next');
	assert.equal(next.prevChecksum, first.entryChecksum);
});

test('database rejects an orphan, a duplicate predecessor and audit mutation', async () => {
	const first = await append('integrity-tenant', 'first');
	const sql =
		'INSERT INTO ' +
		table +
		' (id,tenant_id,actor_id,feature_id,entity_id,action,latency_ms,prev_checksum,entry_checksum,created_at)' +
		' VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)';
	const params = [
		'bad-id',
		'integrity-tenant',
		'actor',
		'F01',
		'x',
		'create',
		1,
		'f'.repeat(64),
		'a'.repeat(64),
		new Date().toISOString(),
	];
	await assert.rejects(psql(sql, params), /parent is missing/);
	params[7] = first.prevChecksum;
	await assert.rejects(psql(sql, params), /duplicate key/);
	await assert.rejects(
		psql('UPDATE ' + table + ' SET action = $1 WHERE id = $2', ['tamper', first.id]),
		/append-only/,
	);
	await assert.rejects(psql('DELETE FROM ' + table + ' WHERE id = $1', [first.id]), /append-only/);
	await assert.rejects(psql('TRUNCATE ' + table), /append-only/);
	assert.equal((await ledger.listByTenant('integrity-tenant')).length, 1);
	await assert.rejects(migration.down(ctx), /rollback blocked/);
});

test('distributed PostgreSQL admission limits each tenant under parallel calls', async () => {
	const limiter = new PostgresTenantRateLimiter(executor(prefix), {
		capacity: 10,
		refillPerSecond: 0.0001,
	});
	const decisions = await Promise.all(
		Array.from({ length: 50 }, (_, i) =>
			limiter
				.consume(i % 2 ? 'rate-a' : 'rate-b', 'test-bucket')
				.then((result) => ({ tenant: i % 2 ? 'rate-a' : 'rate-b', ...result })),
		),
	);
	for (const tenant of ['rate-a', 'rate-b']) {
		const scoped = decisions.filter((result) => result.tenant === tenant);
		assert.equal(scoped.filter((result) => result.allowed).length, 10);
		assert.equal(scoped.filter((result) => !result.allowed).length, 15);
		assert.ok(
			scoped.filter((result) => !result.allowed).every((result) => result.retryAfterSeconds > 0),
		);
	}
	assert.equal((await limiter.consume('rate-a', 'other-bucket')).allowed, true);
});
