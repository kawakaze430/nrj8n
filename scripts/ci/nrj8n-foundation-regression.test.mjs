import { stripTypeScriptTypes } from 'node:module';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
	Nrj8nAuthGuard,
	signHs256Jwt,
	sha256Hex,
	verifyHs256Jwt,
} from '../../packages/core/src/security/nrj8n-auth-guard.ts';
import {
	runVerification,
	validateTestReport,
	scanFilesForViolations,
} from './verify-pr-evidence.mjs';
import {
	SlidingWindowCircuitBreaker,
	TenantRateLimiter,
} from '../../packages/core/src/prod-batch-1/shared/resilience-and-crypto.ts';

const secret = 'regression-test-only-secret-at-least-32-characters';
const now = 1_750_000_000;
const key = 'regression-test-only-api-key';
const principal = {
	actorId: 'actor-a',
	tenantId: 'tenant-a',
	active: true,
	roles: [],
	permissions: ['workflow:read'],
};
function guard() {
	return new Nrj8nAuthGuard({
		jwtSecret: secret,
		clock: () => now * 1000,
		apiKeyRepo: {
			async findActiveByLookupHash(hash) {
				return hash === sha256Hex(key)
					? {
							id: 'key-a',
							lookupHash: hash,
							actorId: principal.actorId,
							tenantId: principal.tenantId,
							scopes: ['workflow:read'],
							revokedAt: null,
							expiresAt: null,
						}
					: null;
			},
		},
		membershipRepo: {
			async findMembership(actorId, tenantId) {
				return actorId === principal.actorId && tenantId === principal.tenantId ? principal : null;
			},
		},
	});
}
function rawJwt(header, payload) {
	const data = [header, payload].map((x) => Buffer.from(x, 'utf8').toString('base64url')).join('.');
	return data + '.' + createHmac('sha256', secret).update(data).digest('base64url');
}
function isAuthError(code) {
	return (error) => error?.name === 'AuthGuardError' && error.code === code;
}
test('valid API key and JWT still authenticate tenant-scoped actor', async () => {
	const g = guard();
	const a = await g.authenticate({ headers: { 'X-N8N-API-KEY': key } });
	assert.equal(a.tenantId, principal.tenantId);
	assert.deepEqual(a.permissions, principal.permissions);
	const token = signHs256Jwt(
		{ sub: principal.actorId, tid: principal.tenantId, exp: now + 60 },
		secret,
	);
	assert.equal(
		(await g.authenticate({ headers: { authorization: 'Bearer ' + token } })).actorId,
		principal.actorId,
	);
});
test('rejects every supplied spoofable header, even empty or repeated', async () => {
	for (const name of ['x-tenant-id', 'X-Actor-Id', 'x-actor-roles', 'x-actor-permissions']) {
		for (const value of ['', ['', 'spoof']]) {
			await assert.rejects(
				guard().authenticate({ headers: { 'x-api-key': key, [name]: value } }),
				isAuthError('SPOOFED_IDENTITY_HEADER'),
			);
		}
	}
});
test('rejects multiple credential header values, aliases and mixed methods', async () => {
	const jwt = signHs256Jwt(
		{ sub: principal.actorId, tid: principal.tenantId, exp: now + 60 },
		secret,
	);
	for (const headers of [
		{ 'x-api-key': [key, 'other'] },
		{ 'x-api-key': key, 'X-API-KEY': key },
		{ 'x-api-key': key, 'x-n8n-api-key': key },
		{ 'x-api-key': key, authorization: 'Bearer ' + jwt },
	])
		await assert.rejects(guard().authenticate({ headers }), isAuthError('AMBIGUOUS_CREDENTIALS'));
});
test('signed non-object header and payload are structured 401 errors', () => {
	assert.throws(
		() => verifyHs256Jwt(rawJwt('null', '{}'), secret, now),
		isAuthError('INVALID_TOKEN_HEADER'),
	);
	assert.throws(
		() => verifyHs256Jwt(rawJwt('{"alg":"HS256"}', 'null'), secret, now),
		isAuthError('INVALID_TOKEN_PAYLOAD'),
	);
});
test('rejects non-finite or non-integer expiry, blank principal and future issued-at', () => {
	for (const payload of [
		'{"sub":"actor-a","tid":"tenant-a","exp":1e400}',
		'{"sub":"actor-a","tid":"tenant-a","exp":1750000000.5}',
		'{"sub":" ","tid":"tenant-a","exp":1750000060}',
		'{"sub":"actor-a","tid":"tenant-a","exp":1750000060,"iat":1750000030}',
	])
		assert.throws(
			() => verifyHs256Jwt(rawJwt('{"alg":"HS256"}', payload), secret, now),
			isAuthError('INVALID_TOKEN_CLAIMS'),
		);
});
const report = {
	success: true,
	numTotalTests: 1,
	numPassedTests: 1,
	numFailedTests: 0,
	numPendingTests: 0,
	numTodoTests: 0,
	testResults: [
		{ name: 'unit.test.ts', status: 'passed', assertionResults: [{ status: 'passed' }] },
	],
};
function fixture(t) {
	const dir = mkdtempSync(join(tmpdir(), 'nrj8n-regression-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const file = join(dir, 'report.json');
	const write = (value) => writeFileSync(file, JSON.stringify(value));
	write(report);
	return { dir, file, write };
}
test('valid evidence requires real passed assertion and scanned file', (t) => {
	const { dir, file } = fixture(t);
	const src = join(dir, 'service.ts');
	writeFileSync(src, 'export const value = 1;\n');
	assert.equal(runVerification(['--test-report', file, '--files', src]).passed, true);
});
test('rejects spoofed numeric totals, missing assertion details and failed assertions', (t) => {
	const { file, write } = fixture(t);
	for (const value of [
		{ ...report, numTotalTests: 'Infinity', numPassedTests: 'Infinity' },
		{ ...report, numFailedTests: -1 },
		{ ...report, testResults: [] },
		{
			...report,
			testResults: [{ name: 'unit', status: 'passed', assertionResults: [{ status: 'failed' }] }],
		},
	]) {
		write(value);
		assert.ok(validateTestReport(file).errors.length > 0);
	}
});
test('rejects missing scan targets, no scan targets and unknown CLI switches', (t) => {
	const { dir, file } = fixture(t);
	assert.ok(scanFilesForViolations([join(dir, 'missing.ts')]).length > 0);
	assert.equal(runVerification(['--test-report', file]).passed, false);
	assert.equal(runVerification(['--test-report', file, '--bogus']).passed, false);
});
test('a supplied diff is actually scanned instead of ignored', (t) => {
	const { dir, file } = fixture(t);
	const target = join(dir, 'feature-routes.ts');
	const patch = join(dir, 'evidence.diff');
	writeFileSync(target, 'const h = 0x811c9dc5;\n');
	writeFileSync(
		patch,
		'diff --git a/feature-routes.ts b/feature-routes.ts\n--- a/feature-routes.ts\n+++ b/feature-routes.ts\n@@ -0,0 +1 @@\n+const h = 0x811c9dc5;\n',
	);
	const previous = process.cwd();
	try {
		process.chdir(dir);
		assert.ok(
			runVerification(['--test-report', file, '--diff', patch]).errors.some((e) =>
				e.includes('fnv1a-placeholder-hash'),
			),
		);
	} finally {
		process.chdir(previous);
	}
});

test('half-open circuit permits exactly one probe and denied callers use fallback', async () => {
	let time = 0;
	const breaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 1,
		windowMs: 10,
		halfOpenCooldownMs: 20,
		clock: () => time,
	});
	await breaker.execute(
		async () => {
			throw new Error('outage');
		},
		() => 'fallback',
	);
	assert.equal(breaker.getState(), 'OPEN');
	time = 20;
	let finish;
	const probe = breaker.execute(
		() =>
			new Promise((resolve) => {
				finish = resolve;
			}),
		() => 'fallback',
	);
	const denied = await breaker.execute(
		async () => 'unexpected second primary',
		() => 'fallback',
	);
	assert.deepEqual(denied, { result: 'fallback', degradedFallbackUsed: true });
	finish('recovered');
	assert.deepEqual(await probe, { result: 'recovered', degradedFallbackUsed: false });
	assert.equal(breaker.getState(), 'CLOSED');
});

test('failed half-open probe restarts full cooldown even after old failures expire', async () => {
	let time = 0;
	const breaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 2,
		windowMs: 10,
		halfOpenCooldownMs: 20,
		clock: () => time,
	});
	const fail = async () => {
		throw new Error('outage');
	};
	await breaker.execute(fail, () => 'fallback');
	await breaker.execute(fail, () => 'fallback');
	time = 20;
	await breaker.execute(fail, () => 'fallback');
	time = 21;
	assert.equal(breaker.getState(), 'OPEN');
	assert.equal(
		(
			await breaker.execute(
				async () => 'unexpected probe',
				() => 'fallback',
			)
		).result,
		'fallback',
	);
	time = 40;
	assert.equal(breaker.getState(), 'HALF_OPEN');
});

test('in-flight call from an earlier circuit generation cannot close an opened circuit', async () => {
	let time = 0;
	const breaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 1,
		windowMs: 10,
		halfOpenCooldownMs: 20,
		clock: () => time,
	});
	let finish;
	const pending = breaker.execute(
		() =>
			new Promise((resolve) => {
				finish = resolve;
			}),
		() => 'fallback',
	);
	await breaker.execute(
		async () => {
			throw new Error('outage');
		},
		() => 'fallback',
	);
	finish('late success');
	assert.equal((await pending).result, 'late success');
	assert.equal(breaker.getState(), 'OPEN');
});

test('rate limiter rejects negative, nonfinite, zero, impossible costs and blank tenant', () => {
	const limiter = new TenantRateLimiter({ capacity: 2, refillPerSecond: 1, clock: () => 0 });
	for (const cost of [-1, 0, NaN, Infinity, 3])
		assert.throws(() => limiter.consume('tenant-a', cost), RangeError);
	assert.throws(() => limiter.consume(' ', 1), RangeError);
	assert.equal(limiter.consume('tenant-a', 2).allowed, true);
	assert.equal(limiter.consume('tenant-a', 1).allowed, false);
	assert.equal(limiter.consume('tenant-b', 2).allowed, true);
});

test('backward clock does not mint tenant tokens', () => {
	let time = 1000;
	const limiter = new TenantRateLimiter({ capacity: 2, refillPerSecond: 1, clock: () => time });
	assert.equal(limiter.consume('tenant-a', 2).allowed, true);
	time = 0;
	assert.equal(limiter.consume('tenant-a').allowed, false);
	time = 1000;
	assert.equal(limiter.consume('tenant-a').allowed, false);
	time = 2000;
	assert.equal(limiter.consume('tenant-a').allowed, true);
});

test('invalid resilience configuration fails closed', () => {
	assert.throws(() => new SlidingWindowCircuitBreaker({ failureThreshold: 0 }), RangeError);
	assert.throws(() => new SlidingWindowCircuitBreaker({ windowMs: Infinity }), RangeError);
	assert.throws(() => new SlidingWindowCircuitBreaker({ halfOpenCooldownMs: -1 }), RangeError);
	assert.throws(() => new TenantRateLimiter({ capacity: 0 }), RangeError);
	assert.throws(() => new TenantRateLimiter({ refillPerSecond: NaN }), RangeError);
});

test('all sixteen production control-plane routes parse and remain authenticated', () => {
	const router = readFileSync(
		new URL('../../packages/frontend/editor-ui/src/app/router.ts', import.meta.url),
		'utf8',
	);
	assert.doesNotThrow(() => stripTypeScriptTypes(router, { mode: 'strip' }));
	for (let i = 1; i <= 16; i++) {
		const name = 'ProdBatch' + i + 'ControlPlane';
		assert.equal(router.split("name: '" + name + "'").length - 1, 1);
		const route = router.slice(router.indexOf("name: '" + name + "'"));
		assert.ok(route.slice(0, 350).includes("middleware: ['authenticated']"));
	}
});

test('Batch 1 update uses PATCH with the current persisted version', async () => {
	const { ProdBatch1Client } = await import(
		'../../packages/frontend/editor-ui/src/features/prod-control-plane/prod-batch1-client.ts'
	);
	const client = new ProdBatch1Client({
		auth: { bearerToken: 'test-token' },
		fetchFn: async (input, init) => {
			assert.ok(String(input).endsWith('/record-1'));
			assert.equal(init.method, 'PATCH');
			assert.equal(JSON.parse(String(init.body)).version, 1);
			assert.equal(new Headers(init.headers).get('authorization'), 'Bearer test-token');
			return new Response(JSON.stringify({ data: { id: 'record-1', version: 2 } }), {
				status: 200,
			});
		},
	});
	const result = await client.updateRecord('r03-f01', 'record-1', { version: 1 });
	assert.equal(result.ok, true);
	assert.equal(result.data.version, 2);
});
