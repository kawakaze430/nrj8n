import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Nrj8nAuthGuard, signHs256Jwt, sha256Hex, verifyHs256Jwt } from '../../packages/core/src/security/nrj8n-auth-guard.ts';
import { runVerification, validateTestReport, scanFilesForViolations } from './verify-pr-evidence.mjs';

const secret = 'regression-test-only-secret-at-least-32-characters';
const now = 1_750_000_000;
const key = 'regression-test-only-api-key';
const principal = { actorId: 'actor-a', tenantId: 'tenant-a', active: true, roles: [], permissions: ['workflow:read'] };
function guard() {
  return new Nrj8nAuthGuard({
    jwtSecret: secret,
    clock: () => now * 1000,
    apiKeyRepo: { async findActiveByLookupHash(hash) {
      return hash === sha256Hex(key) ? { id: 'key-a', lookupHash: hash, actorId: principal.actorId, tenantId: principal.tenantId, scopes: ['workflow:read'], revokedAt: null, expiresAt: null } : null;
    } },
    membershipRepo: { async findMembership(actorId, tenantId) {
      return actorId === principal.actorId && tenantId === principal.tenantId ? principal : null;
    } },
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
  const token = signHs256Jwt({ sub: principal.actorId, tid: principal.tenantId, exp: now + 60 }, secret);
  assert.equal((await g.authenticate({ headers: { authorization: 'Bearer ' + token } })).actorId, principal.actorId);
});
test('rejects every supplied spoofable header, even empty or repeated', async () => {
  for (const name of ['x-tenant-id', 'X-Actor-Id', 'x-actor-roles', 'x-actor-permissions']) {
    for (const value of ['', ['','spoof']]) {
      await assert.rejects(guard().authenticate({ headers: { 'x-api-key': key, [name]: value } }), isAuthError('SPOOFED_IDENTITY_HEADER'));
    }
  }
});
test('rejects multiple credential header values, aliases and mixed methods', async () => {
  const jwt = signHs256Jwt({ sub: principal.actorId, tid: principal.tenantId, exp: now + 60 }, secret);
  for (const headers of [
    { 'x-api-key': [key, 'other'] },
    { 'x-api-key': key, 'X-API-KEY': key },
    { 'x-api-key': key, 'x-n8n-api-key': key },
    { 'x-api-key': key, authorization: 'Bearer ' + jwt },
  ]) await assert.rejects(guard().authenticate({ headers }), isAuthError('AMBIGUOUS_CREDENTIALS'));
});
test('signed non-object header and payload are structured 401 errors', () => {
  assert.throws(() => verifyHs256Jwt(rawJwt('null', '{}'), secret, now), isAuthError('INVALID_TOKEN_HEADER'));
  assert.throws(() => verifyHs256Jwt(rawJwt('{"alg":"HS256"}', 'null'), secret, now), isAuthError('INVALID_TOKEN_PAYLOAD'));
});
test('rejects non-finite or non-integer expiry, blank principal and future issued-at', () => {
  for (const payload of [
    '{"sub":"actor-a","tid":"tenant-a","exp":1e400}',
    '{"sub":"actor-a","tid":"tenant-a","exp":1750000000.5}',
    '{"sub":" ","tid":"tenant-a","exp":1750000060}',
    '{"sub":"actor-a","tid":"tenant-a","exp":1750000060,"iat":1750000030}',
  ]) assert.throws(() => verifyHs256Jwt(rawJwt('{"alg":"HS256"}', payload), secret, now), isAuthError('INVALID_TOKEN_CLAIMS'));
});
const report = { success: true, numTotalTests: 1, numPassedTests: 1, numFailedTests: 0, numPendingTests: 0, numTodoTests: 0, testResults: [{ name: 'unit.test.ts', status: 'passed', assertionResults: [{ status: 'passed' }] }] };
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'nrj8n-regression-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'report.json');
  const write = (value) => writeFileSync(file, JSON.stringify(value));
  write(report);
  return { dir, file, write };
}
test('valid evidence requires real passed assertion and scanned file', (t) => {
  const {dir,file} = fixture(t);
  const src = join(dir, 'service.ts');
  writeFileSync(src, 'export const value = 1;\n');
  assert.equal(runVerification(['--test-report',file,'--files',src]).passed, true);
});
test('rejects spoofed numeric totals, missing assertion details and failed assertions', (t) => {
  const {file,write} = fixture(t);
  for (const value of [
    { ...report, numTotalTests:'Infinity', numPassedTests:'Infinity' },
    { ...report, numFailedTests:-1 },
    { ...report, testResults: [] },
    { ...report, testResults: [{name:'unit',status:'passed',assertionResults:[{status:'failed'}]}] },
  ]) {
    write(value);
    assert.ok(validateTestReport(file).errors.length > 0);
  }
});
test('rejects missing scan targets, no scan targets and unknown CLI switches', (t) => {
  const {dir,file} = fixture(t);
  assert.ok(scanFilesForViolations([join(dir,'missing.ts')]).length > 0);
  assert.equal(runVerification(['--test-report',file]).passed, false);
  assert.equal(runVerification(['--test-report',file,'--bogus']).passed, false);
});
test('a supplied diff is actually scanned instead of ignored', (t) => {
  const {dir,file} = fixture(t);
  const target = join(dir, 'feature-routes.ts');
  const patch = join(dir, 'evidence.diff');
  writeFileSync(target, "const h = 0x811c9dc5;\n");
  writeFileSync(patch, "diff --git a/feature-routes.ts b/feature-routes.ts\n--- a/feature-routes.ts\n+++ b/feature-routes.ts\n@@ -0,0 +1 @@\n+const h = 0x811c9dc5;\n");
  const previous = process.cwd();
  try {
    process.chdir(dir);
    assert.ok(runVerification(['--test-report',file,'--diff',patch]).errors.some((e) => e.includes('fnv1a-placeholder-hash')));
  } finally { process.chdir(previous); }
});
