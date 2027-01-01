import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { mock } from 'vitest-mock-extended';

import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../../prod-batch-1/db/postgres-repository';
import type { PostgresBatch5FeatureRepository } from '../../../prod-batch-5/db/batch5-postgres-repository';
import * as FeatureModule from '../../../prod-batch-5/features/r03-f23-embedded-analytics';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F23 (embedded-analytics) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000012300-CreateNrj8nR03F23Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_report_schedules_f23');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-5/features/r03-f23-embedded-analytics.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
const keys = { ...pair, keyId: 'r37-test-key' };
const now = 1_800_000_000;
const scope = {
	actorId: 'actor-a',
	tenantId: 'tenant-a',
	dashboardName: 'dashboard-a',
	datasetId: 'dataset-a',
	grantId: 'grant-a',
	origin: 'https://analytics.example.test',
	widgetSlugs: ['sales', 'margin'],
	tokenVersion: 1,
};
const principal = { tenantId: scope.tenantId, actorId: scope.actorId };
const input = {
	dashboardName: scope.dashboardName,
	datasetId: scope.datasetId,
	allowedOrigins: [scope.origin],
	widgetSlugs: scope.widgetSlugs,
	embedTtlSeconds: 300,
};
type Payload = FeatureModule.EmbeddedAnalyticsPayload;
type Row = FeatureStateRow<Payload>;

function setup(configured = false) {
	const repo = mock<PostgresBatch5FeatureRepository<Payload>>();
	const ledger = mock<PostgresUsageLedgerRepository>();
	const rows = new Map<string, Row>();
	const key = (tenantId: string, idempotencyKey: string) =>
		JSON.stringify([tenantId, idempotencyKey]);
	repo.findByIdempotencyKey.mockImplementation((tenantId, idempotencyKey) =>
		Promise.resolve(rows.get(key(tenantId, idempotencyKey)) ?? null),
	);
	repo.createIdempotent.mockImplementation((params) => {
		const id = key(params.tenantId, params.idempotencyKey);
		const previous = rows.get(id);
		if (previous) return Promise.resolve({ record: previous, deduplicated: true });
		const row: Row = {
			...params,
			id,
			version: 1,
			createdAt: '2027-01-01T00:00:00.000Z',
			updatedAt: '2027-01-01T00:00:00.000Z',
		};
		rows.set(id, row);
		return Promise.resolve({ record: row, deduplicated: false });
	});
	repo.findById.mockImplementation((tenantId, id) => {
		const row = rows.get(id);
		return Promise.resolve(row?.tenantId === tenantId ? row : null);
	});
	repo.updateWithOptimisticLock.mockImplementation((params) => {
		const previous = rows.get(params.id);
		if (
			!previous ||
			previous.version !== params.expectedVersion ||
			previous.tenantId !== params.tenantId
		) {
			return Promise.reject(new Error('VERSION_CONFLICT'));
		}
		const row = { ...previous, ...params, version: previous.version + 1 };
		rows.set(params.id, row);
		return Promise.resolve(row);
	});
	return {
		service: new FeatureModule.EmbeddedAnalyticsService({
			repo,
			ledger,
			...(configured
				? {
						keys,
						authorizeDataset: (caller, datasetId) =>
							Promise.resolve(
								caller.tenantId === scope.tenantId &&
									caller.actorId === scope.actorId &&
									datasetId === scope.datasetId,
							),
					}
				: {}),
		}),
		repo,
	};
}

describe('F23 scoped RS256 embed grants', () => {
	it('signs real RSA tokens and verifies strict scope, issuer, origin, time and algorithm', () => {
		const minted = FeatureModule.mintEmbedJwt({
			...scope,
			privateKey: pair.privateKey,
			keyId: keys.keyId,
			ttlSeconds: 300,
			nowEpochSeconds: now,
		});
		const check = (token: string, expected = scope, time = now) =>
			FeatureModule.verifyEmbedJwt(token, pair.publicKey, keys.keyId, expected, time);
		expect(check(minted.token).valid).toBe(true);
		expect(check(minted.token, { ...scope, tenantId: 'tenant-b' }).valid).toBe(false);
		expect(check(minted.token, { ...scope, datasetId: 'other-dataset' }).valid).toBe(false);
		expect(check(minted.token, { ...scope, origin: 'https://evil.example.test' }).valid).toBe(
			false,
		);
		expect(check(minted.token, { ...scope, widgetSlugs: ['other-widget'] }).valid).toBe(false);
		expect(check(minted.token, { ...scope, tokenVersion: 2 }).valid).toBe(false);
		expect(check(minted.token, scope, now - 1).valid).toBe(false);
		expect(check(minted.token, scope, now + 300).valid).toBe(false);
		const [, payload, signature] = minted.token.split('.');
		const hsHeader = Buffer.from(
			JSON.stringify({ alg: 'HS256', typ: 'JWT', kid: keys.keyId }),
		).toString('base64url');
		expect(check(`${hsHeader}.${payload}.${signature}`).valid).toBe(false);
		const nullHeader = Buffer.from('null').toString('base64url');
		expect(check(`${nullHeader}.${payload}.${signature}`).valid).toBe(false);
		expect(() =>
			FeatureModule.mintEmbedJwt({
				...scope,
				privateKey: pair.privateKey,
				keyId: keys.keyId,
				ttlSeconds: 901,
				nowEpochSeconds: now,
			}),
		).toThrow();
	});

	it('accepts only exact HTTPS origins and checks provider availability honestly', async () => {
		expect(FeatureModule.normalizeEmbedOrigin('https://ANALYTICS.example.test/')).toBe(
			scope.origin,
		);
		for (const invalid of [
			'http://analytics.example.test',
			'https://a.test/path',
			'https://user:pass@a.test',
			'https://*.test',
		]) {
			expect(() => FeatureModule.normalizeEmbedOrigin(invalid)).toThrow();
		}
		const { service } = setup();
		const created = await service.create(principal, 'one', input);
		expect(created.record.status).toBe('paused');
		expect(created.record.payload.renderLatencyMs).toBeNull();
		expect(created.record.payload.slaCompliant).toBeNull();
		expect(created.record.payload).not.toHaveProperty('embedJwtPreview');
		await expect(
			service.issueEmbedToken(principal, created.record.id, scope.origin),
		).rejects.toMatchObject({
			code: 'EMBED_GRANT_UNAVAILABLE',
		});
	});

	it('issues no persisted bearer, rejects unauthorized scope and invalidates a rotated or revoked token', async () => {
		const { service } = setup(true);
		const created = await service.create(principal, 'one', input);
		expect(created.record.status).toBe('active');
		const token = await service.issueEmbedToken(principal, created.record.id, scope.origin);
		expect(JSON.stringify(created.record.payload)).not.toContain(token.token);
		expect(
			(await service.verifyToken(token.token, principal, created.record.id, scope.origin)).valid,
		).toBe(true);
		await expect(
			service.issueEmbedToken(principal, created.record.id, 'https://other.test'),
		).rejects.toMatchObject({
			code: 'EMBED_SCOPE_FORBIDDEN',
		});
		await expect(
			service.create(principal, 'one', { ...input, dashboardName: 'changed' }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		const rotated = await service.update(principal, created.record.id, {
			version: created.record.version,
			status: 'active',
			rotateToken: true,
		});
		if (!rotated) throw new Error('Expected grant');
		expect(
			(await service.verifyToken(token.token, principal, created.record.id, scope.origin)).valid,
		).toBe(false);
		const replacement = await service.issueEmbedToken(principal, created.record.id, scope.origin);
		expect(
			(await service.verifyToken(replacement.token, principal, created.record.id, scope.origin))
				.valid,
		).toBe(true);
		await service.update(principal, created.record.id, {
			version: rotated.version,
			status: 'revoked',
		});
		expect(
			(await service.verifyToken(replacement.token, principal, created.record.id, scope.origin))
				.valid,
		).toBe(false);
	});
});
