import { randomBytes, generateKeyPairSync, randomUUID } from 'node:crypto';
import {
	signPortfolioWebhook,
	verifyPortfolioWebhook,
	portfolioDigest,
	portfolioIdentity,
	portfolioSubject,
	validTraceparent,
	signJetStreamReceipt,
	verifyJetStreamReceipt,
	buildJetStreamPublish,
	type PortfolioCloudEvent,
	type JetStreamReceipt,
} from '../../../prod-batch-10/features/r03-f50-portfolio-protocol';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-10/features/r03-f50-cloudevents-bus';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F50 (cloudevents-bus) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000015000-CreateNrj8nR03F50Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_cloudevents_portfolio_bus_f50');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-10/features/r03-f50-cloudevents-bus.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F50 signed exact-body ingress and JetStream scope', () => {
	it('rejects modified bytes, tenant, timestamps and trace zero IDs, binds broker ack and namespace', () => {
		const key = randomBytes(32),
			now = Date.now(),
			scope = {
				tenantId: 'tenant',
				sourceRepo: 'repo',
				timestampMs: now,
				nonce: randomBytes(16).toString('hex'),
			};
		const e: PortfolioCloudEvent = {
			specversion: '1.0',
			id: 'event',
			source: '/source',
			type: 'signet.doc.signed',
			time: new Date(now).toISOString(),
			datacontenttype: 'application/json',
			traceparent: '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01',
			data: { x: 1 },
		};
		const raw = Buffer.from(JSON.stringify(e)),
			sig = signPortfolioWebhook(scope, raw, key);
		expect(() => verifyPortfolioWebhook(scope, raw, sig, key, now)).not.toThrow();
		expect(() =>
			verifyPortfolioWebhook({ ...scope, tenantId: 'other' }, raw, sig, key, now),
		).toThrow();
		expect(() =>
			verifyPortfolioWebhook(scope, Buffer.concat([raw, Buffer.from(' ')]), sig, key, now),
		).toThrow();
		expect(() => verifyPortfolioWebhook(scope, raw, sig, key, now + 300001)).toThrow();
		expect(validTraceparent('00-' + '0'.repeat(32) + '-' + '2'.repeat(16) + '-01')).toBe(false);
		expect(portfolioIdentity('tenant', 'repo', e)).not.toBe(portfolioIdentity('other', 'repo', e));
		expect(() => portfolioSubject('tenant', 'signet.*')).toThrow();
		const b = {
			tenantId: 'tenant',
			deliveryId: randomUUID(),
			canonicalJobId: 'job',
			messageId: 'a'.repeat(64),
			subject: portfolioSubject('tenant', e.type),
			eventDigest: portfolioDigest(e),
		};
		expect(buildJetStreamPublish(b, e).headers).toMatchObject({
			'Nats-Msg-Id': b.messageId,
			traceparent: e.traceparent,
		});
		const keys = generateKeyPairSync('ed25519'),
			r: JetStreamReceipt = {
				...b,
				stream: 'PORTFOLIO',
				sequence: 1,
				keyId: 'broker',
				duplicate: false,
				durationMs: 1,
			};
		const receiptSignature = signJetStreamReceipt(r, keys.privateKey);
		expect(verifyJetStreamReceipt(r, b, receiptSignature, keys.publicKey)).toEqual(r);
		expect(() =>
			verifyJetStreamReceipt(
				r,
				{ ...b, eventDigest: 'b'.repeat(64) },
				receiptSignature,
				keys.publicKey,
			),
		).toThrow();
	});
});
