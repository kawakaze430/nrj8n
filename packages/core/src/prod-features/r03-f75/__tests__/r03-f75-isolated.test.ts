import { createHmac, createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-15/features/r03-f75-edge-webhook-responder';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F75 (edge-webhook-responder) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000017500-CreateNrj8nR03F75Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_edge_webhook_responder_f75');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-15/features/r03-f75-edge-webhook-responder.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F75 actual provider signature boundaries', () => {
	it('verifies mandatory raw timestamp signature and rejects replay, changed bytes and wrong endpoint', () => {
		const now = 1700000000,
			secret = 'fixture-only-signing-material',
			profile: FeatureModule.EdgeEndpointProfile = {
				endpointId: 'endpoint',
				tenantId: 'tenant',
				provider: 'generic_hmac',
				region: 'region-a',
				stream: 'REGIONAL',
				subject: 'webhook.region',
				workflowId: 'workflow',
				active: true,
				secrets: [secret],
			};
		const rawBody = Buffer.from('{"fixture":true}'),
			nonce = 'nonce-fixture-0000001';
		const req = {
			rawBody,
			contentType: 'application/json',
			headers: {
				'x-nrj-webhook-timestamp': String(now),
				'x-nrj-webhook-nonce': nonce,
				'x-nrj-webhook-signature':
					'v1=' +
					createHmac('sha256', secret)
						.update('v1:' + profile.endpointId + ':' + now + ':' + nonce + ':')
						.update(rawBody)
						.digest('hex'),
			},
		};
		expect(FeatureModule.verifySignedWebhook(profile, req, now)).toMatchObject({
			kind: 'event',
			providerEventId: nonce,
		});
		expect(() => FeatureModule.verifySignedWebhook(profile, req, now + 301)).toThrow();
		expect(() =>
			FeatureModule.verifySignedWebhook(profile, { ...req, rawBody: Buffer.from('changed') }, now),
		).toThrow();
		expect(() =>
			FeatureModule.verifySignedWebhook({ ...profile, endpointId: 'different' }, req, now),
		).toThrow();
		expect(() =>
			FeatureModule.verifySignedWebhook(profile, { ...req, headers: {} }, now),
		).toThrow();
	});
	it('validates Stripe timestamp and Twilio exact raw body and configured JSON URL', () => {
		const now = 1700000000,
			secret = 'fixture-only-signing-material';
		const base = {
			endpointId: 'endpoint',
			tenantId: 'tenant',
			region: 'region-a',
			stream: 'REGIONAL',
			subject: 'webhook.region',
			workflowId: 'workflow',
			active: true,
			secrets: [secret],
		};
		const stripe: FeatureModule.EdgeEndpointProfile = {
			...base,
			provider: 'stripe',
			stripeAccountId: null,
			stripeLivemode: false,
			stripeApiVersion: '2025-06-30.basil',
		};
		const rawBody = Buffer.from(
			JSON.stringify({
				object: 'event',
				id: 'evt_fixture',
				livemode: false,
				api_version: stripe.stripeApiVersion,
			}),
		);
		const req = {
			rawBody,
			contentType: 'application/json',
			headers: {
				'stripe-signature':
					't=' +
					now +
					',v1=' +
					createHmac('sha256', secret)
						.update(now + '.')
						.update(rawBody)
						.digest('hex'),
			},
		};
		expect(FeatureModule.verifySignedWebhook(stripe, req, now)).toMatchObject({
			kind: 'event',
			providerEventId: 'evt_fixture',
		});
		expect(() =>
			FeatureModule.verifySignedWebhook({ ...stripe, stripeLivemode: true }, req, now),
		).toThrow();
		const twilio: FeatureModule.EdgeEndpointProfile = {
			...base,
			provider: 'twilio',
			twilioMode: 'notification',
			publicUrl: 'https://example.invalid/fixture',
			twilioAccountSid: 'AC' + 'a'.repeat(32),
		};
		const twBody = Buffer.from(
			JSON.stringify({ AccountSid: twilio.twilioAccountSid, MessageSid: 'SM' + 'b'.repeat(32) }),
		);
		const url =
			twilio.publicUrl + '?bodySHA256=' + createHash('sha256').update(twBody).digest('hex');
		const twReq = {
			rawBody: twBody,
			contentType: 'application/json',
			canonicalUrl: url,
			headers: { 'x-twilio-signature': createHmac('sha1', secret).update(url).digest('base64') },
		};
		expect(FeatureModule.verifySignedWebhook(twilio, twReq, now)).toMatchObject({ kind: 'event' });
		expect(() =>
			FeatureModule.verifySignedWebhook(twilio, { ...twReq, rawBody: Buffer.from('{}') }, now),
		).toThrow();
	});
});
