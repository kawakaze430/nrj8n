import { generateKeyPairSync, randomBytes } from 'node:crypto';
import {
	emailDigest,
	validMailDomain,
	replyAlias,
	verifyReplyAlias,
	signInboundMail,
	verifyInboundMail,
	signRelayReceipt,
	verifyRelayReceipt,
	type RelayReceipt,
} from '../../../prod-batch-6/features/r03-f26-mail-protocol';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-6/features/r03-f26-branded-email';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F26 (branded-email) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000012600-CreateNrj8nR03F26Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_comms_delivery_log_f26');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-6/features/r03-f26-branded-email.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F26 signed R25 relay and bounded reply protocol', () => {
	it('binds each signed receipt, alias, and webhook to exact tenant/content/message and rejects substitutions', () => {
		const { privateKey, publicKey } = generateKeyPairSync('ed25519');
		const key = randomBytes(32),
			now = 1700000000000;
		for (let i = 0; i < 100; i++) {
			const b = {
				tenantId: 'tenant-' + i,
				messageId: 'message-' + i,
				recipientRef: 'recipient-' + i,
				nonce: randomBytes(16).toString('hex'),
				expiresAtMs: now + 1000,
				replyDomain: 'reply.example.invalid',
			};
			const alias = replyAlias(b, key);
			expect(alias.split('@')[0].length).toBeLessThanOrEqual(64);
			expect(() => verifyReplyAlias(alias, b, key, now)).not.toThrow();
			expect(() => verifyReplyAlias(alias, { ...b, tenantId: 'cross' }, key, now)).toThrow();
			expect(() => verifyReplyAlias(alias, { ...b, recipientRef: 'cross' }, key, now)).toThrow();
			expect(() => verifyReplyAlias(alias, b, key, now + 1000)).toThrow();
			const raw = Buffer.from(JSON.stringify({ messageId: b.messageId })),
				sig = signInboundMail(b.tenantId, now, raw, key);
			expect(() => verifyInboundMail(b.tenantId, now, raw, sig, key, now)).not.toThrow();
			expect(() => verifyInboundMail('cross', now, raw, sig, key, now)).toThrow();
			expect(() =>
				verifyInboundMail(b.tenantId, now, Buffer.from('tamper'), sig, key, now),
			).toThrow();
			expect(() => verifyInboundMail(b.tenantId, now, raw, sig, key, now + 300001)).toThrow();
			const binding = {
				tenantId: b.tenantId,
				messageId: b.messageId,
				profileDigest: emailDigest([i, 'profile']),
				contentDigest: emailDigest([i, 'content']),
				replyAliasDigest: emailDigest(alias),
				operationId: emailDigest([i, 'operation']),
			};
			const receipt: RelayReceipt = {
				...binding,
				keyId: 'relay',
				providerMessageRef: 'provider-' + i,
				dkimAlgorithm: 'rsa-sha256',
				dkimAligned: true,
				mtaStsEnforced: true,
				enqueueDurationMs: 20,
			};
			const proof = signRelayReceipt(receipt, privateKey);
			expect(() => verifyRelayReceipt(receipt, binding, proof, publicKey)).not.toThrow();
			expect(() =>
				verifyRelayReceipt({ ...receipt, tenantId: 'cross' }, binding, proof, publicKey),
			).toThrow();
			expect(() =>
				verifyRelayReceipt(
					{ ...receipt, mtaStsEnforced: false as never },
					binding,
					proof,
					publicKey,
				),
			).toThrow();
			expect(() =>
				verifyRelayReceipt({ ...receipt, enqueueDurationMs: 21 }, binding, proof, publicKey),
			).toThrow();
		}
		for (const domain of [
			'localhost',
			'127.0.0.1',
			'a..b',
			'-bad.invalid',
			'BAD.invalid',
			'bad.invalid/path',
			'x@y.invalid',
		])
			expect(validMailDomain(domain)).toBe(false);
	});
});
