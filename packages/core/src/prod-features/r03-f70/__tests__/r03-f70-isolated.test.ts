import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-14/features/r03-f70-tamper-evident-audit';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F70 (tamper-evident-audit) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000017000-CreateNrj8nR03F70Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_tamper_evident_audit_f70');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-14/features/r03-f70-tamper-evident-audit.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F70 real signed Merkle and chain verification', () => {
	it('detects one-bit modification, truncation and retention changes', () => {
		const keys = generateKeyPairSync('ed25519'),
			now = Date.UTC(2027, 0, 1),
			entries: FeatureModule.ChainedAuditEntry[] = [];
		let previous = FeatureModule.GENESIS_AUDIT_HASH;
		for (let i = 0; i < 200; i++) {
			const event: FeatureModule.AuditEvent = {
				tenantId: 'tenant',
				source: 'execution-engine',
				eventId: 'event-' + i,
				category: 'execution_outcome',
				actorId: 'actor-A',
				resourceId: 'execution-' + i,
				action: 'complete',
				outcome: 'success',
				occurredAtMs: now,
			};
			const signed = {
				event,
				keyId: 'source-key',
				signatureHex: sign(null, FeatureModule.auditSigningBytes(event), keys.privateKey).toString(
					'hex',
				),
			};
			const entry = FeatureModule.chainAuditEntry(String(i + 1), previous, signed);
			entries.push(entry);
			previous = entry.entryHash;
		}
		const manifest = FeatureModule.buildAuditManifest(
			{
				tenantId: 'tenant',
				packetId: 'a'.repeat(64),
				fromSequence: '1',
				anchorHash: FeatureModule.GENESIS_AUDIT_HASH,
				sealedAtMs: now,
				retentionYears: 7,
				exportTarget: 'ocsf_json',
			},
			entries,
		);
		const packet = {
			manifest,
			entries,
			keyId: 'packet-key',
			signatureHex: sign(
				null,
				FeatureModule.packetSigningBytes(manifest),
				keys.privateKey,
			).toString('hex'),
		};
		expect(FeatureModule.verifyAuditPacket(packet, keys.publicKey).merkleRoot).toBe(
			FeatureModule.auditMerkleRoot(entries),
		);
		const modified = structuredClone(packet);
		modified.entries[99].signed.event.actorId = 'actor-C';
		expect(() => FeatureModule.verifyAuditPacket(modified, keys.publicKey)).toThrow();
		expect(() =>
			FeatureModule.verifyAuditPacket({ ...packet, entries: entries.slice(1) }, keys.publicKey),
		).toThrow();
		expect(() =>
			FeatureModule.verifyAuditPacket(
				{ ...packet, manifest: { ...manifest, retainUntilMs: manifest.retainUntilMs - 1 } },
				keys.publicKey,
			),
		).toThrow();
		expect(FeatureModule.auditRetentionUntil(now, 7)).toBe(Date.UTC(2034, 0, 1));
		expect(
			FeatureModule.UpdateTamperEvidentAuditSchema.safeParse({
				verificationSignature: 'fake',
				action: 'export_packet',
			}).success,
		).toBe(false);
	});
});
