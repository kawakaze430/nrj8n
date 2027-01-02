import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	TamperEvidentAuditService,
	auditSigningBytes,
	verifyAuditPacket,
	type SignedAuditEvent,
	type AuditEvent,
	type AuditAuthority,
	type AuditExporter,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';

describe('F70 immutable source audit chain and receipt-bound WORM packet', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('appends concurrent signed events once, verifies actual Merkle range and requires durable retention/export receipt', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'source-worker' },
			other = { tenantId, actorId: 'source-two' },
			exporterPrincipal = { tenantId, actorId: 'exporter' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			prefix,
		);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const sourceKey = generateKeyPairSync('ed25519'),
			packetKey = generateKeyPairSync('ed25519'),
			now = Date.now();
		const events = new Map<string, SignedAuditEvent>();
		const signEvent = (event: AuditEvent): SignedAuditEvent => ({
			event,
			keyId: 'source-key',
			signatureHex: sign(null, auditSigningBytes(event), sourceKey.privateKey).toString('hex'),
		});
		for (let i = 0; i < 20; i++) {
			const event: AuditEvent = {
				tenantId,
				source: 'execution-engine',
				eventId: 'event-' + i,
				category: 'execution_outcome',
				actorId: 'actual-runtime-actor',
				resourceId: 'execution-' + i,
				action: 'complete',
				outcome: 'success',
				occurredAtMs: now,
			};
			events.set(event.eventId, signEvent(event));
		}
		const authority: AuditAuthority = {
			authorize: async (p, action) =>
				p.tenantId === tenantId &&
				(action === 'append'
					? p.actorId.startsWith('source-')
					: action === 'export'
						? p.actorId === 'exporter'
						: p.actorId === 'owner'),
			readSource: async (p, _source, id) =>
				p.tenantId === tenantId ? (events.get(id) ?? null) : null,
			resolveSourceSigner: async (p, _source, id) =>
				p.tenantId === tenantId && id === 'source-key' ? sourceKey.publicKey : null,
			signPacket: async (_p, _m, bytes) => ({
				keyId: 'packet-key',
				signatureHex: sign(null, bytes, packetKey.privateKey).toString('hex'),
			}),
			resolvePacketSigner: async (p, id) =>
				p.tenantId === tenantId && id === 'packet-key' ? packetKey.publicKey : null,
		};
		let sends = 0;
		const receipts = new Map<string, Record<string, unknown>>();
		const publisher: AuditExporter = {
			lookup: async (_p, r) => receipts.get(r.eventKey) ?? null,
			export: async (_p, r, packet) => {
				sends++;
				expect(verifyAuditPacket(packet, packetKey.publicKey).packetDigest).toBe(r.packetDigest);
				const receipt = {
					...r,
					retainUntilMs: r.retainUntilMs - 1,
					receiptId: 'receipt-1',
					storageRef: 'worm-object',
					exportRef: 'ocsf-artifact',
					objectLockMode: 'COMPLIANCE',
					immutableVerified: true,
					accepted: true,
					format: 'ocsf_json',
					schemaVersion: '1.3.0',
					pdfDigest: null,
				};
				receipts.set(r.eventKey, receipt);
				return receipt;
			},
		};
		const service = new TamperEvidentAuditService(db, coordinator, authority, publisher);
		await expect(
			service.append(worker, { source: 'execution-engine', eventId: 'event-0', actorId: 'spoof' }),
		).rejects.toThrow();
		await expect(
			service.append(
				{ ...worker, tenantId: randomUUID() },
				{ source: 'execution-engine', eventId: 'event-0' },
			),
		).rejects.toMatchObject({ code: 'AUDIT_ACCESS_DENIED' });
		const result = await Promise.all(
			Array.from(
				{ length: 20 },
				async (_, i) =>
					await service.append(i % 2 ? worker : other, {
						source: 'execution-engine',
						eventId: 'event-' + i,
					}),
			),
		);
		expect(new Set(result.map((r) => r.result.sequence)).size).toBe(20);
		const duplicate = await service.append(other, {
			source: 'execution-engine',
			eventId: 'event-0',
		});
		expect(duplicate.result.sequence).toBe(result[0].result.sequence);
		const original = events.get('event-0');
		if (!original) throw new Error('Missing signed source');
		events.set('event-0', signEvent({ ...original.event, actorId: 'changed-actor' }));
		await expect(
			service.append(worker, { source: 'execution-engine', eventId: 'event-0' }),
		).rejects.toThrow();
		events.set('event-0', original);
		const request = {
			fromSequence: '1',
			toSequence: '20',
			retentionYears: 7,
			exportTarget: 'ocsf_json' as const,
		};
		await expect(
			service.create(owner, 'invalid', { ...request, toSequence: '21' }),
		).rejects.toThrow();
		const packet = (await service.create(owner, 'seal', request)).result;
		const record = await service.getById(owner, packet.id);
		if (!record) throw new Error('Missing sealed packet');
		expect(record).toMatchObject({
			status: 'sealed',
			chainVerified: true,
			wormReceiptVerifiedAtExport: false,
			packet: { manifest: { entryCount: 20, fromSequence: '1', toSequence: '20' } },
		});
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, packet.id)).toBeNull();
		const tampered = structuredClone(record.packet);
		tampered.entries[5].signed.event.actorId = 'changed-actor';
		expect(() => verifyAuditPacket(tampered, packetKey.publicKey)).toThrow();
		expect(await service.dispatch(exporterPrincipal)).toEqual({ status: 'sealed_retry' });
		expect(sends).toBe(1);
		const eventKey = 'audit-packet:' + packet.id,
			receipt = receipts.get(eventKey);
		if (!receipt) throw new Error('Missing provider fixture receipt');
		receipts.set(eventKey, { ...receipt, retainUntilMs: record.packet.manifest.retainUntilMs });
		const outbox = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${outbox} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND event_key=$2`,
			[tenantId, eventKey],
		);
		expect(await service.dispatch(exporterPrincipal)).toMatchObject({
			result: { id: packet.id, status: 'exported', receiptId: 'receipt-1' },
		});
		expect(sends).toBe(1);
		expect(await service.getById(owner, packet.id)).toMatchObject({
			status: 'exported',
			chainVerified: true,
			wormReceiptVerifiedAtExport: true,
		});
		const table = '"' + (prefix + 'nrj8n_audit_entries_f70').replace(/"/g, '""') + '"';
		await expect(
			db.query(`UPDATE ${table} SET entry_hash=$2 WHERE tenant_id=$1 AND sequence=1`, [
				tenantId,
				'b'.repeat(64),
			]),
		).rejects.toThrow('Audit source history is immutable');
		await expect(service.delete(owner, packet.id)).rejects.toMatchObject({
			code: 'AUDIT_HISTORY_IMMUTABLE',
		});
	}, 90_000);
});
