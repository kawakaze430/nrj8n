import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	ErpLedgerSyncService,
	type ErpLedgerAuthority,
	type ErpLedgerGateway,
	type ErpSourceFact,
	type ErpMappingFact,
	type JournalReceipt,
	type LedgerLocation,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F74 exact, durable and receipt-bound ERP journals', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('deduplicates cross-actor journal identity, preserves penny parity and records discrepancies without a second posting', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			other = { tenantId, actorId: 'other' },
			worker = { tenantId, actorId: 'worker' };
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
		const originLocation: LedgerLocation = {
			system: 'stripe',
			connectionRef: 'stripe-account-one',
			ledgerRef: 'payments',
		};
		const target: LedgerLocation = {
			system: 'xero',
			connectionRef: 'xero-org-one',
			ledgerRef: 'general-ledger',
		};
		const input = {
			source: originLocation,
			sourceDocumentId: 'invoice-one',
			target,
			direction: 'bidirectional' as const,
		};
		let amount = '1234567890123.67',
			sourceRevision = 'v1',
			mappingVersion = 'v1',
			authorized = true,
			wrongReceipt = false,
			reflected = false;
		const authority: ErpLedgerAuthority = {
			authorize: async (p, _request, action) =>
				authorized &&
				p.tenantId === tenantId &&
				(action === 'post' ? p.actorId === 'worker' : p.actorId !== 'worker'),
			readSource: async (p, request): Promise<ErpSourceFact> => ({
				tenantId: p.tenantId,
				source: request.source,
				documentId: request.sourceDocumentId,
				revision: sourceRevision,
				origin: {
					system: originLocation.system,
					connectionRef: originLocation.connectionRef,
					documentId: reflected ? 'invoice-one' : request.sourceDocumentId,
				},
				originProofDigest: 'a'.repeat(64),
				sourceEvidenceDigest: 'b'.repeat(64),
				currency: 'USD',
				minorScale: 2,
				lines: [
					{ accountCode: 'cash', debit: amount, credit: '0' },
					{ accountCode: 'sales', debit: '0', credit: amount },
				],
			}),
			resolveMapping: async (p, request): Promise<ErpMappingFact> => ({
				tenantId: p.tenantId,
				source: request.source,
				target: request.target,
				mappingVersion,
				mappingDigest: 'c'.repeat(64),
				currency: 'USD',
				minorScale: 2,
				accounts: [
					{ sourceAccount: 'cash', targetAccount: 'bank' },
					{ sourceAccount: 'sales', targetAccount: 'revenue' },
				],
				idempotentPost: true,
			}),
		};
		const receipts = new Map<string, JournalReceipt>();
		let sends = 0;
		const gateway: ErpLedgerGateway = {
			lookup: async (identity) => {
				const prior = receipts.get(identity.operationId);
				return prior ? { state: 'found', receipt: prior } : { state: 'absent' };
			},
			post: async (request) => {
				sends++;
				expect(request.target).toEqual(target);
				expect(request.lines.map((line) => line.accountCode).sort()).toEqual(['bank', 'revenue']);
				const posted: JournalReceipt = {
					...request,
					journalId: 'journal-' + sends,
					receiptId: 'receipt-' + sends,
					status: 'posted',
				};
				if (wrongReceipt)
					posted.lines = [
						{ accountCode: 'bank', debit: '1.00', credit: '0' },
						{ accountCode: 'revenue', debit: '0', credit: '1.00' },
					];
				receipts.set(request.operationId, posted);
				if (sends === 1) throw new Error('simulated lost provider response');
				return posted;
			},
		};
		const service = new ErpLedgerSyncService(db, coordinator, authority, gateway);
		await expect(
			service.create(owner, 'fake', {
				...input,
				lines: [{ accountCode: 'cash', debit: '0', credit: '0' }],
				syncStatus: 'posted',
			}),
		).rejects.toThrow();
		await expect(
			service.create({ ...owner, tenantId: randomUUID() }, 'cross', input),
		).rejects.toMatchObject({ code: 'ERP_LEDGER_ACCESS_DENIED' });
		const candidates = await Promise.all(
			Array.from(
				{ length: 25 },
				async (_, i) => await service.create(i % 2 === 0 ? owner : other, 'journal-' + i, input),
			),
		);
		expect(candidates.filter((x) => !x.result.eventDeduplicated)).toHaveLength(1);
		const id = candidates[0].result.id;
		expect(new Set(candidates.map((x) => x.result.id)).size).toBe(1);
		expect(await service.getById(owner, id)).toMatchObject({
			status: 'pending',
			totalMinor: '123456789012367',
			currency: 'USD',
			receipt: null,
		});
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, id)).toBeNull();
		amount = '999.00';
		sourceRevision = 'v2';
		await expect(service.create(owner, 'changed-original', input)).rejects.toMatchObject({
			code: 'ERP_JOURNAL_IDENTITY_CONFLICT',
		});
		amount = '1234567890123.67';
		sourceRevision = 'v1';
		const buffered = new ErpLedgerSyncService(db, coordinator, authority, null);
		expect(await buffered.dispatch(worker)).toEqual({ status: 'buffered' });
		expect(sends).toBe(0);
		expect(await service.dispatch(worker)).toEqual({ status: 'buffered_retry' });
		expect(sends).toBe(1);
		const outboxTable = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${outboxTable} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND event_key=$2`,
			[tenantId, 'erp-journal:' + id],
		);
		expect(await service.dispatch(worker)).toMatchObject({
			result: { status: 'posted', journalId: 'journal-1' },
		});
		expect(sends).toBe(1);
		expect(await service.getById(owner, id)).toMatchObject({
			status: 'posted',
			receipt: { totalMinor: '123456789012367', journalId: 'journal-1' },
		});
		// An imported reflection cannot return to the original connection.
		reflected = true;
		await expect(
			service.create(owner, 'reflection', {
				...input,
				source: target,
				target: originLocation,
				sourceDocumentId: 'imported-journal',
			}),
		).rejects.toMatchObject({ code: 'ERP_REFLECTION_BLOCKED' });
		reflected = false;
		const second = (
			await service.create(owner, 'second', { ...input, sourceDocumentId: 'invoice-two' })
		).result;
		wrongReceipt = true;
		expect(await service.dispatch(worker)).toMatchObject({
			result: { status: 'discrepancy', discrepancyCode: 'ERP_TARGET_JOURNAL_MISMATCH' },
		});
		expect(await service.getById(owner, second.id)).toMatchObject({
			status: 'discrepancy',
			receipt: null,
		});
		expect(sends).toBe(2);
		const third = (
			await service.create(owner, 'third', { ...input, sourceDocumentId: 'invoice-three' })
		).result;
		mappingVersion = 'v2';
		wrongReceipt = false;
		expect(await service.dispatch(worker)).toMatchObject({
			result: { status: 'discrepancy', discrepancyCode: 'ERP_SOURCE_OR_MAPPING_CHANGED' },
		});
		expect(await service.getById(owner, third.id)).toMatchObject({
			status: 'discrepancy',
			receipt: null,
		});
		expect(sends).toBe(2);
		const alerts = await new PostgresNrj8nOutbox(db).claim(
			tenantId,
			10,
			30,
			'nrj8n.erp.discrepancy',
		);
		expect(alerts).toHaveLength(2);
		expect(alerts.map((a) => a.payload)).toEqual(
			expect.arrayContaining([
				expect.objectContaining({ intentId: second.id, code: 'ERP_TARGET_JOURNAL_MISMATCH' }),
				expect.objectContaining({ intentId: third.id, code: 'ERP_SOURCE_OR_MAPPING_CHANGED' }),
			]),
		);
		const posted = await service.getById(owner, id);
		if (!posted) throw new Error('Missing posted journal');
		expect(
			(
				await service.update(owner, id, 'archive', {
					action: 'archive_reviewed',
					version: posted.version,
				})
			).result.status,
		).toBe('archived');
		await expect(service.delete(owner, id)).rejects.toMatchObject({
			code: 'ERP_JOURNAL_IMMUTABLE',
		});
		const table = '"' + (prefix + 'nrj8n_erp_ledger_sync_f74').replace(/"/g, '""') + '"';
		await expect(
			db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND id=$2`, [tenantId, id]),
		).rejects.toThrow('ERP journal history is immutable');
		authorized = false;
		expect(await service.list(owner)).toEqual([]);
	}, 90_000);
});
