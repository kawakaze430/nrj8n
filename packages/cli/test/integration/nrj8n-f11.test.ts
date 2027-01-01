import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	TelemetryMeteringService,
	usageSigningBytes,
	type UsageAuthorizer,
	type UsageEvidenceProvider,
	type UsageExporter,
	type UsageEvidence,
	type SignedUsageEvidence,
	type UsageExportReceipt,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';

describe('F11 canonical signed usage and receipt-bound export', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('counts one signed event globally per tenant/source, rolls exact units and recovers actual export receipt', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			collector = { tenantId, actorId: 'collector' },
			another = { tenantId, actorId: 'another' };
		const keys = generateKeyPairSync('ed25519'),
			now = Date.now(),
			day = new Date(now).toISOString().slice(0, 10);
		const authorize: UsageAuthorizer = async (p, _source, _eventId, action) =>
			p.tenantId === tenantId &&
			(p.actorId === 'owner'
				? action !== 'export'
				: (p.actorId === 'collector' && action === 'export') ||
					(p.actorId === 'another' && action === 'ingest'));
		const signEvent = (event: UsageEvidence): SignedUsageEvidence => ({
			evidence: event,
			keyId: 'runtime-fixture',
			signatureHex: sign(null, usageSigningBytes(event), keys.privateKey).toString('hex'),
		});
		const event = (eventId: string, units: number, billable = true): UsageEvidence => ({
			tenantId,
			source: 'r38-ai',
			eventId,
			workflowId: 'workflow',
			executionId: 'execution',
			traceId: 'a'.repeat(32),
			spanId: 'b'.repeat(16),
			spanName: 'llm.invoke',
			severity: 'info',
			unitKind: 'tokens',
			units,
			billable,
			startedAtMs: now - 50,
			endedAtMs: now,
			errorCode: null,
			attributes: { attempt: 1 },
		});
		const signed = new Map<string, SignedUsageEvidence>([
			['one', signEvent(event('one', 1234))],
			['two', signEvent(event('two', 766))],
			['nonbillable', signEvent(event('nonbillable', 64, false))],
		]);
		const provider: UsageEvidenceProvider = {
			read: async (p, _source, id) => (p.tenantId === tenantId ? (signed.get(id) ?? null) : null),
			resolveSigner: async (p, _source, id) =>
				p.tenantId === tenantId && id === 'runtime-fixture' ? keys.publicKey : null,
		};
		let calls = 0;
		const exportReceipts = new Map<string, UsageExportReceipt>();
		const exporter: UsageExporter = {
			lookup: async (_p, request) => exportReceipts.get(request.eventKey) ?? null,
			send: async (_p, request, event) => {
				calls++;
				expect(event.tenantId).toBe(tenantId);
				expect(Object.keys(event.attributes)).toEqual(['attempt']);
				const receipt = {
					...request,
					receiptId: 'receipt-' + calls,
					accepted: true as const,
					observedAtMs: Date.now(),
				};
				exportReceipts.set(request.eventKey, receipt);
				if (calls === 1) throw new Error('collector response lost');
				return receipt;
			},
		};
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const queryRunner = source.createQueryRunner();
					try {
						return await queryRunner.query(sql, params, useStructuredResult);
					} finally {
						await queryRunner.release();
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
		const service = new TelemetryMeteringService(db, coordinator, authorize, provider, exporter);
		await expect(
			service.create(collector, 'bad', { source: 'r38-ai', eventId: 'one' }),
		).rejects.toMatchObject({ code: 'USAGE_ACCESS_DENIED' });
		const attempts = await Promise.all(
			Array.from(
				{ length: 25 },
				async (_, i) =>
					await service.create(i % 2 === 0 ? owner : another, 'one-' + i, {
						source: 'r38-ai',
						eventId: 'one',
					}),
			),
		);
		expect(attempts.filter((x) => !x.result.eventDeduplicated)).toHaveLength(1);
		const id = attempts[0].result.id;
		expect(new Set(attempts.map((x) => x.result.id)).size).toBe(1);
		expect(attempts[0].result).toMatchObject({ status: 'ingested', durationMs: 50 });
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, id)).toBeNull();
		expect((await service.dailyTotals(owner, day)).totals).toEqual([
			{ unitKind: 'tokens', billable: true, units: '1234', eventCount: '1' },
		]);
		signed.set('one', signEvent(event('one', 999)));
		await expect(
			service.create(owner, 'changed', { source: 'r38-ai', eventId: 'one' }),
		).rejects.toMatchObject({ code: 'USAGE_EVENT_CONFLICT' });
		signed.set('one', signEvent(event('one', 1234)));
		await service.create(owner, 'two', { source: 'r38-ai', eventId: 'two' });
		await service.create(owner, 'nonbillable', { source: 'r38-ai', eventId: 'nonbillable' });
		expect((await service.dailyTotals(owner, day)).totals).toEqual([
			{ unitKind: 'tokens', billable: false, units: '64', eventCount: '1' },
			{ unitKind: 'tokens', billable: true, units: '2000', eventCount: '2' },
		]);
		const unrelated = await new PostgresNrj8nOutbox(db).enqueue({
			tenantId,
			eventKey: 'other-topic',
			topic: 'unrelated-provider',
			payload: { id: 'fixture' },
		});
		const noExporter = new TelemetryMeteringService(db, coordinator, authorize, provider, null);
		expect(await noExporter.dispatch(collector)).toEqual({ status: 'buffered' });
		expect(await service.dispatch(collector)).toMatchObject({ status: 'buffered_retry' });
		expect(calls).toBe(1);
		// Deterministically advance the failed spool retry in the fixture.
		const outboxTable = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"';
		const eventKey = Array.from(exportReceipts.keys())[0];
		await db.query(
			`UPDATE ${outboxTable} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND event_key=$2`,
			[tenantId, eventKey],
		);
		expect(await service.dispatch(collector)).toMatchObject({ status: 'exported' });
		expect(calls).toBe(1);
		expect(
			(
				await db.query<{ delivered_at: unknown }>(
					`SELECT delivered_at FROM ${outboxTable} WHERE id=$1`,
					[unrelated],
				)
			).rows[0]?.delivered_at,
		).toBeNull();
		const current = await service.getById(owner, id);
		if (!current) throw new Error('Missing usage event');
		await service.update(owner, id, 'ack', { action: 'acknowledge', version: current.version });
		expect((await service.getById(owner, id))?.acknowledged).toBe(true);
		await expect(service.remove(owner, id)).rejects.toMatchObject({
			code: 'USAGE_HISTORY_IMMUTABLE',
		});
		expect((await service.dailyTotals(owner, day)).totals).toEqual([
			{ unitKind: 'tokens', billable: false, units: '64', eventCount: '1' },
			{ unitKind: 'tokens', billable: true, units: '2000', eventCount: '2' },
		]);
		const table = '"' + (prefix + 'nrj8n_telemetry_metering_f11').replace(/"/g, '""') + '"';
		await expect(
			db.query(
				`UPDATE ${table} SET payload_json=jsonb_set(payload_json,'{units}','999'::jsonb),version=version+1 WHERE tenant_id=$1 AND id=$2`,
				[tenantId, id],
			),
		).rejects.toThrow('Invalid usage evidence transition');
		await expect(
			db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND id=$2`, [tenantId, id]),
		).rejects.toThrow('Canonical usage evidence is immutable');
	}, 60_000);
});
