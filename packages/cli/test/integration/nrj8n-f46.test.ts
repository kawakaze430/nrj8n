import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	ShadowEvalService,
	type ShadowEvalAuthority,
	type ShadowReceipt,
	type ShadowContext,
	signShadowReceipt,
	ShadowWriteSink,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';

describe('F46 real PostgreSQL 1,000-case shadow replay evidence and canonical promotion', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('pairs 1,000 measured captures, blocks fixture writes, verifies receipts, resumes and protects promotion CAS', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' };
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
		const fixture = '"f46_fixture_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(workflow_id TEXT PRIMARY KEY,active_revision TEXT NOT NULL)`,
		);
		try {
			await db.query(`INSERT INTO ${fixture} VALUES('workflow','baseline'),('unsafe','baseline')`);
			const keys = generateKeyPairSync('ed25519'),
				sink = new ShadowWriteSink();
			let short = false,
				invalidPromotion = false,
				denied = false,
				executions = 0,
				recovered = 0;
			const receipts = new Map<string, { receipt: ShadowReceipt; signature: string }>();
			function measured(c: ShadowContext) {
				// Actual fixture sink attempts a write, which has no real provider
				// callback and throws. Native isolation is separately required.
				let blocked = 0;
				try {
					sink.rejectWrite();
				} catch {
					blocked++;
				}
				const index = Number(c.eventId.slice(4)),
					receipt: ShadowReceipt = {
						...c,
						signerKeyId: 'sandbox-judge',
						outputDigest: 'c'.repeat(64),
						metrics: {
							latencyMs: 50 + (index % 100),
							costMicros: 25,
							tokens: 20,
							jsonValid: index < 990,
							qualityBps: 9500,
						},
						policy: 'deny-external-writes',
						credentials: 'stub-only',
						externalWrites: c.workflowId === 'unsafe' && index === 0 ? 1 : 0,
						blockedWrites: blocked,
					};
				const signed = { receipt, signature: signShadowReceipt(receipt, keys.privateKey) };
				receipts.set(c.operationId, signed);
				return signed;
			}
			const authority: ShadowEvalAuthority = {
				authorize: async (pr, workflow, action) =>
					!denied &&
					pr.tenantId === tenantId &&
					['workflow', 'unsafe'].includes(workflow) &&
					(action === 'replay' ? pr.actorId === 'worker' : pr.actorId === 'owner'),
				readSnapshot: async (pr, workflow, candidateRevision) => ({
					tenantId: pr.tenantId,
					workflowId: workflow,
					baselineRevision: 'baseline',
					candidateRevision,
					snapshotId: 'capture-window',
					cases: Array.from({ length: short ? 999 : 1000 }, (_, i) => ({
						eventId: 'evt-' + String(i).padStart(4, '0'),
						captureDigest: 'a'.repeat(64),
						inputRef: 'capture/ref/' + i,
						baseline: {
							latencyMs: 100 + (i % 100),
							costMicros: 100,
							tokens: 40,
							jsonValid: true,
							qualityBps: 9000,
						},
					})),
				}),
				lookup: async (_pr, c) => {
					const existing = receipts.get(c.operationId);
					if (existing) return { state: 'complete', ...existing };
					// Simulates an already authoritative receipt from a lost worker.
					if (c.eventId === 'evt-0000') {
						recovered++;
						return { state: 'complete', ...measured(c) };
					}
					return { state: 'absent' };
				},
				execute: async (_pr, c, ref, policy) => {
					expect(ref).toMatch(/^capture\/ref\/\d+$/);
					expect(policy).toEqual({
						mode: 'shadow',
						network: 'deny-external-writes',
						credentials: 'stub-only',
					});
					executions++;
					return measured(c);
				},
				resolveSigner: async (_pr, keyId) => (keyId === 'sandbox-judge' ? keys.publicKey : null),
				promote: async (tx, _pr, req) => {
					const changed = await tx.query(
						`UPDATE ${fixture} SET active_revision=$2 WHERE workflow_id=$1 AND active_revision=$3 RETURNING active_revision`,
						[req.workflowId, req.candidateRevision, req.baselineRevision],
					);
					if (changed.rowCount !== 1) throw new Error('Canonical baseline changed.');
					return {
						previousRevision: req.baselineRevision,
						activeRevision: invalidPromotion ? 'wrong' : req.candidateRevision,
						evidenceDigest: req.evidenceDigest,
					};
				},
			};
			const service = new ShadowEvalService(db, coordinator, authority),
				input = { workflowId: 'workflow', candidateRevision: 'draft', passThresholdBps: 9500 };
			await expect(
				service.create(p, 'fake', { ...input, observedPassRate: 1, externalSideEffects: 0 }),
			).rejects.toThrow();
			await expect(service.create(other, 'foreign', input)).rejects.toMatchObject({
				code: 'SHADOW_ACCESS_DENIED',
			});
			short = true;
			await expect(service.create(p, 'short', input)).rejects.toThrow();
			short = false;
			const run = (await service.create(p, 'create', input)).result;
			expect((await service.create(p, 'create', input)).deduplicated).toBe(true);
			await expect(
				service.create(p, 'create', { ...input, passThresholdBps: 9600 }),
			).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
			await expect(service.finalize(worker, run.id)).rejects.toMatchObject({
				code: 'SHADOW_INCOMPLETE',
			});
			await expect(
				service.update(p, run.id, 'early', { version: 1, action: 'promote' }),
			).rejects.toMatchObject({ code: 'SHADOW_VERSION_CONFLICT' });
			await expect(service.getById(other, run.id)).rejects.toMatchObject({
				code: 'SHADOW_NOT_FOUND',
			});
			denied = true;
			await expect(service.processBatch(worker, run.id)).rejects.toMatchObject({
				code: 'SHADOW_ACCESS_DENIED',
			});
			denied = false;
			for (let i = 0; i < 10; i++)
				expect(await service.processBatch(worker, run.id, 100)).toEqual({
					processed: 100,
					unresolved: 0,
				});
			expect(executions).toBe(999);
			expect(recovered).toBe(1);
			expect(sink.blockedWrites).toBe(1000);
			expect(await service.processBatch(worker, run.id, 100)).toEqual({
				processed: 0,
				unresolved: 0,
			});
			const completed = await service.finalize(worker, run.id);
			expect(completed.summary).toMatchObject({
				sampleCount: 1000,
				passed: 990,
				passRateBps: 9900,
				baselineCostMicros: 100000,
				candidateCostMicros: 25000,
				costDifferenceMicros: -75000,
				baselineP95Ms: 194,
				candidateP95Ms: 144,
				latencyDeltaMs: -50,
				externalWrites: 0,
				blockedWrites: 1000,
				promotionEligible: true,
			});
			expect(await service.getById(p, run.id)).toMatchObject({
				completed: 1000,
				status: 'evaluated',
				version: 2,
			});
			expect(await service.listCases(p, run.id, '', 2)).toHaveLength(2);
			invalidPromotion = true;
			await expect(
				service.update(p, run.id, 'bad-receipt', { version: 2, action: 'promote' }),
			).rejects.toMatchObject({ code: 'SHADOW_PROMOTION_RECEIPT_INVALID' });
			expect(
				(await db.query(`SELECT active_revision FROM ${fixture} WHERE workflow_id='workflow'`))
					.rows[0],
			).toMatchObject({ active_revision: 'baseline' });
			invalidPromotion = false;
			expect(
				(await service.update(p, run.id, 'promote', { version: 2, action: 'promote' })).result
					.status,
			).toBe('promoted');
			expect(
				(await service.update(p, run.id, 'promote', { version: 2, action: 'promote' }))
					.deduplicated,
			).toBe(true);
			await expect(
				service.update(p, run.id, 'reversal', { version: 3, action: 'reject' }),
			).rejects.toMatchObject({ code: 'SHADOW_VERSION_CONFLICT' });
			const unsafe = (await service.create(p, 'unsafe', { ...input, workflowId: 'unsafe' })).result;
			for (let i = 0; i < 10; i++)
				expect(await service.processBatch(worker, unsafe.id, 100)).toEqual({
					processed: 100,
					unresolved: 0,
				});
			expect((await service.finalize(worker, unsafe.id)).summary).toMatchObject({
				externalWrites: 1,
				promotionEligible: false,
			});
			await expect(
				service.update(p, unsafe.id, 'unsafe-promote', { version: 2, action: 'promote' }),
			).rejects.toMatchObject({ code: 'SHADOW_PROMOTION_DENIED' });
			expect(
				(await service.update(p, unsafe.id, 'reject', { version: 2, action: 'reject' })).result
					.status,
			).toBe('rejected');
			const outbox = await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30);
			expect(outbox).toHaveLength(2);
			expect(JSON.stringify(outbox)).not.toContain('capture/ref/');
			const table = '"' + (prefix + 'nrj8n_shadow_cases_f46').replace(/"/g, '""') + '"';
			await expect(
				db.query(`UPDATE ${table} SET receipt_json=NULL WHERE tenant_id=$1 AND run_id=$2`, [
					tenantId,
					run.id,
				]),
			).rejects.toThrow('Shadow case evidence is immutable');
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	}, 180_000);
});
