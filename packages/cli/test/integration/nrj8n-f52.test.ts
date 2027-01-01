import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	captureCdcBatchTransaction,
	cdcTextDigest,
	type CdcAuthority,
	type CdcContentLoader,
	type CdcDlpAdapter,
	type CdcIndexAdapter,
	type CdcIngestorPayload,
	type CdcSourceLoader,
	createNrj8nQueryExecutor,
	dispatchCdcIndex,
	Nrj8nMutationCoordinator,
	PostgresBatch11FeatureRepository,
	PostgresNrj8nOutbox,
	readCdcStreamCursor,
	setCdcStreamPauseTransaction,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

describe('F52 actual durable CDC capture, ACL and receipt-based indexing', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());

	it('deduplicates event identity, fails closed on ACL/DLP, preserves cursor until both targets acknowledge and handles overlapping delete', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const tenantId = randomUUID(),
			principal = { tenantId, actorId: 'connector' },
			worker = { tenantId, actorId: 'indexer' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const text = 'email: alice@example.test token ghp_abcdefghijklmnopqrst';
		const observedAt = new Date(Date.now() - 1000).toISOString();
		const upsert = {
			eventId: 'event-a',
			documentId: 'document',
			sourceRevision: 'rev-1',
			operation: 'upsert' as const,
			contentRef: 'ref-a',
			contentDigest: cdcTextDigest(text),
			observedAt,
		};
		const deletion = {
			eventId: 'event-b',
			documentId: 'document',
			sourceRevision: 'rev-2',
			operation: 'delete' as const,
			contentRef: null,
			contentDigest: null,
			observedAt,
		};
		const range = {
			sourceType: 'postgres_wal' as const,
			streamName: 'stream',
			fromCursor: '0/1',
			toCursor: '0/2',
			targets: ['r24_meilisearch', 'r42_lightrag'] as Array<'r24_meilisearch' | 'r42_lightrag'>,
		};
		const next = { ...range, fromCursor: '0/2', toCursor: '0/3' };
		let aclChanged = false,
			dlpAllowed = false;
		// Trusted source/ACL/DLP/index adapter fixtures. Production must connect
		// actual source cursors, R22, DLP and verified searchable/deleted providers.
		const authority: CdcAuthority = {
			authorizeStream: async (actor, sourceType, stream) =>
				Promise.resolve(
					actor.tenantId === tenantId && sourceType === 'postgres_wal' && stream === 'stream',
				),
			resolveAcls: async (_actor, _source, _stream, records) =>
				Promise.resolve(
					records.map((record) => ({
						eventId: record.eventId,
						documentId: record.documentId,
						aclVersion: aclChanged ? 'policy-new' : 'policy-old',
						tags: ['project:one', 'team:reader'],
					})),
				),
		};
		const loader: CdcSourceLoader = async (_actor, requested) =>
			Promise.resolve({
				...requested,
				flushReason: 'idle',
				records: requested.fromCursor === '0/1' ? [upsert] : [upsert, deletion],
			});
		const fullButSmall: CdcSourceLoader = async (_actor, requested) =>
			Promise.resolve({ ...requested, flushReason: 'full', records: [upsert] });
		await expect(
			captureCdcBatchTransaction(
				coordinator,
				principal,
				'fake-full',
				range,
				fullButSmall,
				authority,
			),
		).rejects.toMatchObject({ code: 'CDC_BATCH_SIZE' });
		const captured = await Promise.all(
			Array.from(
				{ length: 3 },
				async () =>
					await captureCdcBatchTransaction(coordinator, principal, 'one', range, loader, authority),
			),
		);
		expect(captured.filter((result) => !result.deduplicated)).toHaveLength(1);
		const first = captured[0].result.batchId;
		expect(captured[0].result).toMatchObject({
			actualDocumentCount: 1,
			indexedTargetReceipts: 0,
			status: 'queued',
		});
		expect(new Set(captured.map((x) => x.result.batchId)).size).toBe(1);
		const duplicate = await captureCdcBatchTransaction(
			coordinator,
			{ ...principal, actorId: 'second-connector' },
			'same-page',
			range,
			loader,
			authority,
		);
		expect(duplicate.result.batchId).toBe(first);
		await expect(
			captureCdcBatchTransaction(coordinator, principal, 'premature-next', next, loader, authority),
		).rejects.toMatchObject({ code: 'CDC_BACKPRESSURE_ACTIVE' });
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
		{
			const repo = new PostgresBatch11FeatureRepository<CdcIngestorPayload>(
				db,
				'nrj8n_cdc_stream_batches_f52',
			);
			expect(
				await readCdcStreamCursor(db, principal, 'postgres_wal', 'stream', authority),
			).toMatchObject({ committedCursor: '0/1', pendingBatchId: first, lastOrder: 1 });
			expect(JSON.stringify(await repo.findById(tenantId, first))).not.toContain(
				'alice@example.test',
			);
			expect(await repo.findById(randomUUID(), first)).toBeNull();
			const loaderContent: CdcContentLoader = async (request) => {
				expect(request.contentRef).toBe('ref-a');
				expect(request.contentDigest).toBe(cdcTextDigest(text));
				return Promise.resolve(text);
			};
			const dlp: CdcDlpAdapter = async (request) => {
				expect(request.text).toBe(text);
				const cleaned = 'email: [REDACTED] token [REDACTED]';
				return Promise.resolve({
					safe: dlpAllowed,
					policyVersion: 'trusted-dlp-v1',
					inputDigest: cdcTextDigest(text),
					outputDigest: cdcTextDigest(cleaned),
					text: cleaned,
					redactedCount: 2,
				});
			};
			const called: Array<{ target: string; operation: string; order: number }> = [];
			const operationIds = new Map<string, string>();
			const index: CdcIndexAdapter = async (request) => {
				expect(request.tenantId).toBe(tenantId);
				expect(request.aclTags).toEqual(['project:one', 'team:reader']);
				if (request.operation === 'upsert') {
					expect(request.redactedText).not.toContain('alice@example.test');
					expect(request.redactedText).not.toContain('ghp_');
				} else expect(request.redactedText).toBeNull();
				const identity = `${request.eventId}:${request.target}`;
				const prior = operationIds.get(identity);
				if (prior) expect(request.operationId).toBe(prior);
				operationIds.set(identity, request.operationId);
				called.push({
					target: request.target,
					operation: request.operation,
					order: request.sourceOrder,
				});
				return Promise.resolve({
					operationId: request.operationId,
					eventId: request.eventId,
					documentId: called.length === 1 ? 'wrong-document' : request.documentId,
					sourceOrder: request.sourceOrder,
					target: request.target,
					providerReceiptId: `ack:${request.eventId}:${request.target}`,
					indexState: request.operation === 'upsert' ? 'searchable' : 'deleted',
					redactedDigest: request.redactedDigest,
				});
			};
			await new PostgresNrj8nOutbox(db).enqueue({
				tenantId,
				eventKey: 'other',
				topic: 'unrelated',
				payload: { ok: true },
			});
			expect(
				await dispatchCdcIndex(
					db,
					coordinator,
					{ ...worker, tenantId: randomUUID() },
					authority,
					loaderContent,
					dlp,
					index,
				),
			).toBeNull();
			aclChanged = true;
			await dispatchCdcIndex(db, coordinator, worker, authority, loaderContent, dlp, index);
			expect(called).toHaveLength(0);
			aclChanged = false;
			await dispatchCdcIndex(db, coordinator, worker, authority, loaderContent, dlp, index);
			expect(called).toHaveLength(0);
			expect(
				(await readCdcStreamCursor(db, principal, 'postgres_wal', 'stream', authority))
					?.committedCursor,
			).toBe('0/1');
			dlpAllowed = true;
			for (let attempt = 0; attempt < 10; attempt += 1) {
				await sleep(1100);
				await dispatchCdcIndex(db, coordinator, worker, authority, loaderContent, dlp, index);
				if (
					(await readCdcStreamCursor(db, principal, 'postgres_wal', 'stream', authority))
						?.pendingBatchId === null
				)
					break;
			}
			const finished = await repo.findById(tenantId, first);
			expect(finished?.payload).toMatchObject({
				streamStatus: 'completed',
				actualDocumentCount: 1,
				indexedTargetReceipts: 2,
				piiRedactedCount: 2,
			});
			expect(typeof finished?.payload.endToEndLatencyMs).toBe('number');
			expect(called).toHaveLength(3);
			expect(
				(await readCdcStreamCursor(db, principal, 'postgres_wal', 'stream', authority))
					?.committedCursor,
			).toBe('0/2');
			await setCdcStreamPauseTransaction(
				coordinator,
				principal,
				'postgres_wal',
				'stream',
				'pause',
				{ action: 'pause' },
				authority,
			);
			await expect(
				captureCdcBatchTransaction(coordinator, principal, 'paused', next, loader, authority),
			).rejects.toMatchObject({ code: 'CDC_BACKPRESSURE_ACTIVE' });
			await setCdcStreamPauseTransaction(
				coordinator,
				principal,
				'postgres_wal',
				'stream',
				'resume',
				{ action: 'resume' },
				authority,
			);
			const second = await captureCdcBatchTransaction(
				coordinator,
				principal,
				'next',
				next,
				loader,
				authority,
			);
			expect(second.result.actualDocumentCount).toBe(2);
			expect((await repo.findById(tenantId, second.result.batchId))?.payload).toMatchObject({
				newEventCount: 1,
				deduplicatedEventCount: 1,
				expectedTargetReceipts: 2,
			});
			await dispatchCdcIndex(db, coordinator, worker, authority, loaderContent, dlp, index);
			await dispatchCdcIndex(db, coordinator, worker, authority, loaderContent, dlp, index);
			expect((await repo.findById(tenantId, second.result.batchId))?.payload).toMatchObject({
				streamStatus: 'completed',
				indexedTargetReceipts: 2,
			});
			expect(called.filter((x) => x.operation === 'upsert')).toHaveLength(3);
			expect(called.filter((x) => x.operation === 'delete')).toHaveLength(2);
			expect(called.filter((x) => x.operation === 'delete').every((x) => x.order === 2)).toBe(true);
			expect(
				(await readCdcStreamCursor(db, principal, 'postgres_wal', 'stream', authority))
					?.committedCursor,
			).toBe('0/3');
			expect(await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30, 'unrelated')).toHaveLength(
				1,
			);
			await expect(repo.deleteById(tenantId, first)).rejects.toThrow(
				'CDC batch history is immutable',
			);
		}
	});
	it('persists a real 500-document full page instead of trusting a sample count', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const tenantId = randomUUID(),
			principal = { tenantId, actorId: 'bulk-connector' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const range = {
			sourceType: 'git' as const,
			streamName: 'bulk-stream',
			fromCursor: 'commit-a',
			toCursor: 'commit-b',
			targets: ['r24_meilisearch' as const],
		};
		const at = new Date(Date.now() - 1000).toISOString();
		const records = Array.from({ length: 500 }, (_, index) => ({
			eventId: `event-${index}`,
			documentId: `doc-${index}`,
			sourceRevision: 'rev-1',
			operation: 'upsert' as const,
			contentRef: `ref-${index}`,
			contentDigest: cdcTextDigest(`actual-document-${index}`),
			observedAt: at,
		}));
		const authority: CdcAuthority = {
			authorizeStream: async (actor, sourceType, stream) =>
				Promise.resolve(
					actor.tenantId === tenantId && sourceType === 'git' && stream === 'bulk-stream',
				),
			resolveAcls: async (_actor, _source, _stream, docs) =>
				Promise.resolve(
					docs.map((doc) => ({
						eventId: doc.eventId,
						documentId: doc.documentId,
						aclVersion: 'policy-v1',
						tags: ['team:bulk'],
					})),
				),
		};
		const loader: CdcSourceLoader = async (_actor, request) =>
			Promise.resolve({ ...request, flushReason: 'full', records });
		const captured = await captureCdcBatchTransaction(
			coordinator,
			principal,
			'bulk',
			range,
			loader,
			authority,
		);
		expect(captured.result).toMatchObject({
			actualDocumentCount: 500,
			indexedTargetReceipts: 0,
			status: 'queued',
		});
		const runner = source.createQueryRunner();
		try {
			await runner.connect();
			const db = createNrj8nQueryExecutor(runner, prefix),
				repo = new PostgresBatch11FeatureRepository<CdcIngestorPayload>(
					db,
					'nrj8n_cdc_stream_batches_f52',
				);
			const row = await repo.findById(tenantId, captured.result.batchId);
			expect(row?.payload).toMatchObject({
				newEventCount: 500,
				expectedTargetReceipts: 500,
				latencySlaMet: null,
			});
			const claimedIds = new Set<string>();
			for (let page = 0; page < 5; page += 1) {
				const claims = await new PostgresNrj8nOutbox(db).claim(
					tenantId,
					100,
					60,
					'nrj8n.cdc.index',
				);
				expect(claims).toHaveLength(100);
				for (const claim of claims) claimedIds.add(claim.id);
			}
			expect(claimedIds.size).toBe(500);
			expect(
				(await readCdcStreamCursor(db, principal, 'git', 'bulk-stream', authority))
					?.committedCursor,
			).toBe('commit-a');
		} finally {
			await runner.release();
		}
	}, 120_000);
});
