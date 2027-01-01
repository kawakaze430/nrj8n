import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	captureDlqFailureTransaction,
	changeDlqBucketTransaction,
	createNrj8nQueryExecutor,
	dispatchDlqReplay,
	type DlqAuthorizer,
	type DlqReplayAdapter,
	type DlqTriagePayload,
	Nrj8nMutationCoordinator,
	PostgresBatch12FeatureRepository,
	PostgresNrj8nOutbox,
	PostgresTenantRateLimiter,
	previewDlqReplay,
	queueDlqReplayTransaction,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

describe('F57 actual failure capture and receipt-based replay', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());

	it('deduplicates captures across actors, rejects stale dry-run, retries unacknowledged events and maintains actual counts', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const tenantId = randomUUID();
		const actor = { tenantId, actorId: 'capture-worker' };
		const worker = { tenantId, actorId: 'replay-worker' };
		const operator = { tenantId, actorId: 'operator' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		// Explicit trusted execution-store fixture. A real production adapter must
		// resolve the source reference and verify its bytes and current ownership.
		const authorize: DlqAuthorizer = async (principal, workflow, action, ref) =>
			Promise.resolve(
				principal.tenantId === tenantId &&
					workflow === 'workflow' &&
					(action !== 'capture' || !!ref?.eventId),
			);
		const capture = (eventId: string) => ({
			workflowId: 'workflow',
			eventId,
			errorCode: '503',
			rootCauseCategory: 'upstream_5xx' as const,
			payloadRef: `ref:${eventId}`,
			payloadChecksum: 'a'.repeat(64),
		});
		const both = await Promise.all([
			captureDlqFailureTransaction(coordinator, actor, capture('event-a'), authorize),
			captureDlqFailureTransaction(
				coordinator,
				{ ...actor, actorId: 'second-capture-worker' },
				capture('event-a'),
				authorize,
			),
		]);
		expect(new Set(both.map((result) => result.result.bucketId)).size).toBe(1);
		expect(both.filter((result) => result.result.captured)).toHaveLength(1);
		const bucketId = both[0].result.bucketId;
		await expect(
			captureDlqFailureTransaction(
				coordinator,
				{ ...actor, actorId: 'other-worker' },
				{ ...capture('event-a'), payloadChecksum: 'b'.repeat(64) },
				authorize,
			),
		).rejects.toMatchObject({ code: 'DLQ_EVENT_IDENTITY_CONFLICT' });
		await expect(
			captureDlqFailureTransaction(
				coordinator,
				{ ...actor, tenantId: randomUUID() },
				capture('cross-tenant'),
				authorize,
			),
		).rejects.toMatchObject({ code: 'DLQ_CAPTURE_FORBIDDEN' });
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
		const repo = new PostgresBatch12FeatureRepository<DlqTriagePayload>(
			db,
			'nrj8n_dlq_error_triage_f57',
		);
		let bucket = await repo.findById(tenantId, bucketId);
		if (!bucket) throw new Error('Missing captured bucket.');
		expect(bucket.payload).toMatchObject({
			failedEventCount: 1,
			pendingEventCount: 1,
			replayedEventCount: 0,
		});
		const quarantined = await changeDlqBucketTransaction(
			db,
			coordinator,
			operator,
			bucketId,
			'quarantine',
			{
				action: 'quarantine',
				version: bucket.version,
			},
			authorize,
		);
		expect(quarantined.result.status).toBe('quarantined');
		await expect(
			previewDlqReplay(
				db,
				operator,
				bucketId,
				{ version: quarantined.result.version, replayRps: 1 },
				authorize,
			),
		).rejects.toMatchObject({ code: 'DLQ_PLAN_STALE' });
		const reopened = await changeDlqBucketTransaction(
			db,
			coordinator,
			operator,
			bucketId,
			'release',
			{
				action: 'release_quarantine',
				version: quarantined.result.version,
			},
			authorize,
		);
		expect(reopened.result.status).toBe('open');
		const preview = await previewDlqReplay(
			db,
			operator,
			bucketId,
			{ version: reopened.result.version, replayRps: 1 },
			authorize,
		);
		await captureDlqFailureTransaction(coordinator, actor, capture('event-b'), authorize);
		await expect(
			queueDlqReplayTransaction(
				db,
				coordinator,
				operator,
				bucketId,
				'stale',
				{
					action: 'patch_and_bulk_replay',
					version: preview.version,
					replayRps: 1,
					planDigest: preview.planDigest,
				},
				authorize,
			),
		).rejects.toMatchObject({ code: 'DLQ_PLAN_STALE' });
		bucket = await repo.findById(tenantId, bucketId);
		if (!bucket) throw new Error('Missing updated bucket.');
		const patch = { ref: 'patch-ref', checksum: 'b'.repeat(64) };
		const current = await previewDlqReplay(
			db,
			operator,
			bucketId,
			{ version: bucket.version, replayRps: 1, patch },
			authorize,
		);
		expect(current.eventCount).toBe(2);
		expect(
			(
				await previewDlqReplay(
					db,
					operator,
					bucketId,
					{ version: bucket.version, replayRps: 1, batchLimit: 1, patch },
					authorize,
				)
			).eventCount,
		).toBe(1);
		const input = {
			action: 'patch_and_bulk_replay' as const,
			version: current.version,
			replayRps: 1,
			planDigest: current.planDigest,
			patch,
		};
		await expect(
			queueDlqReplayTransaction(
				db,
				coordinator,
				operator,
				bucketId,
				'tamper',
				{ ...input, patch: { ...patch, checksum: 'c'.repeat(64) } },
				authorize,
			),
		).rejects.toMatchObject({ code: 'DLQ_PLAN_STALE' });
		const queued = await queueDlqReplayTransaction(
			db,
			coordinator,
			operator,
			bucketId,
			'valid',
			input,
			authorize,
		);
		expect(queued.result).toMatchObject({ queuedEventCount: 2, replayedEventCount: 0 });
		expect(
			(
				await queueDlqReplayTransaction(
					db,
					coordinator,
					operator,
					bucketId,
					'valid',
					input,
					authorize,
				)
			).deduplicated,
		).toBe(true);
		expect((await repo.findById(tenantId, bucketId))?.payload.bucketStatus).toBe(
			'replay_pending',
		);
		await expect(
			changeDlqBucketTransaction(
				db,
				coordinator,
				operator,
				bucketId,
				'premature-resolution',
				{
					action: 'resolve',
					version: queued.result.version,
				},
				authorize,
			),
		).rejects.toMatchObject({ code: 'DLQ_STATUS_CONFLICT' });
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId,
			eventKey: 'unrelated',
			topic: 'unrelated',
			payload: { ok: true },
		});
		const invoked: string[] = [];
		const operations = new Map<string, string>();
		const replay: DlqReplayAdapter = async (request) => {
			expect(request.tenantId).toBe(tenantId);
			expect(request.patch).toEqual(patch);
			expect(request.payloadChecksum).toBe('a'.repeat(64));
			invoked.push(request.eventId);
			const prior = operations.get(request.eventId);
			if (prior) expect(request.operationId).toBe(prior);
			operations.set(request.eventId, request.operationId);
			if (invoked.length === 1) return Promise.resolve({ acknowledged: false });
			return Promise.resolve({
				acknowledged: true,
				eventId: request.eventId,
				operationId: request.operationId,
				receiptId: `receipt:${request.eventId}`,
			});
		};
		expect(
			await dispatchDlqReplay(
				db,
				coordinator,
				{ ...worker, tenantId: randomUUID() },
				authorize,
				replay,
			),
		).toBeNull();
		const gate = new PostgresTenantRateLimiter(db, { capacity: 1, refillPerSecond: 1 });
		expect((await gate.consume(tenantId, `f57:replay:${bucketId}`)).allowed).toBe(true);
		expect(await dispatchDlqReplay(db, coordinator, worker, authorize, replay)).toEqual({
			status: 'throttled',
		});
		expect(invoked).toHaveLength(0);
		await sleep(1100);
		await dispatchDlqReplay(db, coordinator, worker, authorize, replay);
		expect((await repo.findById(tenantId, bucketId))?.payload.replayedEventCount).toBe(0);
		for (let attempt = 0; attempt < 8; attempt += 1) {
			await sleep(1100);
			await dispatchDlqReplay(db, coordinator, worker, authorize, replay);
			const row = await repo.findById(tenantId, bucketId);
			if (row?.payload.replayedEventCount === 2) break;
		}
		const saved = await repo.findById(tenantId, bucketId);
		expect(saved?.payload).toMatchObject({
			failedEventCount: 2,
			replayedEventCount: 2,
			pendingEventCount: 0,
			bucketStatus: 'replayed',
		});
		expect(invoked).toHaveLength(3);
		expect(operations.size).toBe(2);
		expect(await dispatchDlqReplay(db, coordinator, worker, authorize, replay)).toBeNull();
		expect(await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30, 'unrelated')).toHaveLength(
			1,
		);
		if (!saved) throw new Error('Missing replayed bucket.');
		expect(
			(
				await changeDlqBucketTransaction(
					db,
					coordinator,
					operator,
					bucketId,
					'resolved',
					{
						action: 'resolve',
						version: saved.version,
					},
					authorize,
				)
			).result.status,
		).toBe('resolved');
		await expect(repo.deleteById(tenantId, bucketId)).rejects.toThrow(
			'DLQ bucket history is immutable',
		);
	});
});
