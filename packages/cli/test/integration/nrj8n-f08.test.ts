import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	captureReplayJobTransaction,
	createNrj8nQueryExecutor,
	dispatchReplayPreview,
	executeReplayPreview,
	Nrj8nMutationCoordinator,
	PostgresBatch2FeatureRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
	queueReplayPreviewTransaction,
	REPLAY_PREVIEW_ABI,
	replayDigest,
	type ReplayAuthorizer,
	type ReplayDebuggerPayload,
	type ReplayPayloadLoader,
	type ReplayPreviewRunner,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

describe('F08 actual deterministic preview reservation and attempt evidence', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('deduplicates capture, encrypts the plan, requires a real verified runner result and never claims workflow resolution', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const tenantId = randomUUID(),
			principal = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' };
		const prefix = Container.get(DatabaseConfig).tablePrefix,
			key = 'ab'.repeat(32);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const original = { user: { flag: false }, private: 'secret-value' };
		const authorize: ReplayAuthorizer = async (actor, ref) =>
			actor.tenantId === tenantId && ref.workflowId === 'workflow' && ref.executionId === 'failure';
		const input = {
			workflowId: 'workflow',
			executionId: 'failure',
			failureCode: 'timeout',
			originalPayloadRef: 'execution-ref',
			originalPayloadDigest: replayDigest(original),
			maxReplayAttempts: 2,
			sandboxMemoryLimitMb: 64,
			sandboxCpuTimeoutMs: 1000,
		};
		const captured = await Promise.all(
			Array.from(
				{ length: 3 },
				async () =>
					await captureReplayJobTransaction(coordinator, principal, 'one', input, authorize),
			),
		);
		expect(captured.filter((result) => !result.deduplicated)).toHaveLength(1);
		const id = captured[0].result.jobId;
		await expect(
			captureReplayJobTransaction(
				coordinator,
				principal,
				'one',
				{ ...input, failureCode: 'changed' },
				authorize,
			),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		await expect(
			captureReplayJobTransaction(
				coordinator,
				{ ...principal, tenantId: randomUUID() },
				'forbidden',
				input,
				authorize,
			),
		).rejects.toMatchObject({ code: 'REPLAY_SOURCE_FORBIDDEN' });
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
		const repo = new PostgresBatch2FeatureRepository<ReplayDebuggerPayload>(
			db,
			'nrj8n_core_f08_state_f08',
		);
		const operations = [{ op: 'set', path: ['user', 'flag'], value: 'private-patch-value' }];
		const preview = {
			version: 1,
			action: 'preview' as const,
			abi: REPLAY_PREVIEW_ABI,
			operations,
		};
		const queued = await queueReplayPreviewTransaction(
			db,
			coordinator,
			principal,
			id,
			'preview-one',
			preview,
			key,
			authorize,
		);
		expect(queued.result).toMatchObject({ state: 'preview_queued', replayAttempts: 0 });
		expect(JSON.stringify(await repo.findById(tenantId, id))).not.toContain(
			'private-patch-value',
		);
		expect(
			(
				await queueReplayPreviewTransaction(
					db,
					coordinator,
					principal,
					id,
					'preview-one',
					preview,
					key,
					authorize,
				)
			).deduplicated,
		).toBe(true);
		await expect(
			queueReplayPreviewTransaction(
				db,
				coordinator,
				principal,
				id,
				'new-concurrent',
				preview,
				key,
				authorize,
			),
		).rejects.toMatchObject({ code: 'REPLAY_STATE_CONFLICT' });
		const load: ReplayPayloadLoader = async (scope) => {
			expect(scope.ref).toBe(input.originalPayloadRef);
			expect(scope.digest).toBe(input.originalPayloadDigest);
			return original;
		};
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId,
			eventKey: 'other',
			topic: 'unrelated',
			payload: { ok: true },
		});
		expect(
			await dispatchReplayPreview(
				db,
				coordinator,
				{ ...worker, tenantId: randomUUID() },
				key,
				authorize,
				load,
			),
		).toBeNull();
		const noRunner = await dispatchReplayPreview(db, coordinator, worker, key, authorize, load);
		expect(noRunner?.result).toMatchObject({ state: 'preview_queued', replayAttempts: 0 });
		await sleep(5200);
		const realInterpreter: ReplayPreviewRunner = async (request) =>
			executeReplayPreview(request.input, request.operations);
		const verified = await dispatchReplayPreview(
			db,
			coordinator,
			worker,
			key,
			authorize,
			load,
			realInterpreter,
		);
		expect(verified?.result).toMatchObject({ state: 'previewed', replayAttempts: 1 });
		const stored = await repo.findById(tenantId, id);
		expect(stored?.payload.previewResult).toMatchObject({
			outputDigest: replayDigest({
				user: { flag: 'private-patch-value' },
				private: 'secret-value',
			}),
			stepCount: 1,
		});
		expect(JSON.stringify(stored)).not.toContain('private-patch-value');
		expect(stored?.status).not.toBe('resolved');
		if (!stored) throw new Error('Missing previewed job.');
		await queueReplayPreviewTransaction(
			db,
			coordinator,
			principal,
			id,
			'preview-two',
			{ ...preview, version: stored.version },
			key,
			authorize,
		);
		const fake: ReplayPreviewRunner = async () => ({
			abi: REPLAY_PREVIEW_ABI,
			outputDigest: 'a'.repeat(64),
			stepCount: 1,
			changedPaths: ['user/flag'],
		});
		const failed = await dispatchReplayPreview(
			db,
			coordinator,
			worker,
			key,
			authorize,
			load,
			fake,
		);
		expect(failed?.result).toMatchObject({ state: 'quarantined', replayAttempts: 2 });
		const final = await repo.findById(tenantId, id);
		if (!final) throw new Error('Missing failed job.');
		await expect(
			queueReplayPreviewTransaction(
				db,
				coordinator,
				principal,
				id,
				'preview-exhausted',
				{ ...preview, version: final.version },
				key,
				authorize,
			),
		).rejects.toMatchObject({ code: 'REPLAY_STATE_CONFLICT' });
		expect(await new PostgresUsageLedgerRepository(db).listByTenant(tenantId)).toHaveLength(5);
		expect(await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30, 'unrelated')).toHaveLength(
			1,
		);
		await expect(repo.deleteById(tenantId, id)).rejects.toThrow(
			'Replay job history is immutable',
		);
	});
});
