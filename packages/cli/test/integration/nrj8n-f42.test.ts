import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	LlmReplayService,
	type ReplayAuthority,
	type ReplayFrame,
} from 'n8n-core';
import { randomBytes, randomUUID } from 'node:crypto';

describe('F42 real PostgreSQL encrypted 50-frame replay and immutable fork', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('captures actual fixture journal, decrypts only authorized scopes, returns cached exact responses and rejects divergence', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, true);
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
		const key = { keyId: 'fixture-key', key: randomBytes(32) },
			secret = 'PRIVATE_PROMPT_AND_TOOL_RESPONSE';
		const trace: ReplayFrame[] = Array.from({ length: 50 }, (_, i) => ({
			stepIndex: i,
			nodeId: 'node-' + i,
			kind: i % 2 ? 'tool' : 'llm',
			providerId: i % 2 ? 'tool:fixture' : 'model:fixture',
			request: { prompt: secret, index: i },
			response: { text: secret, index: i },
		}));
		let allowed = true,
			keyAvailable = true,
			changed = false;
		const authority: ReplayAuthority = {
			authorize: async (pr, id) =>
				allowed && pr.tenantId === tenantId && pr.actorId === 'owner' && id === 'execution',
			readTrace: async (pr, id) => ({
				tenantId: pr.tenantId,
				executionId: id,
				workflowRevision: 'revision',
				journalDigest: 'a'.repeat(64),
				frames: changed
					? [...trace.slice(0, 49), { ...trace[49], response: { text: 'changed' } }]
					: trace,
			}),
			activeKey: async () => key,
			resolveKey: async (_pr, id) => (id === key.keyId && keyAvailable ? key : null),
		};
		const service = new LlmReplayService(db, coordinator, authority),
			input = { executionId: 'execution', replayFromStep: 0 };
		await expect(
			service.create(p, 'fake', { ...input, frames: trace, simulatedReplayMs: 1 }),
		).rejects.toThrow();
		await expect(service.create(other, 'foreign', input)).rejects.toMatchObject({
			code: 'REPLAY_ACCESS_DENIED',
		});
		const snap = (await service.create(p, 'capture', input)).result;
		expect(snap.frameCount).toBe(50);
		expect((await service.create(p, 'capture', input)).deduplicated).toBe(true);
		changed = true;
		await expect(service.create(p, 'capture', input)).rejects.toMatchObject({
			code: 'IDEMPOTENCY_PAYLOAD_CONFLICT',
		});
		changed = false;
		await expect(service.open(other, snap.id)).rejects.toMatchObject({ code: 'REPLAY_NOT_FOUND' });
		allowed = false;
		await expect(service.open(p, snap.id)).rejects.toMatchObject({ code: 'REPLAY_ACCESS_DENIED' });
		allowed = true;
		keyAvailable = false;
		await expect(service.open(p, snap.id)).rejects.toMatchObject({
			code: 'REPLAY_KEY_UNAVAILABLE',
		});
		keyAvailable = true;
		const timeline = await service.timeline(p, snap.id, 1);
		expect(timeline.frames).toHaveLength(50);
		expect(JSON.stringify(timeline)).not.toContain(secret);
		expect(timeline.patched).toBe(false);
		const measured = await service.verifyRecorded(p, snap.id, 1);
		expect(measured).toMatchObject({ cachedReads: 50, liveCalls: 0, complete: true });
		expect(measured.replayMs).toBeLessThan(200);
		const cursor = await service.open(p, snap.id);
		for (const f of trace) expect(cursor.consume(f)).toEqual(f.response);
		expect(cursor.metrics()).toMatchObject({
			cachedReads: 50,
			complete: true,
			nextStep: 50,
			rejectedInvocations: 0,
		});
		expect(() => cursor.consume(trace[0])).toThrow('live calls forbidden');
		const attempts = await Promise.allSettled(
			Array.from(
				{ length: 10 },
				async (_, i) =>
					await service.update(p, snap.id, 'fork-' + i, {
						version: 1,
						replayFromStep: 20,
						patchedNodeState: { private: secret, index: i },
					}),
			),
		);
		expect(attempts.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
		await expect(service.verifyRecorded(p, snap.id, 2)).rejects.toMatchObject({
			code: 'REPLAY_PATCH_REQUIRES_RUNNER',
		});
		expect((await service.timeline(p, snap.id, 2)).patched).toBe(true);
		const fork = await service.open(p, snap.id);
		expect(fork.initialPatch()).toMatchObject({ private: secret });
		expect(() => fork.consume({ ...trace[20], request: { prompt: 'changed' } })).toThrow(
			'live calls forbidden',
		);
		expect(fork.metrics()).toMatchObject({ cachedReads: 0, rejectedInvocations: 1 });
		for (const f of trace.slice(20)) expect(fork.consume(f)).toEqual(f.response);
		expect(fork.metrics()).toMatchObject({ cachedReads: 30, complete: true });
		const original = await service.open(p, snap.id, 1);
		expect(original.initialPatch()).toBeNull();
		expect(original.inspect(20)).toEqual(trace[20]);
		const frameTable = '"' + (prefix + 'nrj8n_cached_replay_frames_f42').replace(/"/g, '""') + '"',
			forkTable = '"' + (prefix + 'nrj8n_cached_replay_forks_f42').replace(/"/g, '""') + '"';
		const persisted = await db.query(
			`SELECT * FROM ${frameTable} WHERE tenant_id=$1 AND snapshot_id=$2`,
			[tenantId, snap.id],
		);
		expect(persisted.rowCount).toBe(50);
		const forkRows = await db.query(`SELECT * FROM ${forkTable} WHERE snapshot_id=$1`, [snap.id]);
		const outbox = await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30);
		expect(outbox).toHaveLength(1);
		for (const data of [persisted.rows, forkRows.rows, outbox]) {
			const serialized = JSON.stringify(data);
			expect(serialized).not.toContain(secret);
			expect(serialized).not.toContain(key.key.toString('hex'));
		}
		await expect(
			db.query(`DELETE FROM ${frameTable} WHERE snapshot_id=$1`, [snap.id]),
		).rejects.toThrow('Replay frame and fork history is immutable');
	}, 90_000);
});
