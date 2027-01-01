import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	SemanticDedupService,
	type SemanticDedupAuthority,
	type VerifiedDedupDelivery,
} from 'n8n-core';
import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

describe('F63 actual PostgreSQL scoped TTL admission and durable metrics', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('admits a single concurrent semantic identity, rejects exact-key conflicts, counts trusted observations and re-admits only after real TTL', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId, actorId: 'worker-two' };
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
		const key = { keyId: 'key-fixture', key: randomBytes(32) };
		let changedKey = false;
		const deliveries = new Map<string, VerifiedDedupDelivery>();
		const authority: SemanticDedupAuthority = {
			authorize: async (p, trigger, action) =>
				p.tenantId === tenantId &&
				['semantic', 'exact'].includes(trigger) &&
				(action === 'admit' ? p.actorId !== 'owner' : p.actorId === 'owner'),
			readDelivery: async (p, trigger, observationId) =>
				p.tenantId === tenantId ? (deliveries.get(trigger + ':' + observationId) ?? null) : null,
			activeFingerprintKey: async () => key,
			resolveFingerprintKey: async (_p, _trigger, keyId) =>
				keyId === key.keyId ? (changedKey ? { ...key, key: Buffer.alloc(32, 42) } : key) : null,
		};
		const service = new SemanticDedupService(db, coordinator, authority),
			semanticInput = {
				triggerId: 'semantic',
				mode: 'semantic_hash',
				windowMinutes: 1,
				volatilePaths: ['/metadata/nonce'],
			};
		await expect(
			service.create(owner, 'fake', { ...semanticInput, totalDeliveriesObserved: 4 }),
		).rejects.toThrow();
		await service.create(owner, 'create-semantic', semanticInput);
		await service.create(owner, 'create-exact', {
			triggerId: 'exact',
			mode: 'exact_key',
			windowMinutes: 1,
			volatilePaths: [],
		});
		for (let i = 0; i < 25; i++) {
			const observationId = 'obs-' + i;
			deliveries.set('semantic:' + observationId, {
				tenantId,
				triggerId: 'semantic',
				observationId,
				payloadRef: 'payload-' + i,
				payload: {
					orderId: 'same-order',
					private: 'DO_NOT_PERSIST_PAYLOAD',
					metadata: { nonce: 'random-' + i },
				},
			});
		}
		await expect(
			service.admit(
				{ ...worker, tenantId: randomUUID() },
				{ triggerId: 'semantic', observationId: 'obs-0' },
			),
		).rejects.toMatchObject({ code: 'DEDUP_ACCESS_DENIED' });
		const attempts = await Promise.all(
			Array.from(
				{ length: 25 },
				async (_, i) =>
					await service.admit(i % 2 ? worker : other, {
						triggerId: 'semantic',
						observationId: 'obs-' + i,
					}),
			),
		);
		expect(attempts.filter((x) => x.result.decision === 'accepted')).toHaveLength(1);
		expect(attempts.filter((x) => x.result.decision === 'duplicate')).toHaveLength(24);
		expect(new Set(attempts.map((x) => x.result.admissionId)).size).toBe(1);
		const admitted = attempts[0].result.admissionId;
		expect(await service.getById(owner, 'semantic')).toMatchObject({
			totalObserved: '25',
			accepted: '1',
			duplicates: '24',
			conflicts: '0',
			blocked: '0',
			hitRateBasisPoints: 9600,
		});
		const repeat = await service.admit(worker, { triggerId: 'semantic', observationId: 'obs-0' });
		expect(repeat.result.admissionId).toBe(admitted);
		expect(await service.getById(owner, 'semantic')).toMatchObject({ totalObserved: '25' });
		const previous = deliveries.get('semantic:obs-0');
		if (!previous) throw new Error('Missing delivery fixture');
		deliveries.set('semantic:obs-0', { ...previous, payload: { orderId: 'changed' } });
		await expect(
			service.admit(worker, { triggerId: 'semantic', observationId: 'obs-0' }),
		).rejects.toThrow();
		deliveries.set('semantic:obs-0', previous);
		const exactEvent = (observationId: string, status: string) => ({
			tenantId,
			triggerId: 'exact',
			observationId,
			payloadRef: 'exact-' + observationId,
			payload: { orderId: '1', status },
			exactKey: 'idempotency-fixture',
		});
		deliveries.set('exact:first', exactEvent('first', 'paid'));
		deliveries.set('exact:duplicate', exactEvent('duplicate', 'paid'));
		deliveries.set('exact:conflict', exactEvent('conflict', 'failed'));
		expect(
			(await service.admit(worker, { triggerId: 'exact', observationId: 'first' })).result.decision,
		).toBe('accepted');
		expect(
			(await service.admit(worker, { triggerId: 'exact', observationId: 'duplicate' })).result
				.decision,
		).toBe('duplicate');
		expect(
			(await service.admit(worker, { triggerId: 'exact', observationId: 'conflict' })).result
				.decision,
		).toBe('conflict');
		expect(await service.getById(owner, 'exact')).toMatchObject({
			totalObserved: '3',
			accepted: '1',
			duplicates: '1',
			conflicts: '1',
			hitRateBasisPoints: 3333,
		});
		const keysTable = '"' + (prefix + 'nrj8n_dedup_identities_f63').replace(/"/g, '""') + '"';
		const expiry = (
			await db.query<{ expires_at: Date }>(
				`SELECT expires_at FROM ${keysTable} WHERE tenant_id=$1 AND trigger_id='semantic'`,
				[tenantId],
			)
		).rows[0]?.expires_at;
		expect(expiry).toBeTruthy();
		await service.update(owner, 'semantic', 'window', {
			action: 'window',
			version: 1,
			windowMinutes: 2,
		});
		expect(
			(
				await db.query<{ expires_at: Date }>(
					`SELECT expires_at FROM ${keysTable} WHERE tenant_id=$1 AND trigger_id='semantic'`,
					[tenantId],
				)
			).rows[0]?.expires_at,
		).toEqual(expiry);
		await expect(
			db.query(`DELETE FROM ${keysTable} WHERE tenant_id=$1 AND trigger_id='semantic'`, [tenantId]),
		).rejects.toThrow('Active dedup window cannot be shortened or removed');
		await service.update(owner, 'semantic', 'pause', { action: 'pause', version: 2 });
		deliveries.set('semantic:paused', {
			...previous,
			observationId: 'paused',
			payloadRef: 'paused',
		});
		expect(
			(await service.admit(worker, { triggerId: 'semantic', observationId: 'paused' })).result
				.decision,
		).toBe('blocked');
		await service.update(owner, 'semantic', 'resume', { action: 'resume', version: 3 });
		changedKey = true;
		deliveries.set('semantic:key-mismatch', {
			...previous,
			observationId: 'key-mismatch',
			payloadRef: 'key-mismatch',
		});
		await expect(
			service.admit(worker, { triggerId: 'semantic', observationId: 'key-mismatch' }),
		).rejects.toMatchObject({ code: 'DEDUP_KEY_UNAVAILABLE' });
		changedKey = false;
		// Real minimum configured minute; never manipulate the production clock
		// or rewrite an active identity to manufacture expiration.
		await sleep(61000);
		expect((await service.purgeExpired(owner, 'semantic', 'purge')).result.purged).toBe(1);
		deliveries.set('semantic:later', { ...previous, observationId: 'later', payloadRef: 'later' });
		const later = await service.admit(worker, { triggerId: 'semantic', observationId: 'later' });
		expect(later.result.decision).toBe('accepted');
		expect(later.result.admissionId).not.toBe(admitted);
		expect(await service.getById(owner, 'semantic')).toMatchObject({
			totalObserved: '27',
			accepted: '2',
			duplicates: '24',
			conflicts: '0',
			blocked: '1',
		});
		const outbox = await new PostgresNrj8nOutbox(db).claim(
			tenantId,
			10,
			30,
			'nrj8n.trigger.admitted',
		);
		expect(outbox).toHaveLength(3);
		expect(JSON.stringify(outbox)).not.toContain('DO_NOT_PERSIST_PAYLOAD');
		const observedTable = '"' + (prefix + 'nrj8n_dedup_observations_f63').replace(/"/g, '""') + '"';
		const rows = await db.query(`SELECT * FROM ${observedTable} WHERE tenant_id=$1`, [tenantId]);
		expect(rows.rowCount).toBe(30);
		expect(JSON.stringify(rows.rows)).not.toContain('DO_NOT_PERSIST_PAYLOAD');
		await expect(
			db.query(`DELETE FROM ${observedTable} WHERE tenant_id=$1`, [tenantId]),
		).rejects.toThrow('Dedup observation history is immutable');
	}, 130_000);
});
