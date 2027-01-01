import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	applyDesktopDeltasTransaction,
	createNrj8nQueryExecutor,
	type DesktopDeltaBody,
	type DesktopSyncAuthorizer,
	type DesktopSyncPayload,
	desktopDeltaDigest,
	Nrj8nMutationCoordinator,
	PostgresBatch8FeatureRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
	readDesktopDocumentSnapshot,
	registerDesktopDeviceTransaction,
} from 'n8n-core';
import { createCipheriv, randomBytes, randomUUID } from 'node:crypto';

function encryptedDelta(
	deviceId: string,
	seq: number,
	baseRevision: number,
	documentId = 'workflow',
) {
	const iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', Buffer.alloc(32, 23), iv);
	const opId = randomUUID();
	cipher.setAAD(
		Buffer.from(JSON.stringify(['profile', deviceId, documentId, opId, seq, baseRevision, 'put'])),
	);
	const data = Buffer.concat([
		cipher.update(JSON.stringify({ name: 'private-workflow' }), 'utf8'),
		cipher.final(),
	]);
	const body: DesktopDeltaBody = {
		deviceId,
		seq,
		baseRevision,
		documentId,
		opId,
		kind: 'put',
		body: {
			alg: 'AES-256-GCM',
			iv: iv.toString('base64'),
			tag: cipher.getAuthTag().toString('base64'),
			ciphertext: data.toString('base64'),
		},
	};
	return { ...body, digest: desktopDeltaDigest(body) };
}

describe('F39 real PostgreSQL encrypted desktop operation store', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());

	it('deduplicates registration, serializes concurrent device revisions and preserves real conflict receipts', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const tenantId = randomUUID(),
			principal = { tenantId, actorId: 'desktop-owner' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const authorize: DesktopSyncAuthorizer = async (actor, device, _action, doc) =>
			Promise.resolve(
				actor.tenantId === tenantId &&
					actor.actorId === principal.actorId &&
					['desktop-a', 'desktop-b'].includes(device) &&
					(doc === undefined || doc === 'workflow'),
			);
		const aInput = {
			deviceId: 'desktop-a',
			osTarget: 'windows-11' as const,
			protocolVersion: 1 as const,
		};
		const created = await Promise.all(
			Array.from(
				{ length: 3 },
				async () =>
					await registerDesktopDeviceTransaction(
						coordinator,
						principal,
						'register-a',
						aInput,
						authorize,
					),
			),
		);
		expect(created.filter((result) => !result.deduplicated)).toHaveLength(1);
		const aId = created[0].result.deviceRowId;
		expect(new Set(created.map((result) => result.result.deviceRowId)).size).toBe(1);
		const b = await registerDesktopDeviceTransaction(
			coordinator,
			principal,
			'register-b',
			{ ...aInput, deviceId: 'desktop-b' },
			authorize,
		);
		const bId = b.result.deviceRowId;
		await expect(
			registerDesktopDeviceTransaction(
				coordinator,
				principal,
				'changed',
				{ ...aInput, osTarget: 'macos-14' },
				authorize,
			),
		).rejects.toMatchObject({ code: 'DESKTOP_DEVICE_CONFLICT' });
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
		const repo = new PostgresBatch8FeatureRepository<DesktopSyncPayload>(
			db,
			'nrj8n_desktop_sync_state_f39',
		);
		const da = encryptedDelta('desktop-a', 1, 0),
			dbb = encryptedDelta('desktop-b', 1, 0);
		const submit = async (id: string, key: string, delta: typeof da) =>
			applyDesktopDeltasTransaction(
				db,
				coordinator,
				principal,
				id,
				key,
				{ protocolVersion: 1, deltas: [delta] },
				authorize,
			);
		const [first, second] = await Promise.all([submit(aId, 'a1', da), submit(bId, 'b1', dbb)]);
		expect([first.result.receipts[0].status, second.result.receipts[0].status].sort()).toEqual([
			'accepted',
			'conflict',
		]);
		const winner =
			first.result.receipts[0].status === 'accepted'
				? { id: aId, delta: da }
				: { id: bId, delta: dbb };
		const loser = winner.id === aId ? { id: bId, delta: dbb } : { id: aId, delta: da };
		const snapshot = await readDesktopDocumentSnapshot(
			db,
			principal,
			winner.id,
			'workflow',
			authorize,
		);
		expect(snapshot).toMatchObject({ revision: 1, delta: winner.delta });
		expect(JSON.stringify(snapshot)).not.toContain('private-workflow');
		const rebased = encryptedDelta(loser.delta.deviceId, 2, 1);
		const resolved = await submit(loser.id, 'rebase', rebased);
		expect(resolved.result.receipts[0]).toMatchObject({ status: 'accepted', serverRevision: 2 });
		const exactReplay = await submit(loser.id, 'rebase', rebased);
		expect(exactReplay.deduplicated).toBe(true);
		const existingReceipt = await submit(winner.id, 'repeat-old', winner.delta);
		expect(existingReceipt.result.receipts[0]).toMatchObject({
			status: 'accepted',
			serverRevision: 1,
		});
		const changed = encryptedDelta(winner.delta.deviceId, 1, 0);
		await expect(submit(winner.id, 'tampered-old', changed)).rejects.toMatchObject({
			code: 'DESKTOP_DELTA_CONFLICT',
		});
		await expect(
			submit(winner.id, 'gap', encryptedDelta(winner.delta.deviceId, 3, 2)),
		).rejects.toMatchObject({ code: 'DESKTOP_SEQUENCE_GAP' });
		await expect(
			submit(winner.id, 'forbidden', encryptedDelta(winner.delta.deviceId, 2, 2, 'forbidden')),
		).rejects.toMatchObject({ code: 'DESKTOP_DOCUMENT_FORBIDDEN' });
		await expect(
			applyDesktopDeltasTransaction(
				db,
				coordinator,
				{ ...principal, actorId: 'other' },
				winner.id,
				'spoof',
				{ protocolVersion: 1, deltas: [winner.delta] },
				authorize,
			),
		).rejects.toMatchObject({ code: 'DESKTOP_DEVICE_NOT_FOUND' });
		await expect(
			readDesktopDocumentSnapshot(
				db,
				{ ...principal, tenantId: randomUUID() },
				winner.id,
				'workflow',
				authorize,
			),
		).rejects.toMatchObject({ code: 'DESKTOP_DOCUMENT_NOT_FOUND' });
		const latest = await readDesktopDocumentSnapshot(
			db,
			principal,
			loser.id,
			'workflow',
			authorize,
		);
		expect(latest).toMatchObject({ revision: 2, delta: rebased });
		expect((await repo.findById(tenantId, loser.id))?.payload).toMatchObject({
			lastSeq: 2,
			acceptedCount: 1,
			conflictCount: 1,
		});
		expect((await repo.findById(tenantId, winner.id))?.payload).toMatchObject({
			lastSeq: 1,
			acceptedCount: 1,
			conflictCount: 0,
		});
		expect(await new PostgresUsageLedgerRepository(db).listByTenant(tenantId)).toHaveLength(5);
		const outbox = await new PostgresNrj8nOutbox(db).claim(tenantId);
		expect(outbox).toHaveLength(3);
		expect(outbox.every((claim) => claim.topic === 'nrj8n.desktop.sync-store.updated')).toBe(
			true,
		);
		await expect(repo.deleteById(tenantId, winner.id)).rejects.toThrow(
			'Desktop device history cannot be deleted',
		);
	});
});
