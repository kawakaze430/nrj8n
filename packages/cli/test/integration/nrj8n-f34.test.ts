import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	OfflinePwaService,
	offlineMutationDigest,
	type OfflinePwaAuthority,
	type VerifiedOfflineDevice,
	type VerifiedPushConsent,
} from 'n8n-core';
import type { OfflineDraftMutation } from 'n8n-workflow';
import { randomUUID } from 'node:crypto';
describe('F34 real PostgreSQL device cursor, atomic draft replay and push acceptance', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('accepts exact contiguous mutations once, blocks stale conflicts and never claims device delivery', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			peer = { tenantId, actorId: 'peer' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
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
		const fixture = '"f34_draft_' + randomUUID().replaceAll('-', '') + '"',
			named = (t: string) => '"' + (prefix + t).replaceAll('"', '""') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(tenant_id TEXT NOT NULL,workspace_id TEXT NOT NULL,resource_ref TEXT NOT NULL,revision INTEGER NOT NULL,payload JSONB,PRIMARY KEY(tenant_id,workspace_id,resource_ref))`,
		);
		try {
			await db.query(`INSERT INTO ${fixture} VALUES($1,'workspace','draft',0,NULL)`, [tenantId]);
			let changed = false,
				foreign = false,
				applies = 0,
				unknown = false,
				lostAck = true,
				sendCalls = 0;
			const provider = new Map<
				string,
				{
					tenantId: string;
					actorId: string;
					deviceId: string;
					pushRef: string;
					operationId: string;
					consentDigest: string;
					state: 'accepted';
					providerReceiptRef: string;
				}
			>();
			const authority: OfflinePwaAuthority = {
				authorize: async (principal, w, d) =>
					await Promise.resolve(
						principal.tenantId === tenantId &&
							principal.actorId === 'owner' &&
							w === 'workspace' &&
							d === 'device-ref',
					),
				resolveDevice: async (principal, w, ref) =>
					await Promise.resolve<VerifiedOfflineDevice>({
						tenantId: foreign ? other.tenantId : principal.tenantId,
						actorId: principal.actorId,
						workspaceId: w,
						deviceRef: ref,
						deviceRevision: 'v1',
						offlineKeyRef: changed ? 'key-v2' : 'key-v1',
					}),
				applyDraft: async (tx, principal, d, m) => {
					applies++;
					if (m.resourceRef !== 'draft' || m.kind !== 'workflow-draft')
						throw Error('Native draft authorization denied');
					const r = await tx.query<{ revision: number }>(
						`UPDATE ${fixture} SET revision=revision+1,payload=$5::jsonb WHERE tenant_id=$1 AND workspace_id=$2 AND resource_ref=$3 AND revision=$4 RETURNING revision`,
						[
							principal.tenantId,
							d.workspaceId,
							m.resourceRef,
							m.expectedRevision,
							JSON.stringify(m.payload),
						],
					);
					if (r.rowCount !== 1) throw Error('Native draft revision conflict');
					return {
						tenantId: principal.tenantId,
						actorId: principal.actorId,
						workspaceId: d.workspaceId,
						deviceRef: d.deviceRef,
						mutationId: m.mutationId,
						resourceRef: m.resourceRef,
						newRevision: r.rows[0].revision,
					};
				},
				resolvePushConsent: async (principal, d, ref) =>
					await Promise.resolve<VerifiedPushConsent | null>(
						ref === 'push-ref'
							? {
									tenantId: d.tenantId,
									actorId: d.actorId,
									workspaceId: d.workspaceId,
									deviceRef: d.deviceRef,
									pushRef: ref,
									subscriptionRevision: 'push-v1',
									consentExpiresMs: 1900000000000,
								}
							: null,
					),
				authorizeWorker: async (principal, d) =>
					await Promise.resolve(
						principal.tenantId === d.tenantId && principal.actorId === 'worker',
					),
				authorizePushWorker: async (principal) =>
					await Promise.resolve(principal.tenantId === tenantId && principal.actorId === 'worker'),
				authorizeAlert: async (principal, d, event) =>
					await Promise.resolve(
						principal.actorId === 'worker' && d.tenantId === tenantId && event === 'event-1',
					),
				lookupPush: async (principal, c, b) => {
					const receipt = provider.get(b.operationId);
					return await Promise.resolve(
						unknown
							? { state: 'unknown' as const }
							: receipt
								? { state: 'found' as const, receipt }
								: { state: 'absent' as const },
					);
				},
				sendPushIdempotent: async (principal, c, b, payload) => {
					sendCalls++;
					expect(payload.kind).toBe('nrj8n-sync');
					expect(Object.keys(payload).sort()).toEqual(['kind', 'notificationId']);
					const receipt = {
						...b,
						state: 'accepted' as const,
						providerReceiptRef: 'accepted-by-fixture',
					};
					provider.set(b.operationId, receipt);
					if (lostAck) {
						lostAck = false;
						throw Error('Push acceptance acknowledgement lost');
					}
					return await Promise.resolve(receipt);
				},
			};
			const svc = new OfflinePwaService(db, coordinator, authority),
				input = { workspaceId: 'workspace', deviceRef: 'device-ref', storageEngine: 'indexeddb' };
			await expect(
				svc.create(p, 'fake', { ...input, lighthousePwaScore: 100, cursorSeq: 7 }),
			).rejects.toThrow();
			await expect(
				svc.create(p, 'url', { ...input, pushEndpointUrl: 'https://example.invalid' }),
			).rejects.toThrow();
			await expect(svc.create(other, 'cross', input)).rejects.toMatchObject({
				code: 'PWA_ACCESS_DENIED',
			});
			foreign = true;
			await expect(svc.create(p, 'foreign', input)).rejects.toMatchObject({
				code: 'PWA_DEVICE_SCOPE',
			});
			foreign = false;
			const id = (await svc.create(p, 'register', input)).result.id;
			expect((await svc.create(p, 'register', input)).deduplicated).toBe(true);
			expect(await svc.getById(p, id)).toMatchObject({
				cursorSeq: 0,
				version: 1,
				pushEnabled: false,
			});
			await expect(svc.getById(other, id)).rejects.toMatchObject({ code: 'PWA_NOT_FOUND' });
			await expect(svc.getById(peer, id)).rejects.toMatchObject({ code: 'PWA_NOT_FOUND' });
			expect(await svc.queueAlert(worker, id, 'event-1')).toEqual({
				queued: false,
				mode: 'local-only',
			});
			const make = (
				sequence: number,
				expectedRevision: number,
				value: string,
				mutationId = randomUUID(),
			) => {
				const mutation: OfflineDraftMutation = {
					sequence,
					mutationId,
					kind: 'workflow-draft',
					resourceRef: 'draft',
					expectedRevision,
					payload: { value },
				};
				return { mutation, digest: offlineMutationDigest(mutation) };
			};
			const first = make(1, 0, 'first'),
				second = make(2, 1, 'second'),
				batch = { mutations: [first, second] };
			await expect(
				svc.submit(p, id, 'forged', { mutations: [{ ...first, digest: '0'.repeat(64) }] }),
			).rejects.toMatchObject({ code: 'PWA_MUTATION_DIGEST' });
			changed = true;
			await expect(svc.submit(p, id, 'changed', batch)).rejects.toMatchObject({
				code: 'PWA_DEVICE_CHANGED',
			});
			changed = false;
			const result = (await svc.submit(p, id, 'batch', batch)).result;
			expect(result).toMatchObject({ acceptedThrough: 2, serverCursor: 2 });
			expect(result.receipts).toHaveLength(2);
			expect(applies).toBe(2);
			expect((await svc.submit(p, id, 'batch', batch)).deduplicated).toBe(true);
			expect((await svc.submit(p, id, 'replay', batch)).result.receipts).toEqual(result.receipts);
			expect(applies).toBe(2);
			const altered = make(1, 0, 'altered', first.mutation.mutationId);
			await expect(svc.submit(p, id, 'altered', { mutations: [altered] })).rejects.toMatchObject({
				code: 'PWA_REPLAY_CONFLICT',
			});
			await expect(
				svc.submit(p, id, 'gap', { mutations: [make(4, 2, 'gap')] }),
			).rejects.toMatchObject({ code: 'PWA_CURSOR_GAP' });
			await expect(
				svc.submit(p, id, 'reused', {
					mutations: [make(3, 2, 'reuse', first.mutation.mutationId)],
				}),
			).rejects.toMatchObject({ code: 'PWA_MUTATION_REUSED' });
			await expect(
				svc.submit(p, id, 'atomic-conflict', {
					mutations: [make(3, 2, 'would apply'), make(4, 99, 'conflict')],
				}),
			).rejects.toThrow('revision conflict');
			expect(await svc.getById(p, id)).toMatchObject({ cursorSeq: 2, version: 3 });
			expect(
				(
					await db.query<{ revision: number }>(
						`SELECT revision FROM ${fixture} WHERE tenant_id=$1`,
						[tenantId],
					)
				).rows[0].revision,
			).toBe(2);
			await svc.submit(p, id, 'third', { mutations: [make(3, 2, 'third')] });
			expect(await svc.getById(p, id)).toMatchObject({ cursorSeq: 3, version: 4 });
			await expect(
				db.query(
					`UPDATE ${named('nrj8n_mobile_sync_cursors_f34')} SET cursor_seq=99,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[tenantId, id],
				),
			).rejects.toThrow();
			await expect(
				db.query(
					`DELETE FROM ${named('nrj8n_f34_mutation_receipts')} WHERE tenant_id=$1 AND device_id=$2`,
					[tenantId, id],
				),
			).rejects.toThrow();
			await expect(
				svc.update(p, id, 'raw-push', { version: 4, pushEndpointUrl: 'https://example.invalid' }),
			).rejects.toThrow();
			await svc.update(p, id, 'consent', { version: 4, pushRef: 'push-ref' });
			expect(await svc.getById(p, id)).toMatchObject({ pushEnabled: true });
			await expect(svc.queueAlert(p, id, 'event-1')).rejects.toMatchObject({
				code: 'PWA_ALERT_DENIED',
			});
			await svc.queueAlert(worker, id, 'event-1');
			await expect(svc.dispatchPush(p)).rejects.toMatchObject({ code: 'PWA_PUSH_WORKER_DENIED' });
			const ready = async () =>
				await db.query(
					`UPDATE ${named('nrj8n_mutation_outbox')} SET available_at=clock_timestamp() WHERE tenant_id=$1 AND topic='nrj8n.f34.push' AND delivered_at IS NULL`,
					[tenantId],
				);
			unknown = true;
			await expect(svc.dispatchPush(worker)).rejects.toMatchObject({ code: 'PWA_PUSH_UNKNOWN' });
			unknown = false;
			expect(sendCalls).toBe(0);
			await ready();
			await expect(svc.dispatchPush(worker)).rejects.toThrow('acknowledgement lost');
			expect(sendCalls).toBe(1);
			await ready();
			const accepted = await svc.dispatchPush(worker);
			if (!accepted || !('result' in accepted)) throw Error('Expected native push acceptance.');
			expect(accepted.result).toMatchObject({ state: 'accepted', deviceDeliveryVerified: false });
			expect(sendCalls).toBe(1);
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	});
});
