import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	SovereignBundleService,
	signSovereignManifest,
	signSovereignReconcile,
	type SovereignBundleAuthority,
	type ReconcileReceipt,
	type VerifiedSovereignTarget,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { makeSovereignFixture } from '../fixtures/nrj8n-f31-bundle-fixture';
describe('F31 real PostgreSQL signed offline package and GitOps evidence', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('verifies all OCI bytes before authorized idempotent native reconciliation and retains offline evidence', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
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
		const fixture = '"f31_reconcile_' + randomUUID().replaceAll('-', '') + '"',
			named = (n: string) => '"' + (prefix + n).replaceAll('"', '""') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(tenant_id TEXT PRIMARY KEY,revision TEXT,operation_id CHAR(64) UNIQUE,receipt JSONB,signature CHAR(128))`,
		);
		try {
			await db.query(`INSERT INTO ${fixture}(tenant_id) VALUES($1)`, [tenantId]);
			const f = makeSovereignFixture(tenantId, 'workspace'),
				manifest = f.refresh(),
				bundleKeys = generateKeyPairSync('ed25519'),
				reconcileKeys = generateKeyPairSync('ed25519'),
				signature = signSovereignManifest(manifest, bundleKeys.privateKey);
			let forged = false,
				targetChanged = false,
				unknown = false,
				lostAck = true,
				invalidReceipt = false,
				submits = 0;
			const authority: SovereignBundleAuthority = {
				authorize: async (p, w, b, t, a) =>
					await Promise.resolve(
						p.tenantId === tenantId &&
							w === 'workspace' &&
							b === 'bundle' &&
							t === 'target' &&
							(p.actorId === 'owner' ||
								(p.actorId === 'worker' && (a === 'verify' || a === 'reconcile'))),
					),
				authorizeWorker: async (p) =>
					await Promise.resolve(p.tenantId === tenantId && p.actorId === 'worker'),
				readManifest: async () =>
					await Promise.resolve({
						manifest,
						signature: forged ? '0'.repeat(128) : signature,
						keyId: 'bundle-key',
					}),
				resolveTarget: async (p, w, ref) =>
					await Promise.resolve<VerifiedSovereignTarget>({
						tenantId: p.tenantId,
						workspaceId: w,
						targetRef: ref,
						clusterRef: 'isolated-cluster',
						namespace: manifest.namespace,
						registry: manifest.registry,
						scopeRevision: targetChanged ? 'revision-2' : 'revision-1',
						localRegistryOnly: true,
					}),
				resolveSigner: async (p, id, purpose) =>
					await Promise.resolve(
						p.tenantId === tenantId
							? purpose === 'bundle' && id === 'bundle-key'
								? bundleKeys.publicKey
								: purpose === 'reconcile' && id === 'reconcile-key'
									? reconcileKeys.publicKey
									: null
							: null,
					),
				reader: async () => await Promise.resolve(f.reader),
				observeCurrentRevision: async (p) =>
					(
						await db.query<{ revision: string | null }>(
							`SELECT revision FROM ${fixture} WHERE tenant_id=$1`,
							[p.tenantId],
						)
					).rows[0].revision,
				lookup: async (p, t, b) => {
					if (unknown) return { state: 'unknown' };
					const row = (
						await db.query<{ receipt: ReconcileReceipt; signature: string }>(
							`SELECT receipt,signature FROM ${fixture} WHERE tenant_id=$1 AND operation_id=$2`,
							[p.tenantId, b.operationId],
						)
					).rows[0];
					if (!row) return { state: 'absent' };
					return {
						state: 'found',
						receipt: invalidReceipt ? { ...row.receipt, bootSeconds: 1 } : row.receipt,
						signature: row.signature,
					};
				},
				submitIdempotent: async (p, t, b, ref, m) => {
					submits++;
					const receipt: ReconcileReceipt = {
						...b,
						keyId: 'reconcile-key',
						observedImageDigests: m.images.map((x) => x.digest).sort(),
						localRegistryOnly: true,
						networkPolicyEnforced: true,
						ready: true,
						bootSeconds: 21.3,
					};
					const proof = signSovereignReconcile(receipt, reconcileKeys.privateKey);
					const changed = await db.query(
						`UPDATE ${fixture} SET revision=$3,operation_id=$4,receipt=$5::jsonb,signature=$6 WHERE tenant_id=$1 AND revision IS NOT DISTINCT FROM $2 RETURNING revision`,
						[
							p.tenantId,
							b.expectedRevision,
							b.gitRevision,
							b.operationId,
							JSON.stringify(receipt),
							proof,
						],
					);
					if (changed.rowCount !== 1) throw Error('Fixture native GitOps revision CAS failed.');
					if (lostAck) {
						lostAck = false;
						throw Error('Native acknowledgement lost');
					}
					return { receipt, signature: proof };
				},
			};
			const svc = new SovereignBundleService(db, coordinator, authority),
				input = { workspaceId: 'workspace', bundleRef: 'bundle', targetRef: 'target' };
			await expect(
				svc.create(owner, 'fake', { ...input, simulatedClusterBootSeconds: 1 }),
			).rejects.toThrow();
			await expect(svc.create(other, 'cross', input)).rejects.toMatchObject({
				code: 'SOVEREIGN_ACCESS_DENIED',
			});
			forged = true;
			await expect(svc.create(owner, 'forged', input)).rejects.toThrow('signature invalid');
			forged = false;
			const id = (await svc.create(owner, 'create', input)).result.id;
			expect((await svc.create(owner, 'create', input)).deduplicated).toBe(true);
			expect(await svc.getById(owner, id)).toMatchObject({
				state: 'queued',
				version: 1,
				bootSeconds: null,
			});
			await expect(svc.getById(other, id)).rejects.toMatchObject({ code: 'SOVEREIGN_NOT_FOUND' });
			await expect(svc.getById(peer, id)).rejects.toMatchObject({
				code: 'SOVEREIGN_ACCESS_DENIED',
			});
			await expect(
				svc.update(owner, id, 'early', { version: 1, action: 'reconcile' }),
			).rejects.toMatchObject({ code: 'SOVEREIGN_NOT_VERIFIED' });
			await expect(svc.verifyNext(owner)).rejects.toMatchObject({
				code: 'SOVEREIGN_WORKER_DENIED',
			});
			const ready = async (topic: string) =>
				await db.query(
					`UPDATE ${named('nrj8n_mutation_outbox')} SET available_at=clock_timestamp() WHERE tenant_id=$1 AND topic=$2 AND delivered_at IS NULL`,
					[tenantId, topic],
				);
			const original = f.files.get('LICENSES.txt')!;
			f.files.set('LICENSES.txt', Buffer.from('tampered'));
			await expect(svc.verifyNext(worker)).rejects.toThrow('digest');
			expect(await svc.getById(owner, id)).toMatchObject({ state: 'queued', proof: null });
			f.files.set('LICENSES.txt', original);
			await ready('nrj8n.f31.verify');
			targetChanged = true;
			await expect(svc.verifyNext(worker)).rejects.toMatchObject({
				code: 'SOVEREIGN_TARGET_CHANGED',
			});
			targetChanged = false;
			await ready('nrj8n.f31.verify');
			await svc.verifyNext(worker);
			expect(await svc.getById(owner, id)).toMatchObject({
				state: 'verified',
				version: 2,
				proof: { files: manifest.files.length, imageCount: 2 },
				bootSeconds: null,
			});
			await expect(
				db.query(
					`UPDATE ${named('nrj8n_deployment_release_meta_f31')} SET state='reconciled',version=4 WHERE tenant_id=$1 AND id=$2`,
					[tenantId, id],
				),
			).rejects.toThrow();
			await svc.update(owner, id, 'apply', { version: 2, action: 'reconcile' });
			expect(
				(await svc.update(owner, id, 'apply', { version: 2, action: 'reconcile' })).deduplicated,
			).toBe(true);
			unknown = true;
			await expect(svc.reconcileNext(worker)).rejects.toMatchObject({
				code: 'SOVEREIGN_RECONCILER_UNKNOWN',
			});
			unknown = false;
			expect(submits).toBe(0);
			expect(await svc.getById(owner, id)).toMatchObject({
				state: 'reconcile_pending',
				bootSeconds: null,
			});
			await ready('nrj8n.f31.reconcile');
			await expect(svc.reconcileNext(worker)).rejects.toThrow('acknowledgement lost');
			expect(submits).toBe(1);
			await ready('nrj8n.f31.reconcile');
			invalidReceipt = true;
			await expect(svc.reconcileNext(worker)).rejects.toThrow('signature invalid');
			invalidReceipt = false;
			expect(await svc.getById(owner, id)).toMatchObject({ state: 'reconcile_pending' });
			expect(submits).toBe(1);
			await ready('nrj8n.f31.reconcile');
			await svc.reconcileNext(worker);
			expect(await svc.getById(owner, id)).toMatchObject({
				state: 'reconciled',
				version: 4,
				bootSeconds: 21.3,
			});
			expect(submits).toBe(1);
			expect(await svc.reconcileNext(worker)).toBeNull();
			await expect(
				db.query(
					`DELETE FROM ${named('nrj8n_deployment_release_meta_f31')} WHERE tenant_id=$1 AND id=$2`,
					[tenantId, id],
				),
			).rejects.toThrow();
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	});
});
