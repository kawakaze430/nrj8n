import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, randomUUID } from 'node:crypto';
import { encodeStorageManifest } from 'n8n-core';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-storage-partition'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
});
const hash = (v: Buffer | string) => createHash('sha256').update(v).digest('hex');
describe('F17 native storage mounted API', () => {
	it('authorizes physical writes, signs provider operations, verifies remote bytes, restores exact missing ciphertext and rejects IDOR', async () => {
		const owner = await createOwner(),
			other = await createMember(),
			project = await createTeamProject(undefined, owner);
		const path = '/api/v2/nrj8n/postgres-object-store-partitioning-backup/' + project.id;
		const actor = server.authAgentFor(owner, { noRest: true }),
			stranger = server.authAgentFor(other, { noRest: true });
		const create = async (key: string, dataset: unknown) =>
			await actor.post(path).set('Idempotency-Key', key).send({ schemaVersion: 1, dataset });
		const cfg = {
			workspaceId: project.id,
			datasetRef: 'workflow-data',
			backupProfileRef: 'archive',
		};
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await actor.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await create('sqlite', cfg)).status).toBe(503);
			return;
		}
		vi.stubEnv('NRJ8N_F17_SECRET_ACCESS', 'TESTACCESSKEY123');
		vi.stubEnv('NRJ8N_F17_SECRET_SECRET', 'fixture-secret');
		vi.stubEnv(
			'NRJ8N_F17_STORAGE_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				bindings: [
					{
						tenantId: project.id,
						workerActorId: owner.id,
						datasets: [
							{
								datasetRef: 'workflow-data',
								keyRefs: ['key-v1'],
								profiles: ['archive'],
								grants: [
									{
										actorId: owner.id,
										actions: ['create', 'read', 'write', 'policy', 'backup', 'restore'],
									},
								],
							},
						],
						profiles: [
							{
								profileRef: 'archive',
								provider: {
									kind: 's3',
									bucket: 'fixture-bucket',
									region: 'us-east-1',
									accessKeyEnv: 'NRJ8N_F17_SECRET_ACCESS',
									secretKeyEnv: 'NRJ8N_F17_SECRET_SECRET',
								},
							},
						],
					},
				],
			}),
		);
		const store = new Map<string, Buffer>();
		let writes = 0,
			corrupt = false;
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (source, init) => {
			const url = new URL(String(source)),
				headers = new Headers(init?.headers);
			expect(url.hostname).toBe('fixture-bucket.s3.us-east-1.amazonaws.com');
			expect(url.pathname).toContain('/nrj8n-f17/' + hash(JSON.stringify(project.id)) + '/');
			expect(init?.redirect).toBe('error');
			expect(headers.get('authorization')).toContain('AWS4-HMAC-SHA256');
			if (init?.method === 'PUT') {
				expect(headers.get('if-none-match')).toBe('*');
				const bytes = Buffer.from(init.body as Uint8Array);
				expect(headers.get('x-amz-content-sha256')).toBe(hash(bytes));
				writes++;
				if (store.has(url.pathname)) return new Response(null, { status: 412 });
				store.set(url.pathname, bytes);
				return new Response(null, { status: 200 });
			}
			const bytes = store.get(url.pathname);
			return bytes
				? new Response(new Uint8Array(corrupt ? Buffer.from('corrupt') : bytes))
				: new Response(null, { status: 404 });
		});
		expect((await create('wrong-profile', { ...cfg, backupProfileRef: 'other' })).status).toBe(403);
		const result = await create('dataset', cfg);
		expect(result.status).toBe(201);
		const id = String(result.body.data.id);
		expect((await create('dataset', cfg)).body.data.id).toBe(id);
		expect((await stranger.get(path + '/' + id)).status).toBe(403);
		expect(
			(await actor.post(path + '/worker/provision').send({ schemaVersion: 1, month: '2027-01-01' }))
				.status,
		).toBe(200);
		const record = {
			id: randomUUID(),
			occurredAt: '2027-01-02T03:04:05.000Z',
			keyRef: 'key-v1',
			ciphertext: Buffer.from('ciphertext').toString('base64url'),
		};
		const append = async (key: string, row: unknown) =>
			await actor
				.post(path + '/' + id + '/records')
				.set('Idempotency-Key', key)
				.send({ schemaVersion: 1, record: row });
		expect((await append('bad-key', { ...record, keyRef: 'other' })).status).toBe(403);
		expect((await append('record', record)).status).toBe(201);
		expect((await append('record', record)).status).toBe(200);
		expect(
			(await actor.get(path + '/' + id + '/records/2027-01-01/' + record.id)).body.data.ciphertext,
		).toBe(record.ciphertext);
		const range = {
			month: '2027-01-01',
			since: '2027-01-01T00:00:00.000Z',
			before: '2027-02-01T00:00:00.000Z',
		};
		const backup = await actor
			.post(path + '/' + id + '/backups')
			.set('Idempotency-Key', 'backup')
			.send({ schemaVersion: 1, range });
		expect(backup.status).toBe(201);
		const bid = String(backup.body.data.id),
			digest = String(backup.body.data.digest);
		expect((await actor.get(path + '/backups/' + bid + '/status')).body.data.state).toBe(
			'local_verified',
		);
		expect(
			(await actor.post(path + '/worker/dispatch').send({ schemaVersion: 1 })).body.data.delivery
				.result.state,
		).toBe('remote_verified');
		expect(writes).toBe(1);
		const restore = async (key: string, source: string, backupId = bid, expectedDigest = digest) =>
			await actor
				.post(path + '/backups/' + backupId + '/restore')
				.set('Idempotency-Key', key)
				.send({ schemaVersion: 1, source, expectedDigest });
		corrupt = true;
		expect((await restore('corrupt', 'remote')).status).toBe(503);
		corrupt = false;
		expect((await restore('remote', 'remote')).body.data).toMatchObject({
			restored: 0,
			existing: 1,
		});
		// A previously saved manifest can restore a missing physical row without disabling immutable guards.
		const missing = {
			...record,
			id: randomUUID(),
			ciphertext: Buffer.from('recovered ciphertext').toString('base64url'),
		};
		const manifest = encodeStorageManifest({
			version: 1,
			tenantId: project.id,
			datasetId: id,
			...range,
			records: [{ ...missing, digest: hash(Buffer.from(missing.ciphertext, 'base64url')) }],
		});
		const db = Container.get(DataSource),
			prefix = Container.get(DatabaseConfig).tablePrefix,
			table = '"' + (prefix + 'nrj8n_f17_backups').replace(/"/g, '""') + '"',
			saved = randomUUID(),
			md = hash(manifest);
		await db.query(
			'INSERT INTO ' +
				table +
				"(tenant_id,id,dataset_id,month,since_at,before_at,manifest,manifest_digest,row_count,object_key,state) VALUES($1,$2,$3,$4::date,$5::timestamptz,$6::timestamptz,$7,$8,1,$9,'local_verified')",
			[
				project.id,
				saved,
				id,
				range.month,
				range.since,
				range.before,
				manifest,
				md,
				'nrj8n-f17/' + hash(JSON.stringify(project.id)) + '/' + id + '/' + saved,
			],
		);
		expect((await restore('recover', 'local', saved, md)).body.data).toMatchObject({
			restored: 1,
			existing: 0,
		});
		expect(
			(await actor.get(path + '/' + id + '/records/2027-01-01/' + missing.id)).body.data.ciphertext,
		).toBe(missing.ciphertext);
		expect((await restore('recover', 'local', saved, md)).body.data.deduplicated).toBe(true);
	}, 90000);
});
