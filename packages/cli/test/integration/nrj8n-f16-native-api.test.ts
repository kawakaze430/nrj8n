import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash } from 'node:crypto';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-frozen-sdk'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
describe('F16 native frozen registry', () => {
	test('authenticates, publishes transactionally, binds artifact bytes, enforces forward transitions and denies IDOR', async () => {
		const owner = await createOwner(),
			other = await createMember(),
			project = await createTeamProject(undefined, owner);
		const path = '/api/v2/nrj8n/frozen-v1-0-openapi-grpc-typed-client-sdks/' + project.id;
		const actor = server.authAgentFor(owner, { noRest: true }),
			stranger = server.authAgentFor(other, { noRest: true });
		const specDocument = {
			openapi: '3.1.0',
			info: { title: 'Fixture', version: '1.0.0' },
			paths: {
				'/runs': { get: { operationId: 'listRuns', responses: { '200': { description: 'OK' } } } },
			},
		};
		const input = {
			contractName: 'runs',
			protocol: 'openapi3.1',
			semver: '1.0.0',
			targetLanguages: ['typescript'],
			specDocument,
		};
		const publish = async (key: string, contract: unknown = input) =>
			await actor.post(path).set('Idempotency-Key', key).send({ schemaVersion: 1, contract });
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await actor.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await publish('sqlite')).status).toBe(503);
			return;
		}
		expect(
			(await publish('invalid', { ...input, specDocument: { openapi: '3.0.0' } })).status,
		).toBe(400);
		const results = await Promise.all([publish('same'), publish('same')]);
		expect(results.map((r) => r.status).sort()).toEqual([200, 201]);
		const record = results[0].body.data.record,
			id = String(record.id);
		expect(results[1].body.data.record.id).toBe(id);
		expect(record.payload).toMatchObject({
			specDocument,
			frozen: true,
			degradedFallbackUsed: true,
		});
		expect((await publish('same', { ...input, contractName: 'different' })).status).toBe(409);
		expect((await publish('new-key')).status).toBe(409);
		expect((await stranger.get(path + '/' + id)).status).toBe(403);
		expect((await stranger.get(path + '/' + id + '/artifact')).status).toBe(403);
		const downloaded = await actor.get(path + '/' + id + '/artifact');
		expect(downloaded.status).toBe(200);
		const bytes = Buffer.isBuffer(downloaded.body) ? downloaded.body : Buffer.from(downloaded.text);
		expect(JSON.parse(bytes.toString())).toEqual(specDocument);
		expect(downloaded.headers['x-artifact-sha256']).toBe(
			createHash('sha256').update(bytes).digest('hex'),
		);
		const generated = await actor.get(path + '/' + id + '/artifact?format=typescript');
		expect(generated.status).toBe(200);
		const sdk = Buffer.isBuffer(generated.body) ? generated.body.toString() : generated.text;
		expect(sdk).toContain('export class FrozenClient');
		expect(sdk).toContain('listRuns');
		const change = async (key: string, version: number, status: string) =>
			await actor
				.patch(path + '/' + id)
				.set('Idempotency-Key', key)
				.send({
					schemaVersion: 1,
					change: { version, status, deprecationNotice: 'Use the next version' },
				});
		expect((await change('reactivate', 1, 'frozen')).status).toBe(400);
		const retired = await change('retire', 1, 'deprecated');
		expect(retired.status).toBe(200);
		expect(retired.body.data.record).toMatchObject({ version: 2, status: 'deprecated' });
		expect((await change('stale', 1, 'superseded')).status).toBe(409);
		expect((await change('supersede', 2, 'superseded')).body.data.record.status).toBe('superseded');
		expect((await change('reverse', 3, 'deprecated')).status).toBe(409);
		expect((await actor.get(path)).body.data.items).toEqual([
			expect.objectContaining({ id, status: 'superseded' }),
		]);
		const db = Container.get(DataSource),
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const table = (name: string) => '"' + (prefix + name).replace(/"/g, '""') + '"';
		const outbox = table('nrj8n_mutation_outbox'),
			ledger = table('nrj8n_usage_audit_ledger');
		expect(
			await db.query(
				'SELECT count(*)::int AS count FROM ' + outbox + ' WHERE tenant_id=$1 AND topic=$2',
				[project.id, 'com.kestrel.r03.frozen_v1_0_openapi_grpc_typed_client_sdks.v1'],
			),
		).toEqual([{ count: 3 }]);
		expect(
			await db.query(
				'SELECT count(*)::int AS count FROM ' + ledger + ' WHERE tenant_id=$1 AND feature_id=$2',
				[project.id, 'R03-F16'],
			),
		).toEqual([{ count: 3 }]);
		// A real database constraint failure rolls back state, audit and idempotency together.
		await db.query(
			'ALTER TABLE ' +
				outbox +
				" ADD CONSTRAINT f16_fixture_reject CHECK (payload_json->>'contractName' IS DISTINCT FROM 'rollback-fixture')",
		);
		try {
			expect(
				(await publish('rollback', { ...input, contractName: 'rollback-fixture' })).status,
			).toBe(503);
			expect((await actor.get(path)).body.data.items).toHaveLength(1);
			expect(
				await db.query(
					'SELECT count(*)::int AS count FROM ' + ledger + ' WHERE tenant_id=$1 AND feature_id=$2',
					[project.id, 'R03-F16'],
				),
			).toEqual([{ count: 3 }]);
		} finally {
			await db.query('ALTER TABLE ' + outbox + ' DROP CONSTRAINT f16_fixture_reject');
		}
		expect((await publish('rollback', { ...input, contractName: 'rollback-fixture' })).status).toBe(
			201,
		);
	}, 90000);
});
