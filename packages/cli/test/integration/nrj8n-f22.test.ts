import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	CrdtPresenceService,
	Nrj8nMutationCoordinator,
	readRegister,
	type CrdtAuthorizer,
	type CrdtContentValidator,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F22 live PostgreSQL causal operation journal and presence', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('preserves 25 concurrent edits, validates dependencies, rejects IDOR and replays durable history', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			members = Array.from({ length: 25 }, (_, i) => ({
				tenantId,
				actorId: 'actor-' + i,
				clientId: 'client-' + i,
			})),
			owner = members[0];
		const documentId = 'workflow-fixture';
		const authorize: CrdtAuthorizer = async (p, doc, action) =>
			Promise.resolve(
				doc === documentId &&
					members.some(
						(m) =>
							m.tenantId === p.tenantId && m.actorId === p.actorId && m.clientId === p.clientId,
					) &&
					(!['create', 'manage'].includes(action) || p.actorId === owner.actorId),
			);
		const content: CrdtContentValidator = async (_p, _doc, op) =>
			Promise.resolve(!JSON.stringify(op.value).includes('SECRET'));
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
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const service = new CrdtPresenceService(db, coordinator, authorize, content);
		const created = await Promise.all(
			Array.from(
				{ length: 3 },
				async () => await service.create(owner, 'create', { documentId }),
			),
		);
		expect(created.filter((r) => !r.deduplicated)).toHaveLength(1);
		const id = created[0].result.id;
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, id)).toBeNull();
		await expect(service.join({ ...owner, clientId: 'fake' }, id, 'bad')).rejects.toMatchObject({
			code: 'CRDT_ACCESS_DENIED',
		});
		const joins = await Promise.all(members.map(async (p) => await service.join(p, id, 'join')));
		expect(joins.every((r) => r?.result.registered)).toBe(true);
		const op = (seq: number, deps: Record<string, number>, value: string) => ({
			seq,
			deps,
			nodeId: 'node-a',
			field: 'name',
			kind: 'set',
			value,
		});
		await expect(service.apply(owner, id, 'content', op(1, {}, 'SECRET'))).rejects.toMatchObject({
			code: 'CRDT_CONTENT_DENIED',
		});
		await expect(
			service.apply(owner, id, 'gap', op(2, { 'client-0': 1 }, 'gap')),
		).rejects.toMatchObject({ code: 'CRDT_CAUSAL_CONFLICT' });
		const commits = await Promise.all(
			members.map(async (p, i) => await service.apply(p, id, 'edit', op(1, {}, 'value-' + i))),
		);
		expect(commits.every((r) => r && !r.deduplicated)).toBe(true);
		const snapshot = await service.getById(owner, id);
		if (!snapshot) throw new Error('Missing document snapshot');
		expect(snapshot.version).toBe(26);
		expect(snapshot.state.registers[0].values).toHaveLength(25);
		expect(readRegister(snapshot.state, 'node-a', 'name')).toMatchObject({ status: 'conflict' });
		expect(new Set(snapshot.state.registers[0].values.map((v) => v.value)).size).toBe(25);
		const page = await service.readOperations(owner, id, 1, 100);
		expect(page?.operations).toHaveLength(25);
		expect(new Set(page?.operations.map((op) => op.revision)).size).toBe(25);
		expect((await service.apply(owner, id, 'edit', op(1, {}, 'value-0')))?.deduplicated).toBe(
			true,
		);
		expect(
			(await service.apply(owner, id, 'another-key', op(1, {}, 'value-0')))?.result
				.operationDeduplicated,
		).toBe(true);
		await expect(
			service.apply(owner, id, 'changed', op(1, {}, 'different')),
		).rejects.toMatchObject({ code: 'CRDT_OPERATION_CONFLICT' });
		await service.apply(owner, id, 'resolve', op(2, snapshot.vector, 'resolved'));
		const resolved = await service.getById(owner, id);
		if (!resolved) throw new Error('Missing resolved snapshot');
		expect(readRegister(resolved.state, 'node-a', 'name')).toEqual({
			status: 'value',
			value: 'resolved',
		});
		await expect(
			service.apply(
				members[1],
				id,
				'transitive-gap',
				op(2, { 'client-1': 1, 'client-0': 2 }, 'incorrect'),
			),
		).rejects.toMatchObject({ code: 'CRDT_CAUSAL_CONFLICT' });
		const heartbeats = await Promise.all(
			members.map(
				async (p, i) => await service.heartbeat(p, id, { x: i, y: i, nodeId: 'node-a' }),
			),
		);
		expect(heartbeats.every(Boolean)).toBe(true);
		expect(await service.presence(owner, id)).toHaveLength(25);
		const clientTable = '"' + (prefix + 'nrj8n_collab_clients_f22').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${clientTable} SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND snapshot_id=$2 AND client_id=$3`,
			[tenantId, id, owner.clientId],
		);
		expect(await service.presence(owner, id)).toHaveLength(24);
		await service.update(owner, id, 'readonly', { version: 27, status: 'readonly' });
		await expect(
			service.apply(owner, id, 'readonly-edit', op(3, resolved.vector, 'blocked')),
		).rejects.toMatchObject({ code: 'CRDT_DOCUMENT_READONLY' });
		const opTable = '"' + (prefix + 'nrj8n_collab_operations_f22').replace(/"/g, '""') + '"';
		await expect(
			db.query(`DELETE FROM ${opTable} WHERE tenant_id=$1 AND snapshot_id=$2`, [tenantId, id]),
		).rejects.toThrow('Causal operation journal is immutable');
	}, 60_000);
});
