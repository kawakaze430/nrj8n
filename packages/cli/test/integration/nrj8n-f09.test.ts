import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	AuthzedRebacService,
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	type RebacPolicyAuthorizer,
	type RemoteRebacCheckFn,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F09 tenant ReBAC policy restrictions and fail-closed remote check', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('deduplicates and isolates policy writes, verifies remote receipt and rejects outage or concurrent deny', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			admin = { tenantId, actorId: 'admin' },
			actor = { tenantId, actorId: 'member' };
		const target = { resourceType: 'workflow', resourceId: 'workflow-a', relation: 'read' };
		const authorize: RebacPolicyAuthorizer = async (p, t, subject) =>
			p.tenantId === tenantId &&
			p.actorId === 'admin' &&
			t.resourceId === target.resourceId &&
			subject === actor.actorId;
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
		let mode: 'permitted' | 'outage' | 'wrong-scope' | 'deny-during' = 'permitted',
			calls = 0,
			id = '';
		const remote: RemoteRebacCheckFn = async (request) => {
			calls += 1;
			expect(request.tenantId).toBe(tenantId);
			expect(request.resourceId).not.toBe(target.resourceId);
			expect(request.subjectId).not.toBe(actor.actorId);
			expect(request.consistency).toBe('fully_consistent');
			if (mode === 'outage') throw new Error('SpiceDB unavailable');
			if (mode === 'deny-during') {
				await service.update(admin, id, 'concurrent-deny', { version: 1, effect: 'deny' });
			}
			return {
				request: mode === 'wrong-scope' ? { ...request, tenantId: 'another' } : request,
				permission: 'HAS_PERMISSION',
				zedToken: 'provider-fixture-token',
			};
		};
		const service = new AuthzedRebacService(db, coordinator, authorize, remote);
		const input = { ...target, subjectId: actor.actorId, effect: 'allow' };
		expect((await service.check(actor, target)).decision).toBe('DENY');
		expect(calls).toBe(0);
		await expect(service.create(actor, 'unauthorized', input)).rejects.toMatchObject({
			code: 'REBAC_POLICY_DENIED',
		});
		const created = await Promise.all(
			Array.from({ length: 3 }, async () => await service.create(admin, 'one', input)),
		);
		expect(created.filter((r) => !r.deduplicated)).toHaveLength(1);
		id = created[0].result.id;
		expect(created[0].result.status).toBe('REMOTE_REQUIRED');
		await expect(service.create(admin, 'one', { ...input, effect: 'deny' })).rejects.toMatchObject({
			code: 'IDEMPOTENCY_PAYLOAD_CONFLICT',
		});
		await expect(service.create(admin, 'another', input)).rejects.toMatchObject({
			code: 'REBAC_POLICY_EXISTS',
		});
		expect(await service.getById({ tenantId: randomUUID(), actorId: 'admin' }, id)).toBeNull();
		expect(
			(await service.check({ tenantId: randomUUID(), actorId: actor.actorId }, target)).decision,
		).toBe('DENY');
		expect(calls).toBe(0);
		expect(await service.check(actor, target)).toMatchObject({
			decision: 'ALLOW',
			zedToken: 'provider-fixture-token',
		});
		mode = 'wrong-scope';
		expect(await service.check(actor, target)).toMatchObject({
			decision: 'DENY',
			reason: 'invalid_receipt',
		});
		mode = 'outage';
		expect(await service.check(actor, target)).toMatchObject({
			decision: 'DENY',
			degradedFallbackUsed: true,
		});
		const offline = new AuthzedRebacService(db, coordinator, authorize, null);
		expect(await offline.check(actor, target)).toMatchObject({
			decision: 'DENY',
			reason: 'remote_unavailable',
		});
		mode = 'deny-during';
		expect(await service.check(actor, target)).toMatchObject({
			decision: 'DENY',
			reason: 'policy_changed',
		});
		mode = 'permitted';
		expect(await service.check(actor, target)).toMatchObject({
			decision: 'DENY',
			reason: 'local_denied',
		});
		expect((await service.getById(admin, id))?.status).toBe('DENIED');
		await expect(
			service.update(admin, id, 'stale', { version: 1, effect: 'allow' }),
		).rejects.toMatchObject({ code: 'VERSION_CONFLICT' });
		const table = '"' + (prefix + 'nrj8n_reliability_incidents_f09').replace(/"/g, '""') + '"';
		await expect(
			db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND id=$2`, [tenantId, id]),
		).rejects.toThrow('ReBAC restriction deletion prohibited');
		await db.query(
			`UPDATE ${table} SET version=version+1,audit_checksum=$3 WHERE tenant_id=$1 AND id=$2`,
			[tenantId, id, '0'.repeat(64)],
		);
		await expect(service.getById(admin, id)).rejects.toMatchObject({
			code: 'REBAC_INTEGRITY_FAILED',
		});
		await expect(service.check(actor, target)).rejects.toMatchObject({
			code: 'REBAC_INTEGRITY_FAILED',
		});
	});
});
