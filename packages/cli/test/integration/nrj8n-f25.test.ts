import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	FeatureFlagService,
	Nrj8nMutationCoordinator,
	type FeatureFlagAuthorizer,
	type FeatureFlagAudienceProvider,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F25 versioned feature flags and kill-safe SDK evaluation', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('isolates tenants, deduplicates, enforces trusted cohorts and immediately respects the kill switch', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			actor = { tenantId, actorId: 'subject' },
			operator = { tenantId, actorId: 'operator' };
		const authorize: FeatureFlagAuthorizer = async (p, key, action) =>
			Promise.resolve(
				p.tenantId === tenantId &&
					key === 'feature.beta' &&
					(p.actorId === 'owner' ||
						(p.actorId === 'operator' && action === 'kill') ||
						(p.actorId === 'subject' && action === 'evaluate')),
			);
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
		let mode: 'targeted' | 'not-targeted' | 'outage' | 'concurrent-kill' = 'targeted',
			id = '';
		const resolveAudiences: FeatureFlagAudienceProvider = async () => {
			if (mode === 'outage') throw new Error('membership service unavailable');
			if (mode === 'concurrent-kill')
				await service.update(operator, id, 'kill', { action: 'kill', version: 2 });
			return mode === 'not-targeted' ? [] : ['beta'];
		};
		const service = new FeatureFlagService(db, coordinator, authorize, resolveAudiences);
		const input = {
			flagKey: 'feature.beta',
			rolloutPercent: 100,
			variants: [
				{ key: 'control', weightPercent: 70 },
				{ key: 'test', weightPercent: 30 },
			],
			requiredAudiences: ['beta'],
		};
		await expect(service.create(actor, 'bad', input)).rejects.toMatchObject({
			code: 'FLAG_ACCESS_DENIED',
		});
		const created = await Promise.all(
			Array.from({ length: 3 }, async () => await service.create(owner, 'create', input)),
		);
		expect(created.filter((r) => !r.deduplicated)).toHaveLength(1);
		id = created[0].result.id;
		expect(created[0].result.status).toBe('paused');
		expect(JSON.stringify(created)).not.toContain('salt');
		await expect(
			service.create(owner, 'create', { ...input, rolloutPercent: 50 }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		await expect(service.create(owner, 'another', input)).rejects.toMatchObject({
			code: 'FLAG_EXISTS',
		});
		expect(await service.getById({ tenantId: randomUUID(), actorId: 'owner' }, id)).toBeNull();
		expect(
			await service.evaluateForSubject(
				{ tenantId: randomUUID(), actorId: 'subject' },
				input.flagKey,
			),
		).toMatchObject({ enabled: false });
		expect(await service.evaluateForSubject(actor, input.flagKey)).toMatchObject({
			enabled: false,
			reason: 'paused',
		});
		await expect(
			service.update(operator, id, 'resume', { action: 'resume', version: 1 }),
		).rejects.toMatchObject({ code: 'FLAG_ACCESS_DENIED' });
		expect(
			(await service.update(owner, id, 'resume', { action: 'resume', version: 1 }))?.result
				.status,
		).toBe('active');
		const first = await service.evaluateForSubject(actor, input.flagKey);
		expect(first).toMatchObject({ enabled: true, version: 2 });
		expect(first.variant).toBeTruthy();
		expect(await service.evaluateForSubject(actor, input.flagKey)).toEqual(first);
		mode = 'not-targeted';
		expect(await service.evaluateForSubject(actor, input.flagKey)).toMatchObject({
			enabled: false,
			reason: 'not_targeted',
		});
		mode = 'outage';
		expect(await service.evaluateForSubject(actor, input.flagKey)).toMatchObject({
			enabled: false,
			reason: 'not_available',
		});
		mode = 'concurrent-kill';
		expect(await service.evaluateForSubject(actor, input.flagKey)).toMatchObject({
			enabled: false,
			reason: 'changed',
		});
		mode = 'targeted';
		expect(await service.evaluateForSubject(actor, input.flagKey)).toMatchObject({
			enabled: false,
			reason: 'killed',
		});
		expect(
			(
				await service.update(owner, id, 'configure', {
					action: 'configure',
					version: 3,
					rolloutPercent: 100,
					requiredAudiences: ['beta'],
				})
			)?.result.status,
		).toBe('killed');
		await expect(
			service.update(owner, id, 'pause', { action: 'pause', version: 4 }),
		).rejects.toMatchObject({ code: 'FLAG_KILLED' });
		await expect(
			service.update(owner, id, 'stale', { action: 'resume', version: 2 }),
		).rejects.toMatchObject({ code: 'VERSION_CONFLICT' });
		await service.update(owner, id, 'explicit-resume', { action: 'resume', version: 4 });
		expect((await service.evaluateForSubject(actor, input.flagKey)).variant).toBe(first.variant);
		await service.delete(owner, id, 'archive', 5);
		expect(await service.evaluateForSubject(actor, input.flagKey)).toMatchObject({
			enabled: false,
			reason: 'archived',
		});
		await expect(
			service.update(owner, id, 'resurrect', { action: 'resume', version: 6 }),
		).rejects.toMatchObject({ code: 'FLAG_ARCHIVED' });
		const table = '"' + (prefix + 'nrj8n_experiment_assignments_f25').replace(/"/g, '""') + '"';
		await expect(
			db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND id=$2`, [tenantId, id]),
		).rejects.toThrow('Feature flags cannot be deleted');
	});
});
