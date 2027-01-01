import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	FrozenSdkContractService,
	type FrozenSdkContractPayload,
	PostgresBatch4FeatureRepository,
	PostgresUsageLedgerRepository,
} from 'n8n-core';

describe('NRJ8N F16 registered PostgreSQL contract registry', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());

	it('persists tenant-isolated and immutable contracts through the actual migration', async () => {
		const dataSource = Container.get(DataSource);
		if (dataSource.options.type !== 'postgres') {
			// This registry is PostgreSQL-only. The required real PostgreSQL job runs this file.
			expect(dataSource.options.type).toBe('sqlite');
			return;
		}
		const [project, otherProject] = await Promise.all([createTeamProject(), createTeamProject()]);
		const principal = { tenantId: project.id, actorId: 'f16-actor' };
		const other = { tenantId: otherProject.id, actorId: 'f16-actor' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const runners = [dataSource.createQueryRunner(), dataSource.createQueryRunner()];
		try {
			await Promise.all(runners.map(async (runner) => await runner.connect()));
			const stores = runners.map((runner) => {
				const db = createNrj8nQueryExecutor(runner, prefix);
				const repo = new PostgresBatch4FeatureRepository<FrozenSdkContractPayload>(
					db,
					'nrj8n_frozen_sdk_contracts_f16',
				);
				const service = new FrozenSdkContractService({
					repo,
					ledger: new PostgresUsageLedgerRepository(db),
				});
				return { repo, service };
			});
			const input = {
				contractName: 'frozen-workflow',
				protocol: 'openapi3.1' as const,
				semver: '1.0.0',
				targetLanguages: ['typescript' as const],
				specDocument: { openapi: '3.1.0', info: { title: 'Workflows', version: '1.0.0' } },
			};
			const results = await Promise.all(
				stores.map(async ({ service }) => await service.create(principal, 'same-key', input)),
			);
			expect(results.filter((result) => !result.deduplicated)).toHaveLength(1);
			expect(new Set(results.map((result) => result.record.id)).size).toBe(1);
			const { repo, service } = stores[0];
			const record = results[0].record;
			expect(record.payload.specDocument).toEqual(input.specDocument);
			expect(await service.list(project.id)).toHaveLength(1);
			expect(await service.getById(otherProject.id, record.id)).toBeNull();
			const independent = await service.create(other, 'same-key', input);
			expect(independent.record.id).not.toBe(record.id);
			await expect(service.create(principal, 'new-key', input)).rejects.toMatchObject({
				code: 'CONTRACT_VERSION_CONFLICT',
			});
			await expect(repo.deleteById(project.id, record.id)).rejects.toThrow(
				'Frozen SDK contracts cannot be deleted',
			);
			await expect(
				repo.updateWithOptimisticLock({
					tenantId: project.id,
					id: record.id,
					expectedVersion: record.version,
					status: record.status,
					payload: { ...record.payload, specDocument: { changed: true } },
					auditChecksum: record.auditChecksum,
				}),
			).rejects.toThrow('Frozen SDK contract content is immutable');
			const updated = await service.update(principal, record.id, {
				version: record.version,
				status: 'deprecated',
				deprecationNotice: 'Use the next contract version',
			});
			expect(updated?.status).toBe('deprecated');
			expect(updated?.payload.specDocument).toEqual(input.specDocument);
			expect(updated?.version).toBe(record.version + 1);
		} finally {
			await Promise.all(runners.map(async (runner) => await runner.release()));
		}
	});
});
