import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createNrj8nQueryExecutor, PostgresUsageLedgerRepository } from 'n8n-core';
import { randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createMember } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const testServer = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));

describe('F15 hermetic authenticated API contract and scoped load regression', () => {
	test('fuzzes actual tenant boundaries and checks bounded concurrent authorized reads', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const members = await Promise.all(Array.from({ length: 4 }, async () => await createMember()));
		const projects = await Promise.all(
			members.map(async (m) => await createTeamProject(undefined, m)),
		);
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
			Container.get(DatabaseConfig).tablePrefix,
		);
		const ledger = new PostgresUsageLedgerRepository(db);
		for (const [i, project] of projects.entries())
			await ledger.append({
				tenantId: project.id,
				actorId: members[i].id,
				featureId: 'f15-fixture',
				entityId: 'only-project-' + i,
				action: 'fixture',
				latencyMs: 0,
			});
		let denials = 0;
		for (const [i, member] of members.entries()) {
			const agent = testServer.authAgentFor(member);
			for (const [j, project] of projects.entries()) {
				const response = await agent.get('/nrj8n/projects/' + project.id + '/usage');
				if (i === j) {
					expect(response.status).toBe(200);
					expect(response.body.data.entries).toEqual([
						expect.objectContaining({ tenantId: project.id, entityId: 'only-project-' + i }),
					]);
				} else {
					expect(response.status).toBe(403);
					expect(JSON.stringify(response.body)).not.toContain('only-project-' + j);
					denials++;
				}
			}
			for (let k = 0; k < 3; k++) {
				const response = await agent.get('/nrj8n/projects/' + randomUUID() + '/usage');
				expect([403, 404]).toContain(response.status);
				denials++;
			}
			const spoof = await agent
				.get('/nrj8n/projects/' + projects[i].id + '/usage')
				.set('x-tenant-id', projects[(i + 1) % 4].id);
			expect(spoof.status).toBe(403);
			denials++;
		}
		expect(denials).toBe(28);
		const samples: number[] = [];
		for (let batch = 0; batch < 5; batch++) {
			await Promise.all(
				Array.from({ length: 10 }, async (_, i) => {
					const idx = (batch * 10 + i) % 4,
						start = performance.now();
					const response = await testServer
						.authAgentFor(members[idx])
						.get('/nrj8n/projects/' + projects[idx].id + '/usage');
					samples.push(performance.now() - start);
					expect(response.status).toBe(200);
					expect(response.body.data.entries).toEqual([
						expect.objectContaining({
							tenantId: projects[idx].id,
							entityId: 'only-project-' + idx,
						}),
					]);
				}),
			);
		}
		const p95 = samples.sort((a, b) => a - b)[Math.ceil(samples.length * 0.95) - 1];
		expect(samples).toHaveLength(50);
		expect(Number.isFinite(p95)).toBe(true);
		expect(p95).toBeLessThan(5000);
		const evidenceDir = process.env.NRJ8N_F15_EVIDENCE_DIR;
		if (evidenceDir)
			writeFileSync(
				join(evidenceDir, 'host-load.json'),
				JSON.stringify({ schemaVersion: 1, denials, samples }),
				{ flag: 'wx' },
			);
		console.log(
			'F15 hermetic API load fixture: 50 requests, concurrency 10, p95=' +
				p95.toFixed(2) +
				'ms; 28 scoped denials.',
		);
	}, 60000);
});
