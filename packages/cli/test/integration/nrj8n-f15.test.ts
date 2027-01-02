import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	CiRegressionService,
	type CiRegressionAuthority,
	type CiRunEvidence,
	type CiGatePolicy,
	signCiEvidence,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';

describe('F15 real PostgreSQL immutable exact-head quality evidence', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('derives gate only from authentic exact head jobs and reports, blocks skipped/missing/slow checks', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const r = source.createQueryRunner();
					try {
						return await r.query(sql, params, useStructuredResult);
					} finally {
						await r.release();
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
		const keys = generateKeyPairSync('ed25519'),
			input = {
				repositoryRef: 'owner/repo',
				headSha: 'a'.repeat(40),
				runId: '12345',
				policyId: 'gate',
			},
			started = Date.now() - 1000;
		const policy: CiGatePolicy = {
			policyId: 'gate',
			revision: 'v1',
			workflowRef: 'ci-pull-requests',
			requiredJobs: ['Build', 'Contract'],
			requiredReports: [
				{ reportId: 'contract', kind: 'contract' },
				{ reportId: 'load', kind: 'load' },
				{ reportId: 'idor', kind: 'idor' },
			],
			maxRuntimeMs: 480000,
			maxLoadP95Ms: 250,
		};
		let mode = 'green',
			forged = false;
		const auth: CiRegressionAuthority = {
			authorize: async (pr, repo) =>
				pr.tenantId === tenantId && pr.actorId === 'owner' && repo === input.repositoryRef,
			readPolicy: async () => policy,
			readRun: async () => {
				const evidence: CiRunEvidence = {
					tenantId,
					repositoryRef: input.repositoryRef,
					headSha: mode === 'wrong-head' ? 'b'.repeat(40) : input.headSha,
					runId: input.runId,
					attempt: 1,
					workflowRef: 'ci-pull-requests',
					startedAtMs: started,
					completedAtMs: mode === 'running' ? null : started + (mode === 'slow' ? 500000 : 1000),
					jobs: [
						{ name: 'Build', jobId: '1', status: 'completed', conclusion: 'success' },
						{
							name: 'Contract',
							jobId: '2',
							status: mode === 'running' ? 'in_progress' : 'completed',
							conclusion: mode === 'running' ? null : mode === 'skipped' ? 'skipped' : 'success',
						},
					],
					reports: [
						{
							reportId: 'contract',
							kind: 'contract',
							artifactDigest: 'c'.repeat(64),
							total: 2,
							passed: 2,
							failed: 0,
							skipped: 0,
							latencySamplesMs: [],
						},
						{
							reportId: 'load',
							kind: 'load',
							artifactDigest: 'd'.repeat(64),
							total: 3,
							passed: 3,
							failed: 0,
							skipped: 0,
							latencySamplesMs: mode === 'load-slow' ? [100, 300, 400] : [100, 120, 130],
						},
						{
							reportId: 'idor',
							kind: 'idor',
							artifactDigest: 'e'.repeat(64),
							total: 4,
							passed: mode === 'test-skip' ? 3 : 4,
							failed: 0,
							skipped: mode === 'test-skip' ? 1 : 0,
							latencySamplesMs: [],
						},
					],
					keyId: 'ci-key',
				};
				return {
					evidence,
					signature: signCiEvidence(
						forged ? { ...evidence, runId: '999' } : evidence,
						keys.privateKey,
					),
				};
			},
			resolveSigner: async (_pr, id) => (id === 'ci-key' ? keys.publicKey : null),
		};
		const service = new CiRegressionService(db, coordinator, auth);
		await expect(service.create(other, 'other', input)).rejects.toMatchObject({
			code: 'CI_ACCESS_DENIED',
		});
		await expect(
			service.create(p, 'caller-counts', { ...input, passedTests: 100, failedTests: 0 }),
		).rejects.toThrow();
		mode = 'wrong-head';
		await expect(service.create(p, 'wrong', input)).rejects.toThrow('exact head mismatch');
		mode = 'green';
		forged = true;
		await expect(service.create(p, 'forged', input)).rejects.toThrow('signature');
		forged = false;
		const green = (await service.create(p, 'first', input)).result;
		expect(green.evaluation).toMatchObject({
			gatePassed: true,
			status: 'passed',
			passedTests: 9,
			loadP95Ms: 130,
			durationMs: 1000,
		});
		expect((await service.create(p, 'first', input)).deduplicated).toBe(true);
		for (const name of ['skipped', 'load-slow', 'test-skip', 'slow']) {
			mode = name;
			expect((await service.create(p, name, input)).result.evaluation).toMatchObject({
				status: 'failed',
				gatePassed: false,
			});
		}
		mode = 'running';
		expect((await service.create(p, 'running', input)).result.evaluation).toMatchObject({
			status: 'pending',
			gatePassed: false,
		});
		await expect(service.create(p, 'first', input)).rejects.toMatchObject({
			code: 'IDEMPOTENCY_PAYLOAD_CONFLICT',
		});
		await expect(
			service.update(p, green.id, 'waive', { version: 1, status: 'waived' }),
		).rejects.toThrow();
		expect(
			(await service.update(p, green.id, 'archive', { version: 1, action: 'archive' })).result,
		).toMatchObject({ archived: true, evaluation: { gatePassed: true } });
		const table = '"' + (prefix + 'nrj8n_ci_evidence_f15').replace(/"/g, '""') + '"';
		await expect(
			db.query(`UPDATE ${table} SET eval_json='{}'::jsonb WHERE id=$1`, [green.id]),
		).rejects.toThrow('CI evidence is immutable');
	}, 90000);
});
