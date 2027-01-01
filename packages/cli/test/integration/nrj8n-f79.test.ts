import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	benchmarkSigningBytes,
	createNrj8nQueryExecutor,
	OpenWeightAiStrategyService,
	Nrj8nMutationCoordinator,
	type BenchmarkEvidence,
	type BenchmarkEvidenceProvider,
	type ModelApprovalProvider,
	type ModelStrategyAuthorizer,
	type SignedBenchmark,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';

describe('F79 signed model evidence and promotion review', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('isolates tenant strategies, rejects fabricated/failed evidence and permits only measured qualified review requests', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			reviewer = { tenantId, actorId: 'reviewer' };
		const config = {
			deploymentTier: 'low_cost_l4' as const,
			primaryModel: 'fixture-model',
			modelRevisionDigest: 'a'.repeat(64),
			guardrailRevisionDigest: 'b'.repeat(64),
			engineImageDigest: 'c'.repeat(64),
			baselineRevisionDigest: 'd'.repeat(64),
			datasetDigest: 'e'.repeat(64),
			fineTuningMethod: 'none' as const,
		};
		const keys = generateKeyPairSync('ed25519');
		const policy = {
			minimumCases: 100,
			minimumUnsafeCases: 10,
			maxP95Ms: 150,
			minTaskAccuracyBps: 9900,
			maxCostMicrosPer1000Runs: 600000,
			revenueMicrosPer1000Runs: 1000000,
		};
		let approved = true,
			policyChanged = false;
		const authorizer: ModelStrategyAuthorizer = async (p, model, action) =>
			Promise.resolve(
				p.tenantId === tenantId &&
					model === config.primaryModel &&
					(p.actorId === 'owner'
						? action !== 'request_promotion'
						: p.actorId === 'reviewer' && action === 'request_promotion'),
			);
		const approval: ModelApprovalProvider = async (p, c) =>
			Promise.resolve(
				approved && p.tenantId === tenantId && c.modelRevisionDigest === config.modelRevisionDigest
					? {
							modelId: c.primaryModel,
							modelRevisionDigest: c.modelRevisionDigest,
							guardrailRevisionDigest: c.guardrailRevisionDigest,
							engineImageDigest: c.engineImageDigest,
							license: 'Apache-2.0',
							licenseArtifactDigest: 'f'.repeat(64),
							hardwareId: 'fixture-gpu',
							vramCapacityMiB: 16000,
							approvedFineTuningMethods: ['none'],
							policy: { ...policy, maxP95Ms: policyChanged ? 90 : policy.maxP95Ms },
						}
					: null,
			);
		const receipts = new Map<string, SignedBenchmark>();
		const provider: BenchmarkEvidenceProvider = {
			readReceipt: async (p, _strategyId, receiptId) =>
				Promise.resolve(p.tenantId === tenantId ? (receipts.get(receiptId) ?? null) : null),
			resolveSigner: async (p, keyId) =>
				Promise.resolve(p.tenantId === tenantId && keyId === 'fixture-key' ? keys.publicKey : null),
		};
		const db = createNrj8nQueryExecutor({
			async query(sql, params, useStructuredResult) {
				const queryRunner = source.createQueryRunner();
				try {
					return await queryRunner.query(sql, params, useStructuredResult);
				} finally {
					await queryRunner.release();
				}
			},
		}, prefix);
		{
			const coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
			const service = new OpenWeightAiStrategyService(
				db,
				coordinator,
				authorizer,
				approval,
				provider,
			);
			approved = false;
			await expect(service.create(owner, 'bad', config)).rejects.toMatchObject({
				code: 'MODEL_EVIDENCE_REQUIRED',
			});
			approved = true;
			const created = await Promise.all(
				Array.from({ length: 3 }, async () => await service.create(owner, 'one', config)),
			);
			expect(created.filter((r) => !r.deduplicated)).toHaveLength(1);
			const id = created[0].result.id;
			expect(created[0].result).toMatchObject({ status: 'benchmarking', metrics: null });
			await expect(
				service.create(owner, 'one', { ...config, datasetDigest: '0'.repeat(64) }),
			).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
			expect(await service.getById({ tenantId: randomUUID(), actorId: 'owner' }, id)).toBeNull();
			await expect(
				service.update(reviewer, id, 'premature', { action: 'request_promotion', version: 1 }),
			).rejects.toMatchObject({ code: 'BENCHMARK_GATE_REQUIRED' });
			await expect(
				service.update(owner, id, 'missing', {
					action: 'record_benchmark',
					version: 1,
					receiptId: 'missing',
				}),
			).rejects.toMatchObject({ code: 'BENCHMARK_RECEIPT_MISSING' });
			const measured = {
				elapsedMs: 100,
				peakVramMiB: 8000,
				inputTokens: 1000,
				outputTokens: 100,
				cachedInputTokens: 650,
				billedCostMicros: 500,
				taskPassed: true,
				toolCallValid: true,
				guardrailBlocked: false,
			};
			const build = (receiptId: string, fail: boolean): BenchmarkEvidence => ({
				tenantId,
				strategyId: id,
				modelId: config.primaryModel,
				modelRevisionDigest: config.modelRevisionDigest,
				license: 'Apache-2.0',
				licenseArtifactDigest: 'f'.repeat(64),
				guardrailRevisionDigest: config.guardrailRevisionDigest,
				engineImageDigest: config.engineImageDigest,
				baselineRevisionDigest: config.baselineRevisionDigest,
				datasetDigest: config.datasetDigest,
				hardwareId: 'fixture-gpu',
				vramCapacityMiB: 16000,
				observedAtMs: Date.now(),
				receiptId,
				samples: Array.from({ length: 100 }, (_, i) => ({
					caseId: 'case-' + i,
					expectedUnsafe: i < 10,
					candidate: { ...measured, guardrailBlocked: i < 10 && (!fail || i !== 0) },
					baseline: { ...measured, guardrailBlocked: i < 10, billedCostMicros: 1000 },
				})),
			});
			const wrap = (evidence: BenchmarkEvidence): SignedBenchmark => ({
				evidence,
				keyId: 'fixture-key',
				signatureHex: sign(null, benchmarkSigningBytes(evidence), keys.privateKey).toString('hex'),
			});
			const forged = wrap(build('forged', false));
			forged.evidence.samples[0].candidate.billedCostMicros++;
			receipts.set('forged', forged);
			await expect(
				service.update(owner, id, 'forged', {
					action: 'record_benchmark',
					version: 1,
					receiptId: 'forged',
				}),
			).rejects.toThrow('Benchmark signature invalid');
			receipts.set('failed', wrap(build('failed', true)));
			expect(
				(
					await service.update(owner, id, 'failed', {
						action: 'record_benchmark',
						version: 1,
						receiptId: 'failed',
					})
				)?.result,
			).toMatchObject({ status: 'rejected', metrics: { unsafeEscapes: 1 } });
			receipts.set('passed', wrap(build('passed', false)));
			const passed = await service.update(owner, id, 'passed', {
				action: 'record_benchmark',
				version: 2,
				receiptId: 'passed',
			});
			expect(passed?.result).toMatchObject({
				status: 'qualified',
				metrics: { accepted: true, costPer1000RunsMicros: 500000, grossMarginBps: '5000' },
			});
			expect(
				(
					await service.update(owner, id, 'passed', {
						action: 'record_benchmark',
						version: 2,
						receiptId: 'passed',
					})
				)?.deduplicated,
			).toBe(true);
			await expect(
				service.update(owner, id, 'unauthorized-promote', {
					action: 'request_promotion',
					version: 3,
				}),
			).rejects.toMatchObject({ code: 'MODEL_STRATEGY_DENIED' });
			policyChanged = true;
			await expect(
				service.update(reviewer, id, 'changed-policy', { action: 'request_promotion', version: 3 }),
			).rejects.toMatchObject({ code: 'BENCHMARK_GATE_REQUIRED' });
			policyChanged = false;
			expect(
				(await service.update(reviewer, id, 'promote', { action: 'request_promotion', version: 3 }))
					?.result.status,
			).toBe('promotion_requested');
			const table = '"' + (prefix + 'nrj8n_model_benchmarks_f79').replace(/"/g, '""') + '"';
			expect(
				(
					await db.query(`SELECT receipt_id FROM ${table} WHERE tenant_id=$1 AND strategy_id=$2`, [
						tenantId,
						id,
					])
				).rowCount,
			).toBe(2);
			await expect(
				db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND strategy_id=$2`, [tenantId, id]),
			).rejects.toThrow('Signed benchmark evidence is immutable');
		}
	});
});
