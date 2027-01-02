import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	AiCostCompilerService,
	type AiCostCompilerAuthority,
	evaluateCompiledRule,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F47 real PostgreSQL deterministic rule parity and reversible native swap gate', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('learns executable artifacts on disjoint training, measures exact holdout, enforces both thresholds and independent safety', async () => {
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
		const fixture = '"f47_fixture_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(node_id TEXT PRIMARY KEY,active_revision TEXT NOT NULL)`,
		);
		try {
			await db.query(
				`INSERT INTO ${fixture} VALUES('extract','original'),('expensive','original'),('low-parity','original'),('regex','original')`,
			);
			let gate = false,
				invalidReceipt = false,
				overlap = false;
			const trace = (i: number, train: boolean, nodeId: string) => {
				const expected = 'id-' + i,
					regex = nodeId === 'regex',
					low = nodeId === 'low-parity';
				return {
					runId: (train ? 'train-' : 'holdout-') + i,
					input: regex
						? { message: 'Order ID: ' + expected + ' | end' }
						: { data: { id: !train && low && i < 6 ? 'wrong' : expected } },
					expected,
					baselineCostMicros: 100,
				};
			};
			const authority: AiCostCompilerAuthority = {
				authorize: async (pr, scope) =>
					pr.tenantId === tenantId && pr.actorId === 'owner' && scope.workflowId === 'workflow',
				readHistory: async (pr, scope) => ({
					...scope,
					tenantId: pr.tenantId,
					snapshotId: 'history',
					training: Array.from({ length: 20 }, (_, i) => trace(i, true, scope.nodeId)),
					holdout: Array.from({ length: 500 }, (_, i) => ({
						...trace(i, false, scope.nodeId),
						...(overlap && i === 0 ? { runId: 'train-0' } : {}),
					})),
					contract: { paths: [['data', 'id'], ['message']], delimiters: ['Order ID: ', ' | '] },
				}),
				rates: async (_pr, scope) => ({
					fixedCostMicros: scope.nodeId === 'expensive' ? 40 : 10,
					runtimeCostMicrosPerSecond: 0,
					rateRevision: 'trusted-rate',
				}),
				verifyShadowGate: async (_pr, b) =>
					gate
						? {
								ruleDigest: b.ruleDigest,
								holdoutEvidenceDigest: b.holdoutEvidenceDigest,
								shadowEvidenceDigest: 'b'.repeat(64),
								safe: true,
							}
						: null,
				apply: async (tx, _pr, b, rule, action, shadowEvidenceDigest) => {
					expect(
						evaluateCompiledRule(
							rule,
							rule.kind === 'regex'
								? { message: 'Order ID: value | end' }
								: { data: { id: 'value' } },
						),
					).toEqual({ matched: true, value: 'value' });
					const before = action === 'swap' ? b.sourceRevision : b.ruleDigest,
						after = action === 'swap' ? b.ruleDigest : b.sourceRevision;
					const changed = await tx.query(
						`UPDATE ${fixture} SET active_revision=$2 WHERE node_id=$1 AND active_revision=$3 RETURNING active_revision`,
						[b.nodeId, after, before],
					);
					if (changed.rowCount !== 1) throw new Error('Native revision changed.');
					return {
						before,
						after: invalidReceipt ? 'wrong' : after,
						ruleDigest: b.ruleDigest,
						shadowEvidenceDigest,
					};
				},
			};
			const service = new AiCostCompilerService(db, coordinator, authority),
				input = {
					workflowId: 'workflow',
					nodeId: 'extract',
					sourceRevision: 'original',
					targetStrategy: 'auto',
				};
			await expect(service.create(other, 'foreign', input)).rejects.toMatchObject({
				code: 'COMPILER_ACCESS_DENIED',
			});
			await expect(
				service.create(p, 'fake', { ...input, parityScore: 1, compiledMonthlyUsd: 0 }),
			).rejects.toThrow();
			await expect(
				service.create(p, 'slm', { ...input, targetStrategy: 'qwen3-4b-lora' }),
			).rejects.toMatchObject({ code: 'COMPILER_SLM_UNAVAILABLE' });
			overlap = true;
			await expect(service.create(p, 'overlap', input)).rejects.toThrow(
				'Independent 500-run holdout',
			);
			overlap = false;
			const c = (await service.create(p, 'create', input)).result;
			expect(c.metrics).toMatchObject({
				sampleCount: 500,
				matches: 500,
				parityBps: 10000,
				baselineCostMicros: 50000,
				compiledCostMicros: 5000,
				costReductionBps: 9000,
				eligible: true,
			});
			expect((await service.create(p, 'create', input)).deduplicated).toBe(true);
			const stored = await service.getById(p, c.id);
			expect(stored.rule).toMatchObject({
				kind: 'jsonata',
				path: ['data', 'id'],
				expression: 'data.id',
			});
			expect(evaluateCompiledRule(stored.rule, { data: { id: 'new' } })).toEqual({
				matched: true,
				value: 'new',
			});
			await expect(
				service.update(p, c.id, 'no-gate', { version: 1, action: 'swap' }),
			).rejects.toMatchObject({ code: 'COMPILER_SHADOW_DENIED' });
			gate = true;
			invalidReceipt = true;
			await expect(
				service.update(p, c.id, 'bad-receipt', { version: 1, action: 'swap' }),
			).rejects.toMatchObject({ code: 'COMPILER_CAS_RECEIPT_INVALID' });
			expect(
				(await db.query(`SELECT active_revision FROM ${fixture} WHERE node_id='extract'`)).rows[0],
			).toMatchObject({ active_revision: 'original' });
			invalidReceipt = false;
			expect(
				(await service.update(p, c.id, 'swap', { version: 1, action: 'swap' })).result.status,
			).toBe('swapped');
			expect(
				(await service.update(p, c.id, 'rollback', { version: 2, action: 'rollback' })).result
					.status,
			).toBe('rolled-back');
			expect(
				(await db.query(`SELECT active_revision FROM ${fixture} WHERE node_id='extract'`)).rows[0],
			).toMatchObject({ active_revision: 'original' });
			await expect(
				service.update(p, c.id, 'again', { version: 3, action: 'swap' }),
			).rejects.toMatchObject({ code: 'COMPILER_VERSION_CONFLICT' });
			const expensive = (await service.create(p, 'expensive', { ...input, nodeId: 'expensive' }))
				.result;
			expect(expensive.metrics).toMatchObject({
				parityBps: 10000,
				costReductionBps: 6000,
				eligible: false,
			});
			await expect(
				service.update(p, expensive.id, 'cost-denied', { version: 1, action: 'swap' }),
			).rejects.toMatchObject({ code: 'COMPILER_THRESHOLD_DENIED' });
			const low = (await service.create(p, 'low', { ...input, nodeId: 'low-parity' })).result;
			expect(low.metrics).toMatchObject({ matches: 494, parityBps: 9880, eligible: false });
			await expect(
				service.update(p, low.id, 'parity-denied', { version: 1, action: 'swap' }),
			).rejects.toMatchObject({ code: 'COMPILER_THRESHOLD_DENIED' });
			const regex = (
				await service.create(p, 'regex', { ...input, nodeId: 'regex', targetStrategy: 'regex' })
			).result;
			expect(regex.metrics).toMatchObject({ matches: 500, eligible: true });
			expect((await service.getById(p, regex.id)).rule).toMatchObject({
				kind: 'regex',
				left: 'Order ID: ',
				right: ' | ',
			});
			const outbox = await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30);
			expect(outbox).toHaveLength(2);
			expect(JSON.stringify(outbox)).not.toContain('id-0');
			const table =
				'"' + (prefix + 'nrj8n_deterministic_compilations_f47').replace(/"/g, '""') + '"';
			await expect(
				db.query(`UPDATE ${table} SET metrics_json='{}'::jsonb WHERE id=$1`, [c.id]),
			).rejects.toThrow('Compiler evidence is immutable');
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	}, 90_000);
});
