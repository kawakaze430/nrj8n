import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	NlDagSynthesizerService,
	type NlDagAuthority,
	type CandidateDag,
	type OperationContract,
	type GenerationReceipt,
	type DagSandboxReceipt,
	signGenerationReceipt,
	signDagSandboxReceipt,
	dagDigest,
	mockRunVerifiedDag,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';

describe('F59 real PostgreSQL natural-language verified DAG and sandbox gate', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('uses signed generated graph, actual mock trace, live credential inventory and only disabled native draft', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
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
		const fixture = '"f59_workflow_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(id TEXT PRIMARY KEY,graph_digest TEXT NOT NULL,active BOOLEAN NOT NULL)`,
		);
		try {
			const keys = generateKeyPairSync('ed25519'),
				contracts: OperationContract[] = [
					{
						operationRef: 'read',
						nodeType: 'n8n-nodes-base.set',
						nodeVersion: 1,
						effect: 'pure',
						inputs: { count: 'integer' },
						requiredInputs: ['count'],
						outputs: { amount: 'integer' },
						requiredCredentialTypes: [],
					},
					{
						operationRef: 'notify',
						nodeType: 'n8n-nodes-base.slack',
						nodeVersion: 1,
						effect: 'write',
						inputs: { amount: 'integer' },
						requiredInputs: ['amount'],
						outputs: { sent: 'boolean' },
						requiredCredentialTypes: ['slack'],
					},
				];
			const candidate: CandidateDag = {
				nodes: [
					{
						id: 'root',
						operationRef: 'read',
						parameters: { count: { kind: 'sample', field: 'count' } },
					},
					{
						id: 'notify',
						operationRef: 'notify',
						parameters: { amount: { kind: 'step', stepId: 'root', field: 'amount' } },
					},
				],
				edges: [{ from: 'root', to: 'notify' }],
			};
			const generations = new Map<
					string,
					{ receipt: GenerationReceipt; candidate: CandidateDag; signature: string }
				>(),
				sandbox = new Map<string, { receipt: DagSandboxReceipt; signature: string }>();
			let unknown = false,
				invalidGraph = false,
				unsafeSandbox = false,
				available = false,
				badDraft = false,
				modelCalls = 0,
				sandboxCalls = 0,
				masking = true;
			const auth: NlDagAuthority = {
				authorize: async (pr, w, action) =>
					pr.tenantId === tenantId &&
					w === 'workspace' &&
					(['generate', 'sandbox'].includes(action)
						? pr.actorId === 'worker'
						: pr.actorId === 'owner'),
				authorizeWorker: async (pr) => pr.tenantId === tenantId && pr.actorId === 'worker',
				prepare: async (pr, w, prompt, sample) => ({
					tenantId: pr.tenantId,
					workspaceId: w,
					inputRef: 'masked-input',
					inputDigest: dagDigest(prompt),
					sampleRef: 'synthetic-sample',
					sampleDigest: dagDigest(sample),
					sampleShape: { count: 'integer' },
					maskingReceipt: 'mask-receipt',
					modelRef: 'r38-qwen',
					registryRevision: 'registry-1',
				}),
				verifyMaskingReceipt: async () => masking,
				lookupGeneration: async (_pr, b) => {
					const old = generations.get(b.operationId);
					return unknown
						? { state: 'unknown' }
						: old
							? { state: 'found', ...old }
							: { state: 'absent' };
				},
				generate: async (_pr, b) => {
					modelCalls++;
					const graph = invalidGraph
						? {
								...candidate,
								nodes: [{ ...candidate.nodes[0], operationRef: 'unapproved' }, candidate.nodes[1]],
							}
						: candidate;
					const receipt: GenerationReceipt = {
						...b,
						candidateDigest: dagDigest(graph),
						receiptId: 'model-receipt',
						keyId: 'model',
					};
					const signed = {
						receipt,
						candidate: graph,
						signature: signGenerationReceipt(receipt, keys.privateKey),
					};
					generations.set(b.operationId, signed);
					return signed;
				},
				resolveModelSigner: async (_pr, id) => (id === 'model' ? keys.publicKey : null),
				readContracts: async () => contracts,
				approveArtifact: async () => true,
				lookupSandbox: async (_pr, b) => {
					const old = sandbox.get(b.operationId);
					return old ? { state: 'found', ...old } : { state: 'absent' };
				},
				runSandbox: async (_pr, b, graph, sampleRef, policy) => {
					expect(sampleRef).toBe('synthetic-sample');
					expect(policy).toEqual({
						networkDisabled: true,
						liveCredentialsDisabled: true,
						syntheticOnly: true,
					});
					sandboxCalls++;
					const start = performance.now(),
						result = mockRunVerifiedDag(
							graph,
							{ count: 2 },
							{ read: { amount: 3 }, notify: { sent: true } },
						);
					const receipt: DagSandboxReceipt = {
						...b,
						keyId: 'daytona',
						receiptId: 'sandbox-receipt',
						networkDisabled: true,
						liveCredentialsDisabled: true,
						externalWrites: unsafeSandbox ? 1 : 0,
						durationMs: performance.now() - start,
						steps: result.trace.map((t) => ({
							nodeId: t.nodeId,
							status: 'passed',
							outputDigest: t.outputDigest,
						})),
					};
					const signed = { receipt, signature: signDagSandboxReceipt(receipt, keys.privateKey) };
					sandbox.set(b.operationId, signed);
					return signed;
				},
				resolveSandboxSigner: async (_pr, id) => (id === 'daytona' ? keys.publicKey : null),
				availableCredentialTypes: async () => (available ? ['slack'] : []),
				instantiateDisabled: async (tx, _pr, _w, graph) => {
					const workflowId = randomUUID();
					await tx.query(`INSERT INTO ${fixture} VALUES($1,$2,false)`, [workflowId, graph.digest]);
					return { workflowId, active: false, graphDigest: badDraft ? 'wrong' : graph.digest };
				},
			};
			const service = new NlDagSynthesizerService(db, coordinator, auth),
				input = {
					workspaceId: 'workspace',
					prompt: 'Create a fixture workflow PRIVATE_PROMPT',
					samplePayloadJson: '{"count":2}',
				};
			await expect(service.create(other, 'cross', input)).rejects.toMatchObject({
				code: 'SYNTH_ACCESS_DENIED',
			});
			await expect(
				service.create(p, 'fake', { ...input, candidateNodes: [], daytonaSandboxPassed: true }),
			).rejects.toThrow();
			masking = false;
			await expect(service.create(p, 'unmasked', input)).rejects.toMatchObject({
				code: 'SYNTH_DLP_DENIED',
			});
			masking = true;
			const run = (await service.create(p, 'create', input)).result;
			expect(run.status).toBe('pending_generation');
			expect(modelCalls).toBe(0);
			expect((await service.create(p, 'create', input)).deduplicated).toBe(true);
			await expect(
				service.update(p, run.id, 'early', { version: 1, action: 'instantiate' }),
			).rejects.toMatchObject({ code: 'SYNTH_VERIFICATION_REQUIRED' });
			unknown = true;
			await expect(service.generate(worker, run.id)).rejects.toMatchObject({
				code: 'SYNTH_MODEL_UNKNOWN',
			});
			expect(modelCalls).toBe(0);
			unknown = false;
			await service.dispatch(worker, 'generate');
			expect(modelCalls).toBe(1);
			expect(await service.getById(p, run.id)).toMatchObject({
				status: 'compiled',
				missingCredentials: ['slack'],
			});
			await service.dispatch(worker, 'sandbox');
			expect(sandboxCalls).toBe(1);
			const verified = await service.getById(p, run.id);
			expect(verified).toMatchObject({
				status: 'verified',
				sandbox: { passed: true, externalWrites: 0 },
				missingCredentials: ['slack'],
				version: 3,
			});
			await expect(
				service.update(p, run.id, 'missing', { version: 3, action: 'instantiate' }),
			).rejects.toMatchObject({ code: 'SYNTH_CREDENTIALS_MISSING' });
			available = true;
			badDraft = true;
			await expect(
				service.update(p, run.id, 'invalid-draft', { version: 3, action: 'instantiate' }),
			).rejects.toMatchObject({ code: 'SYNTH_DRAFT_RECEIPT' });
			badDraft = false;
			expect((await db.query(`SELECT * FROM ${fixture}`)).rowCount).toBe(0);
			const attempts = await Promise.allSettled(
				Array.from(
					{ length: 10 },
					async (_, i) =>
						await service.update(p, run.id, 'race-' + i, { version: 3, action: 'instantiate' }),
				),
			);
			expect(attempts.filter((a) => a.status === 'fulfilled')).toHaveLength(1);
			expect((await db.query(`SELECT * FROM ${fixture}`)).rows[0]).toMatchObject({ active: false });
			invalidGraph = true;
			const bad = (
				await service.create(p, 'bad', { ...input, prompt: 'Generate invalid registry fixture' })
			).result;
			await service.dispatch(worker, 'generate');
			invalidGraph = false;
			expect(await service.getById(p, bad.id)).toMatchObject({
				status: 'failed',
				failureReason: 'graph_invalid',
			});
			unsafeSandbox = true;
			const unsafe = (
				await service.create(p, 'unsafe', {
					...input,
					prompt: 'Generate unsafe sandbox receipt fixture',
				})
			).result;
			await service.dispatch(worker, 'generate');
			await service.dispatch(worker, 'sandbox');
			expect(await service.getById(p, unsafe.id)).toMatchObject({
				status: 'failed',
				failureReason: 'sandbox_failed',
				sandbox: { passed: false, externalWrites: 1 },
			});
			await expect(
				service.update(p, unsafe.id, 'block', { version: 3, action: 'instantiate' }),
			).rejects.toMatchObject({ code: 'SYNTH_VERIFICATION_REQUIRED' });
			const table = '"' + (prefix + 'nrj8n_verified_dag_synth_f59').replace(/"/g, '""') + '"';
			expect(
				JSON.stringify(
					(await db.query(`SELECT * FROM ${table} WHERE tenant_id=$1`, [tenantId])).rows,
				),
			).not.toContain('PRIVATE_PROMPT');
			await expect(db.query(`DELETE FROM ${table} WHERE id=$1`, [run.id])).rejects.toThrow(
				'Synthesis evidence is immutable',
			);
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	}, 90000);
});
