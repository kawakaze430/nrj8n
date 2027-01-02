import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomUUID, generateKeyPairSync, sign } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	DurableExecutionService,
	journalHash,
	stepSigningBytes,
	verifyDurableJournal,
	type DurableAuthority,
	type DurablePlan,
	type StepReceipt,
} from 'n8n-core';

describe('F41 actual durable execution journal', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('recovers fifteen steps after lost effect receipt and HITL pause without replaying prior mutations', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			replacement = { tenantId, actorId: 'replacement' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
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
		const signer = generateKeyPairSync('ed25519');
		const input = { workflowId: 'workflow', executionId: 'execution' };
		const plan: DurablePlan = {
			tenantId,
			...input,
			revision: 'rev-1',
			initialInputRef: 'input-original',
			initialInputDigest: 'a'.repeat(64),
			steps: Array.from({ length: 15 }, (_, i) => ({
				stepId: 'step-' + String(i + 1).padStart(2, '0'),
				dependsOn: i ? ['step-' + String(i).padStart(2, '0')] : [],
				kind:
					i === 4 || i === 11
						? ('external' as const)
						: i === 7
							? ('approval' as const)
							: ('pure' as const),
				adapterRef: i === 4 ? 'stripe' : i === 11 ? 'email' : i === 7 ? 'hitl' : 'pure',
			})),
		};
		const receipts = new Map<string, StepReceipt>(),
			inputCalls = new Map<string, number>(),
			mutations = new Map<string, number>();
		let loseResponse = true,
			approvalReady = false,
			externalAvailable = true,
			unknown = false;
		const authority: DurableAuthority = {
			authorize: async (p, workflow) => p.tenantId === tenantId && workflow === 'workflow',
			readPlan: async () => plan,
			resolveInput: async (_p, _plan, step, deps) => {
				inputCalls.set(step.stepId, (inputCalls.get(step.stepId) ?? 0) + 1);
				return {
					inputRef: 'input-' + step.stepId,
					inputDigest: journalHash([step.stepId, deps.map((d) => d.outputDigest)]),
				};
			},
			canExecuteIdempotently: async (_p, request) =>
				request.kind === 'approval' || externalAvailable,
			lookupStep: async (_p, request) => {
				if (unknown) return { state: 'unknown' };
				const receipt = receipts.get(request.operationId);
				return receipt ? { state: 'found', receipt } : { state: 'absent' };
			},
			resolveSigner: async () => signer.publicKey,
			executeStep: async (_p, request) => {
				if (request.kind === 'approval' && !approvalReady) return null;
				const prior = receipts.get(request.operationId);
				if (prior) return prior;
				if (request.kind === 'external')
					mutations.set(request.adapterRef, (mutations.get(request.adapterRef) ?? 0) + 1);
				const base = {
					tenantId,
					workflowId: request.workflowId,
					executionId: request.executionId,
					revision: request.revision,
					runId: request.runId,
					stepId: request.stepId,
					kind: request.kind,
					operationId: request.operationId,
					inputDigest: request.inputDigest,
					outcome: 'completed' as const,
					outputRef: 'output-' + request.stepId,
					outputDigest: journalHash([request.stepId, 'output']),
					receiptId: 'receipt-' + request.operationId,
					keyId: 'fixture-key',
				};
				const receipt = {
					...base,
					signatureHex: sign(null, stepSigningBytes(base), signer.privateKey).toString('hex'),
				};
				receipts.set(request.operationId, receipt);
				if (request.adapterRef === 'stripe' && loseResponse) {
					loseResponse = false;
					throw Error('worker lost after external mutation');
				}
				return receipt;
			},
		};
		let service = new DurableExecutionService(db, coordinator, authority);
		await expect(
			service.create({ ...owner, tenantId: randomUUID() }, 'bad', input),
		).rejects.toMatchObject({ code: 'DURABLE_FORBIDDEN' });
		const created = await service.create(owner, 'create', input);
		if (!created) throw Error('Run missing.');
		const id = created.id;
		expect((await service.create(owner, 'create', input))?.id).toBe(id);
		expect(created).toMatchObject({
			status: 'running',
			completedSteps: 0,
			sequence: 1,
			resumeFromStepId: 'step-01',
		});
		for (let i = 0; i < 4; i++) await service.update(worker, { runId: id });
		externalAvailable = false;
		await expect(service.update(worker, { runId: id })).rejects.toMatchObject({
			code: 'DURABLE_PROVIDER_UNSAFE',
		});
		expect(mutations.size).toBe(0);
		externalAvailable = true;
		await expect(service.update(worker, { runId: id })).rejects.toThrow(
			'worker lost after external mutation',
		);
		expect(mutations.get('stripe')).toBe(1);
		expect(await service.getById(owner, id)).toMatchObject({
			completedSteps: 4,
			resumeFromStepId: 'step-05',
		});
		// New worker instance, same database and trusted provider receipts.
		service = new DurableExecutionService(db, coordinator, authority);
		unknown = true;
		expect(await service.update(replacement, { runId: id })).toMatchObject({
			completedSteps: 4,
			resumeFromStepId: 'step-05',
		});
		expect(mutations.get('stripe')).toBe(1);
		unknown = false;
		expect(await service.update(replacement, { runId: id })).toMatchObject({
			completedSteps: 5,
			resumeFromStepId: 'step-06',
		});
		expect(inputCalls.get('step-05')).toBe(1);
		expect(mutations.get('stripe')).toBe(1);
		for (let i = 0; i < 2; i++) await service.update(replacement, { runId: id });
		expect(await service.update(replacement, { runId: id })).toMatchObject({
			status: 'paused_hitl',
			completedSteps: 7,
			resumeFromStepId: 'step-08',
		});
		service = new DurableExecutionService(db, coordinator, authority);
		expect(await service.update(replacement, { runId: id })).toMatchObject({
			status: 'paused_hitl',
			completedSteps: 7,
		});
		approvalReady = true;
		for (let i = 0; i < 8; i++) await service.update(replacement, { runId: id });
		const done = await service.getById(owner, id);
		expect(done).toMatchObject({
			status: 'completed',
			completedSteps: 15,
			stepCount: 15,
			sequence: 32,
			resumeFromStepId: null,
		});
		expect([...mutations.entries()]).toEqual([
			['stripe', 1],
			['email', 1],
		]);
		expect(receipts.size).toBe(15);
		expect(inputCalls.size).toBe(15);
		expect([...inputCalls.values()].every((n) => n === 1)).toBe(true);
		expect(await service.update(replacement, { runId: id })).toMatchObject({
			status: 'completed',
			completedSteps: 15,
		});
		const journal = await service.journal(owner, id);
		expect(verifyDurableJournal(tenantId, id, journal.events)).toEqual({
			sequence: 32,
			tailHash: journal.tailHash,
		});
		expect(journal.events.filter((e) => e.kind === 'step_completed')).toHaveLength(15);
		const projection = await service.projection(owner, id);
		expect(projection).toMatchObject({
			runId: id,
			status: 'completed',
			sequence: 32,
			tailHash: journal.tailHash,
		});
		expect(projection.completedStepIds).toEqual(
			Array.from({ length: 15 }, (_, index) => 'step-' + String(index + 1).padStart(2, '0')),
		);
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, id)).toBeNull();
		const tampered = journal.events.map((e, i) =>
			i === 4 ? { ...e, eventHash: 'b'.repeat(64) } : e,
		);
		expect(() => verifyDurableJournal(tenantId, id, tampered)).toThrow();
	});
});
