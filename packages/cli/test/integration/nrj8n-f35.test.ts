import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	AutonomousAgentService,
	agentDigest,
	signAgentPlan,
	signAgentStep,
	type AutonomousAgentAuthority,
	type VerifiedAgentProfile,
	type AgentPlanReceipt,
	type AgentStepReceipt,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
describe('F35 real PostgreSQL bounded signed DAG execution', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('reserves real caps, schedules exact dependencies, gates approval and recovers unknown native operations', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			peer = { tenantId, actorId: 'peer' },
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
			}),
			fixture = '"f35_provider_' + randomUUID().replaceAll('-', '') + '"',
			named = (n: string) => '"' + (prefix + n).replaceAll('"', '""') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(operation_id CHAR(64) PRIMARY KEY,receipt JSONB NOT NULL,signature CHAR(128) NOT NULL)`,
		);
		try {
			const planner = generateKeyPairSync('ed25519'),
				executor = generateKeyPairSync('ed25519'),
				approvalDigest = agentDigest('exact-approval-fixture');
			let planCalls = 0,
				stepCalls = 0,
				lostPlan = true,
				lostStep = true,
				unknownStep = false,
				approved = false;
			const persist = async (
				op: string,
				receipt: AgentPlanReceipt | AgentStepReceipt,
				signature: string,
			) =>
				await db.query(
					`INSERT INTO ${fixture}(operation_id,receipt,signature) VALUES($1,$2::jsonb,$3)`,
					[op, JSON.stringify(receipt), signature],
				);
			const authority: AutonomousAgentAuthority = {
				authorize: async (p, w, ref) =>
					await Promise.resolve(
						p.tenantId === tenantId &&
							p.actorId === 'owner' &&
							w === 'workspace' &&
							ref === 'profile',
					),
				resolveProfile: async (p, i) =>
					await Promise.resolve<VerifiedAgentProfile>({
						tenantId: p.tenantId,
						actorId: p.actorId,
						workspaceId: i.workspaceId,
						profileRef: i.profileRef,
						policyRevision: 'policy-v1',
						goalRef: i.goalRef,
						goalDigest: agentDigest(i.goalRef),
						planningCapMicros: 50,
						budgetCeilingMicros: 500,
						stepCeiling: 5,
						tools: [
							{ toolRef: 'read-tool', mode: 'read', maxCostMicros: 100 },
							{ toolRef: 'approved-tool', mode: 'approval-required', maxCostMicros: 200 },
						],
					}),
				authorizeWorkerPrincipal: async (p) =>
					await Promise.resolve(p.tenantId === tenantId && p.actorId === 'worker'),
				authorizeWorker: async (p, profile) =>
					await Promise.resolve(p.tenantId === profile.tenantId && p.actorId === 'worker'),
				resolveSigner: async (p, k, purpose) =>
					await Promise.resolve(
						purpose === 'plan' && k === 'planner'
							? planner.publicKey
							: purpose === 'step' && k === 'executor'
								? executor.publicKey
								: null,
					),
				lookupPlan: async (p, profile, binding) => {
					const row = (
						await db.query<{ receipt: AgentPlanReceipt; signature: string }>(
							`SELECT receipt,signature FROM ${fixture} WHERE operation_id=$1`,
							[binding],
						)
					).rows[0];
					return row ? { state: 'found', ...row } : { state: 'absent' };
				},
				planIdempotent: async (p, profile, binding, max, cap) => {
					planCalls++;
					expect(cap).toBe(50);
					expect(max).toBeLessThanOrEqual(5);
					const receipt: AgentPlanReceipt = {
						binding,
						keyId: 'planner',
						plannerRef: 'r38-fixture',
						planningCostMicros: 25,
						steps: [
							{
								id: 'read',
								toolRef: 'read-tool',
								dependsOn: profile.goalRef === 'bad' ? ['mutate'] : [],
								inputRef: 'input-read',
								inputDigest: agentDigest('read-input'),
							},
							{
								id: 'mutate',
								toolRef: 'approved-tool',
								dependsOn: ['read'],
								inputRef: 'input-mutate',
								inputDigest: agentDigest('mutate-input'),
							},
						],
					};
					const signature = signAgentPlan(receipt, planner.privateKey);
					await persist(binding, receipt, signature);
					if (lostPlan) {
						lostPlan = false;
						throw Error('planner acknowledgement lost');
					}
					return { receipt, signature };
				},
				authorizeStep: async (p, profile, step) =>
					await Promise.resolve(
						step.mode === 'approval-required'
							? approved
								? { state: 'allowed' as const, approvalDigest }
								: { state: 'pending' as const, approvalDigest: null }
							: { state: 'allowed' as const, approvalDigest: null },
					),
				lookupStep: async (p, profile, step, binding, operationId) => {
					if (unknownStep) return { state: 'unknown' };
					const row = (
						await db.query<{ receipt: AgentStepReceipt; signature: string }>(
							`SELECT receipt,signature FROM ${fixture} WHERE operation_id=$1`,
							[operationId],
						)
					).rows[0];
					return row ? { state: 'found', ...row } : { state: 'absent' };
				},
				executeStepIdempotent: async (
					p,
					profile,
					step,
					binding,
					operationId,
					approval,
					dependencies,
				) => {
					stepCalls++;
					if (step.id === 'mutate') {
						expect(approval).toBe(approvalDigest);
						expect(dependencies).toEqual([
							{
								stepId: 'read',
								outputRef: 'output-read',
								outputDigest: agentDigest('read-output'),
							},
						]);
					} else expect(dependencies).toEqual([]);
					const receipt: AgentStepReceipt = {
						binding,
						operationId,
						keyId: 'executor',
						stepId: step.id,
						outcome: 'completed',
						costMicros: step.id === 'read' ? 50 : 120,
						outputRef: 'output-' + step.id,
						outputDigest: agentDigest(step.id + '-output'),
						spinUpMs: 15,
					};
					const signature = signAgentStep(receipt, executor.privateKey);
					await persist(operationId, receipt, signature);
					if (lostStep) {
						lostStep = false;
						throw Error('executor acknowledgement lost');
					}
					return { receipt, signature };
				},
			};
			const svc = new AutonomousAgentService(db, coordinator, authority),
				input = {
					workspaceId: 'workspace',
					profileRef: 'profile',
					goalRef: 'goal',
					maxSteps: 5,
					maxBudgetMicros: 400,
				};
			await expect(svc.create(owner, 'fake', { ...input, simulatedSpinUpMs: 1 })).rejects.toThrow();
			await expect(
				svc.create(owner, 'low', { ...input, maxBudgetMicros: 10 }),
			).rejects.toMatchObject({ code: 'AGENT_PROFILE_SCOPE' });
			await expect(svc.create(other, 'cross', input)).rejects.toMatchObject({
				code: 'AGENT_ACCESS_DENIED',
			});
			const id = (await svc.create(owner, 'create', input)).result.id;
			expect((await svc.create(owner, 'create', input)).deduplicated).toBe(true);
			expect(await svc.getById(owner, id)).toMatchObject({
				state: 'planning',
				spentMicros: 0,
				reservedMicros: 50,
			});
			await expect(svc.getById(other, id)).rejects.toMatchObject({ code: 'AGENT_NOT_FOUND' });
			await expect(svc.getById(peer, id)).rejects.toMatchObject({ code: 'AGENT_NOT_FOUND' });
			await expect(svc.planNext(owner)).rejects.toMatchObject({ code: 'AGENT_WORKER_DENIED' });
			const ready = async (topic: string) =>
				await db.query(
					`UPDATE ${named('nrj8n_mutation_outbox')} SET available_at=clock_timestamp() WHERE tenant_id=$1 AND topic=$2 AND delivered_at IS NULL`,
					[tenantId, topic],
				);
			await expect(svc.planNext(worker)).rejects.toThrow('acknowledgement lost');
			expect(planCalls).toBe(1);
			expect(await svc.getById(owner, id)).toMatchObject({ state: 'planning', reservedMicros: 50 });
			await ready('nrj8n.f35.plan');
			await svc.planNext(worker);
			expect(planCalls).toBe(1);
			expect(await svc.getById(owner, id)).toMatchObject({
				state: 'running',
				spentMicros: 25,
				reservedMicros: 100,
			});
			unknownStep = true;
			await expect(svc.stepNext(worker)).rejects.toMatchObject({ code: 'AGENT_STEP_UNKNOWN' });
			unknownStep = false;
			expect(stepCalls).toBe(0);
			await ready('nrj8n.f35.step');
			await expect(svc.stepNext(worker)).rejects.toThrow('acknowledgement lost');
			expect(stepCalls).toBe(1);
			await ready('nrj8n.f35.step');
			await svc.stepNext(worker);
			expect(stepCalls).toBe(1);
			expect(await svc.getById(owner, id)).toMatchObject({
				state: 'running',
				spentMicros: 75,
				reservedMicros: 200,
				completedStepCount: 1,
			});
			expect(await svc.stepNext(worker)).toMatchObject({ state: 'waiting_approval' });
			expect(stepCalls).toBe(1);
			expect(await svc.getById(owner, id)).toMatchObject({
				state: 'waiting_approval',
				spentMicros: 75,
				reservedMicros: 200,
			});
			approved = true;
			await ready('nrj8n.f35.step');
			await svc.stepNext(worker);
			expect(stepCalls).toBe(2);
			expect(await svc.getById(owner, id)).toMatchObject({
				state: 'completed',
				spentMicros: 195,
				reservedMicros: 0,
				completedStepCount: 2,
			});
			await expect(
				svc.update(owner, id, 'fake-spend', { version: 4, action: 'halt', spentBudgetUsd: 0 }),
			).rejects.toThrow();
			await expect(
				db.query(
					`UPDATE ${named('nrj8n_autonomous_agent_runs_f35')} SET spent_micros=0,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[tenantId, id],
				),
			).rejects.toThrow();
			const bad = (await svc.create(owner, 'bad', { ...input, goalRef: 'bad' })).result.id;
			await svc.planNext(worker);
			expect(await svc.getById(owner, bad)).toMatchObject({
				state: 'halted',
				spentMicros: 25,
				reservedMicros: 0,
				haltReason: 'invalid_plan',
			});
			expect(stepCalls).toBe(2);
			const cancelled = (await svc.create(owner, 'cancel', { ...input, goalRef: 'cancel' })).result
				.id;
			await svc.update(owner, cancelled, 'halt', { version: 1, action: 'halt' });
			await svc.planNext(worker);
			expect(await svc.getById(owner, cancelled)).toMatchObject({
				state: 'halted',
				spentMicros: 0,
				reservedMicros: 0,
				haltReason: 'halt_requested',
			});
			expect(planCalls).toBe(2);
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	});
});
