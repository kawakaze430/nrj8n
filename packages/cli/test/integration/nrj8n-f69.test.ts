import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomUUID, generateKeyPairSync, sign } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	MultiAgentConsensusService,
	branchSigningBytes,
	consensusDigest,
	type ConsensusAuthority,
	type ConsensusPlan,
	type BranchReceipt,
} from 'n8n-core';

describe('F69 durable signed parallel branches and critic gate', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('runs actual parallel adapter calls, rejects invalid output and requires exact candidate critic approval', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' };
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
		const contract = {
			type: 'object' as const,
			properties: {
				amount: { type: 'integer' as const, minimum: 0 },
				approved: { type: 'boolean' as const },
			},
			required: ['amount', 'approved'],
			additionalProperties: false as const,
		};
		const agents = [
			{ agentId: 'extractor', role: 'extractor' as const },
			{ agentId: 'verifier', role: 'verifier' as const },
			{ agentId: 'specialist', role: 'specialist' as const },
		];
		const plans = new Map<string, ConsensusPlan>();
		const configure = (executionId: string, mode: ConsensusPlan['mode']) => {
			const input = { workflowId: 'workflow', executionId, nodeId: 'node' };
			plans.set(executionId, {
				...input,
				tenantId,
				policyVersion: 'policy-v1',
				inputRef: 'encrypted-input-ref',
				inputDigest: 'a'.repeat(64),
				mode,
				agents:
					mode === 'critic_pass'
						? [...agents, { agentId: 'critic', role: 'policy_critic' }]
						: agents,
				verdicts: ['accept', 'reject'],
				contract,
			});
			return input;
		};
		type Result = { receipt: BranchReceipt; output: unknown };
		const saved = new Map<string, Result>(),
			invocations: string[] = [];
		let active = 0,
			peak = 0;
		let blocked = false,
			forged = false,
			invalid = false,
			disagree = false,
			criticReject = false;
		const authority: ConsensusAuthority = {
			authorize: async (p, workflowId) => p.tenantId === tenantId && workflowId === 'workflow',
			readPlan: async (_p, input) => plans.get(input.executionId) ?? null,
			lookupBranch: async (_p, request) => {
				if (blocked) return { state: 'unknown' };
				const result = saved.get(request.operationId);
				return result ? { state: 'found', result } : { state: 'absent' };
			},
			resolveSigner: async () => signer.publicKey,
			executeBranch: async (_p, request) => {
				active++;
				peak = Math.max(peak, active);
				invocations.push(request.operationId);
				try {
					await sleep(25);
					const critical = request.role === 'policy_critic';
					if (critical) {
						expect(request.candidateDigest).toMatch(/^[a-f0-9]{64}$/);
						expect(request.candidateRef).toBe('output-extractor');
					}
					const output = critical
						? { approved: !criticReject, candidateDigest: request.candidateDigest }
						: {
								amount: invalid
									? 'not-integer'
									: disagree && request.agentId !== 'extractor'
										? 20
										: 10,
								approved: true,
							};
					const verdict = critical ? (criticReject ? 'reject' : 'pass') : 'accept';
					const base = {
						tenantId,
						workflowId: request.workflowId,
						executionId: request.executionId,
						runId: request.runId,
						operationId: request.operationId,
						agentId: request.agentId,
						role: request.role,
						contractDigest: request.contractDigest,
						inputDigest: request.inputDigest,
						candidateDigest: request.candidateDigest,
						verdict,
						outputDigest: consensusDigest(output),
						outputRef: 'output-' + request.agentId,
						receiptId: 'receipt-' + request.operationId,
						keyId: 'fixture-key',
					};
					const receipt = {
						...base,
						signatureHex: forged
							? '0'.repeat(128)
							: sign(null, branchSigningBytes(base), signer.privateKey).toString('hex'),
					};
					const result = { receipt, output };
					saved.set(request.operationId, result);
					return result;
				} finally {
					active--;
				}
			},
		};
		const service = new MultiAgentConsensusService(db, coordinator, authority);
		const input = configure('majority', 'majority_vote');
		await expect(
			service.create({ ...owner, tenantId: randomUUID() }, 'denied', input),
		).rejects.toMatchObject({ code: 'CONSENSUS_FORBIDDEN' });
		const both = await Promise.all([
			service.create(owner, 'one', input),
			service.create(owner, 'one', input),
		]);
		expect(both[0].id).toBe(both[1].id);
		const id = both[0].id;
		expect(both[0]).toMatchObject({ status: 'pending', allowDownstream: false });
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId,
			eventKey: 'unrelated',
			topic: 'unrelated',
			payload: { ok: true },
		});
		const good = await service.dispatch(worker);
		expect(good).toMatchObject({
			status: 'consensus_reached',
			allowDownstream: true,
			winner: { agentId: 'extractor', verdict: 'accept', outputRef: 'output-extractor' },
		});
		expect(peak).toBe(3);
		expect(invocations).toHaveLength(3);
		expect((await service.update(worker, { runId: id })).status).toBe('consensus_reached');
		expect(invocations).toHaveLength(3);
		expect(await service.getById({ ...worker, tenantId: randomUUID() }, id)).toBeNull();
		expect(
			await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30, 'nrj8n.consensus.admitted'),
		).toHaveLength(1);
		expect(await new PostgresNrj8nOutbox(db).claim(tenantId, 1, 30, 'unrelated')).toHaveLength(1);
		invalid = true;
		const bad = await service.create(owner, 'invalid', configure('invalid', 'majority_vote'));
		expect(await service.update(worker, { runId: bad.id })).toMatchObject({
			status: 'quarantined',
			allowDownstream: false,
			failureCode: 'CONSENSUS_BRANCH_INVALID',
		});
		invalid = false;
		forged = true;
		const unsigned = await service.create(
			owner,
			'unsigned',
			configure('unsigned', 'majority_vote'),
		);
		expect(await service.update(worker, { runId: unsigned.id })).toMatchObject({
			status: 'quarantined',
			allowDownstream: false,
			failureCode: 'CONSENSUS_BRANCH_INVALID',
		});
		forged = false;
		disagree = true;
		const unanim = await service.create(owner, 'unanim', configure('unanim', 'unanimous'));
		expect(await service.update(worker, { runId: unanim.id })).toMatchObject({
			status: 'quarantined',
			failureCode: 'CONSENSUS_NOT_REACHED',
		});
		disagree = false;
		criticReject = true;
		const critic = await service.create(
			owner,
			'critic-reject',
			configure('critic-reject', 'critic_pass'),
		);
		expect(await service.update(worker, { runId: critic.id })).toMatchObject({
			status: 'quarantined',
			failureCode: 'CONSENSUS_CRITIC_REJECTED',
			winner: null,
			allowDownstream: false,
		});
		criticReject = false;
		const approved = await service.create(
			owner,
			'critic-pass',
			configure('critic-pass', 'critic_pass'),
		);
		expect(await service.update(worker, { runId: approved.id })).toMatchObject({
			status: 'consensus_reached',
			allowDownstream: true,
			version: 3,
		});
		const unknown = await service.create(owner, 'unknown', configure('unknown', 'majority_vote'));
		const count = invocations.length;
		blocked = true;
		await expect(service.update(worker, { runId: unknown.id })).rejects.toMatchObject({
			code: 'CONSENSUS_DELIVERY_UNKNOWN',
		});
		expect(invocations).toHaveLength(count);
		expect(await service.getById(owner, unknown.id)).toMatchObject({
			status: 'pending',
			allowDownstream: false,
		});
		blocked = false;
		expect(await service.update(worker, { runId: unknown.id })).toMatchObject({
			status: 'consensus_reached',
		});
	});
});
