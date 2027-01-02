import { createTeamProject, linkUserToProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { vi } from 'vitest';
import {
	AgentHandoffService,
	handoffRuntimeDigest,
	handoffRuntimeKeyId,
	signHandoffRuntimeProof,
	verifyHandoffRuntimeProof,
	type HandoffSuspendProof,
	type HandoffRuntimeScope,
	type HandoffRuntimeReceipt,
	type AgentHandoffPayload,
	createAgentHandoffTransaction,
	createNrj8nQueryExecutor,
	decideAgentHandoffTransaction,
	Nrj8nMutationCoordinator,
	PostgresBatch11FeatureRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
} from 'n8n-core';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const testServer = setupTestServer({
	endpointGroups: ['nrj8n-agent-handoff'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));

const input = {
	agentSessionId: 'f51-agent',
	microVmId: 'f51-microvm',
	sourceSystem: 'r38_open_jarvis' as const,
	checkpointStateJson: '{"step":2,"secret":"not-in-read-response"}',
	expectedWaitMinutes: 10080,
	multiStageApproval: false,
	approvalChannel: 'web' as const,
	callbackUrl: 'https://r38.example.test/callback',
};
const route = (projectId: string) => `/nrj8n/projects/${projectId}/agent-checkpoint-handoffs`;

describe('F51 native handoff API', () => {
	it('enforces authenticated project scope and denies spoofed identity headers', async () => {
		const [member, stranger, owner] = await Promise.all([
			createMember(),
			createMember(),
			createOwner(),
		]);
		const project = await createTeamProject(undefined, member);
		expect((await testServer.authlessAgent.get(route(project.id))).status).toBe(401);
		expect((await testServer.authAgentFor(stranger).get(route(project.id))).status).toBe(403);
		const spoofed = await testServer
			.authAgentFor(owner)
			.get(route(project.id))
			.set('x-tenant-id', 'spoofed');
		expect(spoofed.status).toBe(403);
	});

	it('commits one handoff and one resume intent without persisting a raw signature', async () => {
		const owner = await createOwner();
		const [project, other] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, owner),
		]);
		const agent = testServer.authAgentFor(owner);
		const dataSource = Container.get(DataSource);
		if (dataSource.options.type !== 'postgres') {
			const unavailable = await agent
				.post(route(project.id))
				.set('Idempotency-Key', 'create')
				.send(input);
			expect(unavailable.status).toBe(503);
			return;
		}

		const responses = await Promise.all(
			Array.from(
				{ length: 4 },
				async () =>
					await testServer
						.authAgentFor(owner)
						.post(route(project.id))
						.set('Idempotency-Key', 'create')
						.send(input),
			),
		);
		expect(responses.filter((response) => response.status === 201)).toHaveLength(1);
		expect(responses.filter((response) => response.status === 200)).toHaveLength(3);
		const id = String(responses[0].body.data.id);
		const token = String(responses[0].body.data.callbackTokenSignature);
		expect(token).toMatch(/^[a-f0-9]{64}$/);
		expect(new Set(responses.map((response) => response.body.data.id)).size).toBe(1);
		expect(
			new Set(responses.map((response) => response.body.data.callbackTokenSignature)).size,
		).toBe(1);
		const read = await agent.get(`${route(project.id)}/${id}`);
		expect(read.status).toBe(200);
		expect(read.body.data).not.toHaveProperty('callbackTokenSignature');
		expect(read.body.data).not.toHaveProperty('encryptedCheckpoint');
		expect(read.body.data.idleVmMinutesBurned).toBeNull();
		expect((await agent.get(`${route(other.id)}/${id}`)).status).toBe(404);
		expect(JSON.stringify(read.body.data)).not.toContain('not-in-read-response');

		const decision = {
			version: 1,
			resumeAction: 'approve_and_resume',
			callbackTokenSignature: token,
		};
		const invalid = await agent
			.post(`${route(project.id)}/${id}/decision`)
			.set('Idempotency-Key', 'bad-decision')
			.send({ ...decision, callbackTokenSignature: '0'.repeat(64) });
		expect(invalid.status).toBe(403);
		const approved = await agent
			.post(`${route(project.id)}/${id}/decision`)
			.set('Idempotency-Key', 'approve')
			.send(decision);
		expect(approved.status).toBe(200);
		expect(approved.body.data.status).toBe('resume_requested');
		const replay = await agent
			.post(`${route(project.id)}/${id}/decision`)
			.set('Idempotency-Key', 'approve')
			.send(decision);
		expect(replay.body.data.deduplicated).toBe(true);
		const latest = await agent.get(`${route(project.id)}/${id}`);
		expect(latest.body.data.resumedAt).toBeNull();
		expect(latest.body.data.idleVmMinutesBurned).toBeNull();

		const runner = dataSource.createQueryRunner();
		try {
			await runner.connect();
			const db = createNrj8nQueryExecutor(runner, Container.get(DatabaseConfig).tablePrefix);
			const repo = new PostgresBatch11FeatureRepository<AgentHandoffPayload>(
				db,
				'nrj8n_agent_checkpoint_handoffs_f51',
			);
			const stored = await repo.findById(project.id, id);
			expect(stored?.payload.status).toBe('resume_requested');
			expect(JSON.stringify(stored?.payload)).not.toContain(token);
			expect(JSON.stringify(stored?.payload)).not.toContain('not-in-read-response');
			expect(await new PostgresUsageLedgerRepository(db).listByTenant(project.id)).toHaveLength(2);
			const events = await new PostgresNrj8nOutbox(db).claim(project.id);
			expect(events.map((event) => event.topic).sort()).toEqual([
				'nrj8n.agent-handoff.approval',
				'nrj8n.agent-handoff.resume',
			]);
			await expect(repo.deleteById(project.id, id)).rejects.toThrow(
				'Pending agent handoff cannot be deleted',
			);
		} finally {
			await runner.release();
		}
	});

	it('simulates a seven-day approval wait with two distinct reviewers in PostgreSQL', async () => {
		const dataSource = Container.get(DataSource);
		if (dataSource.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(dataSource.options.type);
			return;
		}
		const project = await createTeamProject();
		const creator = { tenantId: project.id, actorId: 'creator' };
		const first = { tenantId: project.id, actorId: 'reviewer-a' };
		const second = { tenantId: project.id, actorId: 'reviewer-b' };
		let now = Date.UTC(2027, 0, 1);
		const keys = {
			signingSecret: 'independent-signing-material-for-pg-test',
			encryptionKey: Buffer.alloc(32, 33),
			clock: () => now,
		};
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: dataSource.options.type,
			createRunner: () => dataSource.createQueryRunner(),
			tablePrefix: prefix,
		});
		const created = await createAgentHandoffTransaction(
			coordinator,
			creator,
			'wait',
			{ ...input, multiStageApproval: true },
			keys,
		);
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const queryRunner = dataSource.createQueryRunner();
					try {
						return await queryRunner.query(sql, params, useStructuredResult);
					} finally {
						await queryRunner.release();
					}
				},
			},
			prefix,
		);
		{
			const repo = new PostgresBatch11FeatureRepository<AgentHandoffPayload>(
				db,
				'nrj8n_agent_checkpoint_handoffs_f51',
			);
			const row = await repo.findById(project.id, created.result.handoffId);
			if (!row) throw new Error('Handoff missing');
			const service = new AgentHandoffService(
				repo,
				new PostgresUsageLedgerRepository(db),
				keys.signingSecret,
				keys.encryptionKey,
				keys.clock,
			);
			expect(JSON.parse(service.decryptCheckpoint(row))).toEqual(
				JSON.parse(input.checkpointStateJson),
			);
			const token = service.issueCallbackToken(creator, row);
			if (!token) throw new Error('Expected callback token');
			now += 7 * 24 * 60 * 60 * 1000;
			const stage = await decideAgentHandoffTransaction(
				coordinator,
				first,
				'stage-1',
				row.id,
				{
					version: 1,
					resumeAction: 'approve_and_resume',
					callbackTokenSignature: token,
				},
				keys,
			);
			expect(stage.result.status).toBe('suspended');
			await expect(
				decideAgentHandoffTransaction(
					coordinator,
					first,
					'repeat',
					row.id,
					{
						version: 2,
						resumeAction: 'approve_and_resume',
						callbackTokenSignature: token,
					},
					keys,
				),
			).rejects.toMatchObject({ code: 'HANDOFF_DUPLICATE_APPROVER' });
			const final = await decideAgentHandoffTransaction(
				coordinator,
				second,
				'stage-2',
				row.id,
				{
					version: 2,
					resumeAction: 'approve_and_resume',
					callbackTokenSignature: token,
				},
				keys,
			);
			expect(final.result.status).toBe('resume_requested');
			expect(final.result.approvals).toBe(2);
			const stored = await repo.findById(project.id, row.id);
			expect(stored?.payload.idleVmMinutesBurned).toBeNull();
			expect(stored?.payload.resumedAt).toBeNull();
			expect(await new PostgresUsageLedgerRepository(db).listByTenant(project.id)).toHaveLength(3);
		}
	});
});

const providerPin = (k: KeyObject) => ({
	keyId: handoffRuntimeKeyId(k),
	pem: k.export({ type: 'spki', format: 'pem' }).toString(),
	expiresAtMs: Date.now() + 10 * 24 * 60 * 60 * 1000,
});
describe('F51 verified R38/R40 native stopped-checkpoint handoff and callback recovery', () => {
	it('requires signed VM stop, assigned human votes and measured receipt; never restores twice', async () => {
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const [owner, a, b, unassigned] = await Promise.all([
			createOwner(),
			createMember(),
			createMember(),
			createMember(),
		]);
		const project = await createTeamProject(undefined, owner);
		await Promise.all(
			[a, b, unassigned].map(
				async (person) => await linkUserToProject(person, project, 'project:admin'),
			),
		);
		const principal = { tenantId: project.id, actorId: owner.id },
			r38 = generateKeyPairSync('ed25519'),
			transport = generateKeyPairSync('ed25519'),
			receiptSigner = generateKeyPairSync('ed25519'),
			callback = generateKeyPairSync('ed25519'),
			r38Pin = providerPin(r38.publicKey),
			transportPin = providerPin(transport.publicKey),
			receiptPin = providerPin(receiptSigner.publicKey);
		const envs = [
				'NRJ8N_F51_RUNTIME',
				'F51_TEST_CALLBACK',
				'F51_TEST_REGISTER',
				'F51_TEST_PROVIDER',
			] as const,
			original = new Map(envs.map((k) => [k, process.env[k]]));
		try {
			process.env.F51_TEST_CALLBACK = callback.privateKey
				.export({ format: 'pem', type: 'pkcs8' })
				.toString();
			process.env.F51_TEST_REGISTER = 'r38-registration-token-'.repeat(3);
			process.env.F51_TEST_PROVIDER = 'r38-runtime-token-'.repeat(3);
			const now = Date.now(),
				stoppedAt = now - 7 * 24 * 60 * 60 * 1000;
			const body = {
				principal,
				sourceSystem: 'r38_open_jarvis' as const,
				agentSessionId: 'session-42',
				microVmId: 'firecracker-42',
				checkpointRef: 'r38:checkpoint:42',
				checkpointArtifactSha256: 'a'.repeat(64),
				revision: 'b'.repeat(64),
				suspendedAtMs: stoppedAt - 100,
				vmStoppedAtMs: stoppedAt,
				vmStopped: true as const,
				keyId: r38Pin.keyId,
				expiresAtMs: now + 120000,
			};
			const cancelBody = {
				...body,
				agentSessionId: 'session-43',
				microVmId: 'firecracker-43',
				checkpointRef: 'r38:checkpoint:43',
				checkpointArtifactSha256: 'c'.repeat(64),
				revision: 'd'.repeat(64),
				suspendedAtMs: now - 10000,
				vmStoppedAtMs: now - 9000,
			};
			const proof: HandoffSuspendProof = {
					body,
					signature: signHandoffRuntimeProof('nrj8n-f51-suspend-v1', body, r38.privateKey),
				},
				cancelProof: HandoffSuspendProof = {
					body: cancelBody,
					signature: signHandoffRuntimeProof('nrj8n-f51-suspend-v1', cancelBody, r38.privateKey),
				};
			const bind = (checkpoint: typeof body, wait: number, requiredApprovals: number) => ({
				principal,
				sourceSystem: checkpoint.sourceSystem,
				agentSessionId: checkpoint.agentSessionId,
				microVmId: checkpoint.microVmId,
				revision: checkpoint.revision,
				registerTokenEnv: 'F51_TEST_REGISTER',
				runtimeTokenEnv: 'F51_TEST_PROVIDER',
				workerActorIds: [owner.id],
				approverIds: [a.id, b.id],
				expectedWaitMinutes: wait,
				multiStageApproval: requiredApprovals > 1,
				requiredApprovals,
				approvalChannel: 'web',
			});
			const binding = bind(body, 10080, 2),
				cancelBinding = bind(cancelBody, 60, 1);
			process.env.NRJ8N_F51_RUNTIME = JSON.stringify({
				callbackPrivateKeyEnv: 'F51_TEST_CALLBACK',
				providers: [
					{
						sourceSystem: 'r38_open_jarvis',
						base: 'https://r38.example.test/bridge',
						suspendKeys: [r38Pin],
						transportKeys: [transportPin],
						receiptKeys: [receiptPin],
					},
				],
				bindings: [binding, cancelBinding],
			});
			const root = '/r03/v1/workflows',
				path = root + '/' + project.id + '/handoffs',
				dispatch = root + '/' + project.id + '/dispatch',
				ownerAgent = testServer.authAgentFor(owner, { noRest: true }),
				reviewerA = testServer.authAgentFor(a, { noRest: true }),
				reviewerB = testServer.authAgentFor(b, { noRest: true }),
				stranger = testServer.authAgentFor(unassigned, { noRest: true }),
				register = async (wire: object) =>
					await testServer.restlessAgent
						.post(root + '/suspend-handoff')
						.set('Authorization', 'Bearer ' + process.env.F51_TEST_REGISTER)
						.send(wire);
			expect(
				(await register({ ...proof, body: { ...body, checkpointArtifactSha256: 'e'.repeat(64) } }))
					.status,
			).toBe(403);
			expect((await register({ ...proof, body: { ...body, vmStopped: false } })).status).toBe(400);
			expect(
				(
					await testServer.restlessAgent
						.post(root + '/suspend-handoff')
						.set('Authorization', 'Bearer ' + 'wrong'.repeat(10))
						.send(proof)
				).status,
			).toBe(403);
			const registered = await Promise.all([register(proof), register(proof)]);
			for (const result of registered) expect(result.status, JSON.stringify(result.body)).toBe(200);
			const id = registered[0].body.handoffId as string;
			expect(registered[1].body.handoffId).toBe(id);
			expect(registered[0].body.status).toBe('suspended');
			expect(registered[0].body.vmStoppedAtMs).toBe(stoppedAt);
			expect(JSON.stringify(registered[0].body)).not.toContain('checkpointRef');
			const list = await reviewerA.get(path);
			expect(list.status, JSON.stringify(list.body)).toBe(200);
			expect(list.body.data.entries).toHaveLength(1);
			expect(list.body.data.nextCursor).toBeNull();
			expect((await stranger.get(path)).body.data.entries).toEqual([]);
			expect((await reviewerA.get(path + '?after=' + id)).body.data.entries).toEqual([]);
			expect((await reviewerA.get(path + '?after=not-a-cursor')).status).toBe(400);
			const pending = await reviewerA.get(path + '/' + id);
			expect(pending.status).toBe(200);
			expect(pending.body.data).toMatchObject({
				status: 'suspended',
				idleVmMinutesBurned: null,
				receiptStatus: null,
				approvals: 0,
				canApprove: true,
				canCancel: true,
				ownApproval: false,
			});
			expect((await ownerAgent.get(path + '/' + id)).body.data).toMatchObject({
				canApprove: false,
				canCancel: false,
			});
			const vote = { version: 1, resumeAction: 'approve_and_resume' };
			expect(
				(
					await stranger
						.post(path + '/' + id + '/decision')
						.set('Idempotency-Key', 'unassigned')
						.send(vote)
				).status,
			).toBe(403);
			expect(
				(
					await ownerAgent
						.post(path + '/' + id + '/decision')
						.set('Idempotency-Key', 'owner_not_approver')
						.send(vote)
				).status,
			).toBe(403);
			expect(
				(
					await reviewerA
						.post(path + '/' + id + '/decision')
						.set('Idempotency-Key', 'forged-token')
						.send({ ...vote, callbackTokenSignature: 'a'.repeat(64) })
				).status,
			).toBe(400);
			const first = await reviewerA
				.post(path + '/' + id + '/decision')
				.set('Idempotency-Key', 'vote-a')
				.send(vote);
			expect(first.status, JSON.stringify(first.body)).toBe(200);
			expect(first.body.data.result).toMatchObject({
				status: 'suspended',
				version: 2,
				approvals: 1,
			});
			expect(
				(
					await reviewerA
						.post(path + '/' + id + '/decision')
						.set('Idempotency-Key', 'double-vote')
						.send({ ...vote, version: 2 })
				).status,
			).toBe(409);
			expect((await reviewerA.get(path + '/' + id)).body.data).toMatchObject({
				canApprove: false,
				canCancel: true,
				ownApproval: true,
			});
			const final = await reviewerB
				.post(path + '/' + id + '/decision')
				.set('Idempotency-Key', 'vote-b')
				.send({ ...vote, version: 2 });
			expect(final.status, JSON.stringify(final.body)).toBe(200);
			expect(final.body.data.result).toMatchObject({
				status: 'resume_requested',
				version: 3,
				approvals: 2,
			});
			expect((await reviewerA.get(path + '/' + id)).body.data).toMatchObject({
				idleVmMinutesBurned: null,
				canApprove: false,
				canCancel: false,
			});
			const cancelled = await register(cancelProof);
			expect(cancelled.status, JSON.stringify(cancelled.body)).toBe(200);
			const cancelId = cancelled.body.handoffId as string;
			expect(
				(
					await reviewerA
						.post(path + '/' + cancelId + '/decision')
						.set('Idempotency-Key', 'cancel')
						.send({ version: 1, resumeAction: 'cancel_checkpoint' })
				).body.data.result.status,
			).toBe('cancelled');
			let mode: 'unknown' | 'unsafe' | 'lost' | 'forged' | 'normal' = 'unknown',
				restores = 0,
				cancels = 0;
			const receipts = new Map<string, { receipt: HandoffRuntimeReceipt; signature: string }>();
			vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
				const uri = new URL(
						typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
					),
					purpose = uri.pathname.replace('/bridge/', '');
				expect(uri.hostname).toBe('r38.example.test');
				expect(init?.redirect).toBe('error');
				expect(new Headers(init?.headers).get('Authorization')).toBe(
					'Bearer ' + process.env.F51_TEST_PROVIDER,
				);
				if (typeof init?.body !== 'string') throw Error('Missing runtime request.');
				const envelope = JSON.parse(init.body) as {
					principal: unknown;
					request:
						| HandoffRuntimeScope
						| {
								scope: HandoffRuntimeScope;
								token: {
									body: {
										principal: unknown;
										scope: HandoffRuntimeScope;
										approvalDigest: string;
										expiresAtMs: number;
										keyId: string;
									};
									signature: string;
								};
						  };
				};
				expect(envelope.principal).toEqual(principal);
				const scope = 'scope' in envelope.request ? envelope.request.scope : envelope.request;
				expect(scope.tenantId).toBe(project.id);
				expect(scope.operationId).toBe(coreOperation(scope));
				expect(scope.checkpointRef).toBe(
					scope.action === 'resume' ? body.checkpointRef : cancelBody.checkpointRef,
				);
				let result: unknown;
				if (purpose === 'handoff/lookup') {
					const prior = receipts.get(scope.operationId);
					result =
						mode === 'unknown'
							? { state: 'unknown' }
							: prior
								? {
										state: 'found',
										receipt: prior.receipt,
										signature: mode === 'forged' ? '0'.repeat(128) : prior.signature,
									}
								: { state: 'absent' };
				} else if (purpose === 'handoff/idempotency') result = { idempotent: mode !== 'unsafe' };
				else if (purpose === 'handoff/callback') {
					if (!('scope' in envelope.request)) throw Error('Missing callback token.');
					const { token } = envelope.request;
					expect(token.body.scope).toEqual(scope);
					expect(token.body.principal).toEqual(principal);
					expect(token.body.keyId).toBe(handoffRuntimeKeyId(callback.publicKey));
					expect(token.body.expiresAtMs).toBeGreaterThan(Date.now());
					expect(token.body.approvalDigest).toMatch(/^[a-f0-9]{64}$/);
					expect(
						verifyHandoffRuntimeProof(
							'nrj8n-f51-callback-v1',
							token.body,
							token.signature,
							callback.publicKey,
						),
					).toBe(true);
					if (receipts.has(scope.operationId)) throw Error('Duplicate VM effect.');
					if (scope.action === 'resume') restores++;
					else cancels++;
					const receipt: HandoffRuntimeReceipt = {
							...scope,
							outcome: scope.action === 'resume' ? 'resumed' : 'cancelled',
							completedAtMs: Date.now(),
							idleVmMinutesBurned: 0,
							keyId: receiptPin.keyId,
						},
						signed = {
							receipt,
							signature: signHandoffRuntimeProof(
								'nrj8n-f51-runtime-receipt-v1',
								receipt,
								receiptSigner.privateKey,
							),
						};
					receipts.set(scope.operationId, signed);
					result = signed;
					if (mode === 'lost')
						throw Error('Lost runtime acknowledgment after actual fixture effect.');
				} else throw Error('Unexpected R38 purpose ' + purpose);
				const b = {
					principal,
					purpose,
					requestDigest: handoffRuntimeDigest(envelope.request),
					keyId: transportPin.keyId,
					expiresAtMs: Date.now() + 30000,
					result,
				};
				return await Promise.resolve(
					new Response(
						JSON.stringify({
							body: b,
							signature: signHandoffRuntimeProof('nrj8n-f51-runtime-v1', b, transport.privateKey),
						}),
					),
				);
			});
			const source = Container.get(DataSource),
				prefix = Container.get(DatabaseConfig).tablePrefix,
				outbox = '"' + (prefix + 'nrj8n_mutation_outbox').replaceAll('"', '""') + '"';
			const ready = async () =>
				await source.query(
					`UPDATE ${outbox} SET available_at=clock_timestamp() WHERE tenant_id=$1 AND topic IN('nrj8n.agent-handoff.resume','nrj8n.agent-handoff.cancel') AND delivered_at IS NULL`,
					[project.id],
				);
			const run = async (action: 'resume' | 'cancel') => {
				await ready();
				return await ownerAgent.post(dispatch).send({ action });
			};
			expect((await run('resume')).status).toBe(503);
			expect(restores).toBe(0);
			mode = 'unsafe';
			expect((await run('resume')).status).toBe(503);
			expect(restores).toBe(0);
			mode = 'lost';
			expect((await run('resume')).status).toBe(503);
			expect(restores).toBe(1);
			mode = 'forged';
			expect((await run('resume')).status).toBe(403);
			expect(restores).toBe(1);
			mode = 'normal';
			const resumed = await run('resume');
			expect(resumed.status, JSON.stringify(resumed.body)).toBe(200);
			expect(resumed.body.data).toMatchObject({
				handoffId: id,
				status: 'resumed',
				idleVmMinutesBurned: 0,
				zeroIdleTargetMet: true,
			});
			expect(restores).toBe(1);
			const read = await reviewerA.get(path + '/' + id);
			expect(read.status, JSON.stringify(read.body)).toBe(200);
			expect(read.body.data).toMatchObject({
				status: 'resumed',
				receiptStatus: 'resumed',
				idleVmMinutesBurned: 0,
				zeroIdleTargetMet: true,
			});
			expect((await run('resume')).body.data).toBeNull();
			const cancel = await run('cancel');
			expect(cancel.status, JSON.stringify(cancel.body)).toBe(200);
			expect(cancel.body.data).toMatchObject({ handoffId: cancelId, status: 'cancelled' });
			expect(cancels).toBe(1);
			expect((await reviewerA.get(path + '/' + cancelId)).body.data).toMatchObject({
				status: 'cancelled',
				receiptStatus: 'cancelled',
				resumedAt: null,
			});
			const receiptTable =
					'"' + (prefix + 'nrj8n_f51_provider_receipts').replaceAll('"', '""') + '"',
				stored = (await source.query(
					`SELECT receipt_json,signature FROM ${receiptTable} WHERE tenant_id=$1`,
					[project.id],
				)) as unknown[];
			expect(stored).toHaveLength(2);
			expect(JSON.stringify(stored)).not.toContain(process.env.F51_TEST_PROVIDER);
			expect(restores).toBe(1);
			expect(cancels).toBe(1);
		} finally {
			for (const k of envs) {
				const value = original.get(k);
				if (value === undefined) delete process.env[k];
				else process.env[k] = value;
			}
			vi.restoreAllMocks();
		}
	}, 90000);
});
function coreOperation(scope: HandoffRuntimeScope) {
	return handoffRuntimeDigest([
		'f51-vm-operation-v1',
		scope.tenantId,
		scope.handoffId,
		scope.checkpointDigestSha256,
		scope.action,
	]);
}
