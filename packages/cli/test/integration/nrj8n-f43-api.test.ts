import { createTeamProject, createWorkflow, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	ErrorReporter,
	canonicalNrj8nJson,
	capabilityOperationId,
	type CapabilityContext,
} from 'n8n-core';
import { createHash, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { vi } from 'vitest';
import { createCredentials } from './shared/db/credentials';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envs = [
		'NRJ8N_F43_AUTHORITY',
		'F43_TEST_ISSUER',
		'F43_TEST_WORKER',
		'F43_TEST_R22',
		'F43_TEST_R08',
	] as const,
	original = new Map(envs.map((n) => [n, process.env[n]]));
const digest = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const pin = (key: KeyObject) => ({
	keyId: createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex'),
	pem: key.export({ format: 'pem', type: 'spki' }).toString(),
	expiresAtMs: Date.now() + 3600000,
});
beforeEach(async () => {
	for (const k of envs) delete process.env[k];
	await testDb.truncate(['CredentialsEntity', 'WorkflowEntity', 'User', 'Project']);
});
afterEach(() => {
	vi.restoreAllMocks();
	for (const k of envs) {
		const value = original.get(k);
		if (value === undefined) delete process.env[k];
		else process.env[k] = value;
	}
});
describe('F43 native R22 + R08 step-scoped action boundary', () => {
	test('rejects prompt-driven adjacent actions and forged authorities, consumes once, signs exact action and never returns broad secrets', async () => {
		await createOwner();
		const [member, stranger] = await Promise.all([createMember(), createMember()]),
			project = await createTeamProject(undefined, member),
			workflow = await createWorkflow({}, project),
			credential = await createCredentials(
				{ name: 'fixture', type: 'stripeApi', data: '' },
				project,
			),
			otherCredential = await createCredentials({ name: 'other', type: 'stripeApi', data: '' });
		const principal = { tenantId: project.id, actorId: member.id },
			payload = { customer: 'cust-42' },
			step = {
				stepId: 'step',
				nodeId: 'stripe',
				credentialRef: credential.id,
				action: 'stripe:read_only',
				inputDigest: digest(payload),
			},
			input = { ...step, workflowId: workflow.id, executionId: 'run-42', ttlSeconds: 120 },
			context = { ...principal, workflowId: workflow.id, executionId: input.executionId, ...step },
			root = '/api/v2/nrj8n/step-capabilities',
			wire = { principal, input };
		const { ttlSeconds, ...call } = input;
		expect(ttlSeconds).toBe(120);
		const bridge = server.restlessAgent,
			agent = server.authAgentFor(member, { noRest: true }),
			bearer = 'Bearer ' + 'worker-fixture-token-'.repeat(3);
		expect(
			(
				await bridge
					.post(root + '/bridge/capability/issue')
					.set('Authorization', bearer)
					.set('Idempotency-Key', 'not-configured')
					.send(wire)
			).status,
		).toBe(503);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const issuer = generateKeyPairSync('ed25519'),
			policy = generateKeyPairSync('ed25519'),
			vault = generateKeyPairSync('ed25519'),
			issuerPin = pin(issuer.publicKey),
			policyPin = pin(policy.publicKey),
			vaultPin = pin(vault.publicKey);
		process.env.F43_TEST_ISSUER = issuer.privateKey
			.export({ format: 'pem', type: 'pkcs8' })
			.toString();
		process.env.F43_TEST_WORKER = bearer.slice(7);
		process.env.F43_TEST_R22 = 'policy-fixture-token-'.repeat(3);
		process.env.F43_TEST_R08 = 'vault-fixture-token-'.repeat(3);
		process.env.NRJ8N_F43_AUTHORITY = JSON.stringify({
			policy: { base: 'https://r22.example.test/bridge', keys: [policyPin] },
			vault: { base: 'https://r08.example.test/bridge', keys: [vaultPin] },
			tenants: [
				{
					tenantId: project.id,
					activeKeyId: issuerPin.keyId,
					signers: [
						{
							keyId: issuerPin.keyId,
							privateKeyEnv: 'F43_TEST_ISSUER',
							expiresAtMs: issuerPin.expiresAtMs,
						},
					],
				},
			],
			bindings: [
				{
					...principal,
					workflowId: workflow.id,
					executionId: input.executionId,
					workerTokenEnv: 'F43_TEST_WORKER',
					policyTokenEnv: 'F43_TEST_R22',
					vaultTokenEnv: 'F43_TEST_R08',
					steps: [step],
				},
			],
		});
		let mode:
				| 'none'
				| 'policy-signature'
				| 'vault-signature'
				| 'deny'
				| 'no-idempotency'
				| 'revision' = 'none',
			effects = 0;
		const receipts = new Map<string, { output: unknown; outputDigest: string; permitId: string }>();
		const remote = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			const uri = new URL(typeof url === 'string' ? url : url instanceof URL ? url.href : url.url),
				isPolicy = uri.hostname === 'r22.example.test',
				purpose = uri.pathname.replace('/bridge/', '');
			expect(init?.redirect).toBe('error');
			if (typeof init?.body !== 'string') throw Error('Missing scoped action request.');
			const envelope = JSON.parse(init.body) as { principal: unknown; request: unknown };
			expect(envelope.principal).toEqual(principal);
			expect(new Headers(init.headers).get('Authorization')).toBe(
				'Bearer ' + (isPolicy ? process.env.F43_TEST_R22 : process.env.F43_TEST_R08),
			);
			let result: unknown;
			if (purpose === 'entitlement/check') {
				const request = envelope.request as {
					context: CapabilityContext;
					phase: string;
					operationId: string;
				};
				expect(request.context).toEqual(context);
				expect(request.operationId).toBe(capabilityOperationId(context));
				expect(['issue', 'consume']).toContain(request.phase);
				result = {
					...context,
					allowed: mode !== 'deny',
					vaultKeyId: 'vault-key',
					policyRevision: mode === 'revision' ? 'rev-2' : 'rev-1',
				};
			} else if (purpose === 'capability/check') {
				const request = envelope.request as { entitlement: unknown; operationId: string };
				expect(request.operationId).toBe(capabilityOperationId(context));
				expect(request.entitlement).toMatchObject(context);
				result = { allowed: true, idempotent: mode !== 'no-idempotency' };
			} else if (purpose === 'action/execute') {
				const request = envelope.request as {
						permit: {
							body: {
								context: CapabilityContext;
								grantId: string;
								permitId: string;
								operationId: string;
								inputDigest?: string;
								expiresAtMs: number;
								keyId: string;
								vaultKeyId: string;
								policyRevision: string;
							};
							signature: string;
						};
						input: unknown;
					},
					body = request.permit.body;
				expect(body.context).toEqual(context);
				expect(request.input).toEqual(payload);
				expect(body.context.inputDigest).toBe(digest(payload));
				expect(body.operationId).toBe(capabilityOperationId(context));
				expect(body.expiresAtMs).toBeGreaterThan(Date.now());
				expect(body.keyId).toBe(issuerPin.keyId);
				expect(body.policyRevision).toBe('rev-1');
				expect(body.vaultKeyId).toBe('vault-key');
				expect(
					verify(
						null,
						Buffer.from(canonicalNrj8nJson(['nrj8n-f43-action-permit-v1', body])),
						issuer.publicKey,
						Buffer.from(request.permit.signature, 'hex'),
					),
				).toBe(true);
				expect(JSON.stringify(request)).not.toContain('F43_TEST_ISSUER');
				let receipt = receipts.get(body.operationId);
				if (!receipt) {
					effects++;
					const output = { customer: 'cust-42', verified: true };
					receipt = { output, outputDigest: digest(output), permitId: body.permitId };
					receipts.set(body.operationId, receipt);
				}
				result = {
					...receipt,
					permitId: body.permitId,
					operationId: body.operationId,
					inputDigest: context.inputDigest,
					status: 'completed',
				};
			} else if (purpose === 'action/lookup') {
				const request = envelope.request as {
					context: CapabilityContext;
					operationId: string;
					policyRevision: string;
					vaultKeyId: string;
				};
				expect(request.context).toEqual(context);
				expect(request.operationId).toBe(capabilityOperationId(context));
				expect(request.policyRevision).toBe('rev-1');
				expect(request.vaultKeyId).toBe('vault-key');
				const receipt = receipts.get(request.operationId);
				result = receipt
					? {
							state: 'found',
							receipt: {
								...receipt,
								operationId: request.operationId,
								inputDigest: context.inputDigest,
								status: 'completed',
							},
						}
					: { state: 'absent' };
			} else throw Error('Unexpected authority purpose ' + purpose);
			const body = {
				principal,
				purpose,
				requestDigest: digest(envelope.request),
				keyId: (isPolicy ? policyPin : vaultPin).keyId,
				expiresAtMs: Date.now() + 60000,
				result,
			};
			const signer = isPolicy
				? mode === 'policy-signature'
					? vault
					: policy
				: mode === 'vault-signature'
					? policy
					: vault;
			return await Promise.resolve(
				new Response(
					JSON.stringify({
						body,
						signature: sign(
							null,
							Buffer.from(
								canonicalNrj8nJson([
									isPolicy ? 'nrj8n-r22-capability-v1' : 'nrj8n-r08-broker-v1',
									body,
								]),
							),
							signer.privateKey,
						).toString('hex'),
					}),
				),
			);
		});
		const reported = vi.spyOn(Container.get(ErrorReporter), 'error'),
			diagnostic = (body: unknown) =>
				JSON.stringify({
					body,
					errors: reported.mock.calls.map(([e]) => (e instanceof Error ? e.stack : String(e))),
				});
		const issue = async (k: string, body: unknown = wire) =>
			await bridge
				.post(root + '/bridge/capability/issue')
				.set('Authorization', bearer)
				.set('Idempotency-Key', k)
				.send(body as object);
		const initial = remote.mock.calls.length;
		expect(
			(
				await bridge
					.post(root + '/bridge/capability/issue')
					.set('Authorization', 'Bearer ' + 'wrong'.repeat(10))
					.set('Idempotency-Key', 'wrong')
					.send(wire)
			).status,
		).toBe(403);
		for (const changed of [
			{ ...input, nodeId: 'adjacent' },
			{ ...input, action: 'gmail:draft_only' },
			{ ...input, credentialRef: otherCredential.id },
			{ ...input, executionId: 'other' },
			{ ...input, inputDigest: 'a'.repeat(64) },
		])
			expect((await issue('bad-' + digest(changed), { principal, input: changed })).status).toBe(
				403,
			);
		expect(
			(await issue('wrong-actor', { principal: { ...principal, actorId: stranger.id }, input }))
				.status,
		).toBe(403);
		expect(remote.mock.calls.length).toBe(initial);
		for (const failure of [
			'policy-signature',
			'vault-signature',
			'deny',
			'no-idempotency',
		] as const) {
			mode = failure;
			const response = await issue(failure);
			expect(response.status, diagnostic(response.body)).toBe(403);
		}
		mode = 'none';
		const issued = await issue('issue');
		expect(issued.status, diagnostic(issued.body)).toBe(200);
		expect(issued.body.record.grantStatus).toBe('active');
		expect(typeof issued.body.token).toBe('string');
		const lookup = async () =>
			await bridge
				.post(root + '/bridge/action/lookup')
				.set('Authorization', bearer)
				.send({ principal, input: call });
		const absent = await lookup();
		expect(absent.status, diagnostic(absent.body)).toBe(200);
		expect(absent.body).toEqual({ state: 'unknown' });
		expect(effects).toBe(0);
		const token = issued.body.token as string,
			id = issued.body.record.id as string,
			statusPath = root + '/' + project.id + '/' + workflow.id + '/grants/' + id;
		const metadata = await agent.get(statusPath);
		expect(metadata.status, diagnostic(metadata.body)).toBe(200);
		expect(JSON.stringify(metadata.body)).not.toContain(token);
		expect((await server.authAgentFor(stranger, { noRest: true }).get(statusPath)).status).toBe(
			403,
		);
		const execute = async (
			k: string,
			body: unknown = { principal, input: { ...call, token }, payload },
		) =>
			await bridge
				.post(root + '/bridge/action/execute')
				.set('Authorization', bearer)
				.set('Idempotency-Key', k)
				.send(body as object);
		expect(
			(
				await execute('wrong-data', {
					principal,
					input: { ...call, token },
					payload: { customer: 'other' },
				})
			).status,
		).toBe(403);
		mode = 'revision';
		expect((await execute('changed-policy')).status).toBe(403);
		mode = 'none';
		const attempts = await Promise.all(
			Array.from({ length: 12 }, async (_, i) => await execute('execute-' + i)),
		);
		expect(attempts.filter((r) => r.status === 200)).toHaveLength(1);
		expect(attempts.filter((r) => r.status === 403)).toHaveLength(11);
		expect(effects).toBe(1);
		expect(attempts.find((r) => r.status === 200)?.body).toMatchObject({
			operationId: capabilityOperationId(context),
			output: { customer: 'cust-42', verified: true },
		});
		expect((await agent.get(statusPath)).body.data.grantStatus).toBe('consumed');
		expect((await execute('retry')).status).toBe(403);
		expect(effects).toBe(1);
		const recovered = await lookup();
		expect(recovered.status, diagnostic(recovered.body)).toBe(200);
		expect(recovered.body).toMatchObject({
			state: 'found',
			receipt: {
				operationId: capabilityOperationId(context),
				output: { customer: 'cust-42', verified: true },
			},
		});
		expect(effects).toBe(1);
		const second = await issue('second');
		expect(second.status, diagnostic(second.body)).toBe(200);
		const retry = await execute('same-operation-new-grant', {
			principal,
			input: { ...call, token: second.body.token },
			payload,
		});
		expect(retry.status, diagnostic(retry.body)).toBe(200);
		expect(effects).toBe(1);
		const revoked = await issue('revoke');
		expect(revoked.status, diagnostic(revoked.body)).toBe(200);
		expect(
			(
				await agent
					.post(
						root +
							'/' +
							project.id +
							'/' +
							workflow.id +
							'/grants/' +
							revoked.body.record.id +
							'/revoke',
					)
					.set('Idempotency-Key', 'revoke')
					.send({ version: 1, grantStatus: 'revoked' })
			).status,
		).toBe(200);
		expect(
			(
				await execute('revoked', {
					principal,
					input: { ...call, token: revoked.body.token },
					payload,
				})
			).status,
		).toBe(403);
	}, 90000);
});
