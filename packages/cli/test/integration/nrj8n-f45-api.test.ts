import { createTeamProject, createWorkflow, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, SharedWorkflowRepository } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	ErrorReporter,
	canonicalNrj8nJson,
	sandboxDigest,
	signSandboxReceipt,
	type SandboxProfile,
	type SandboxExecutionReceipt,
} from 'n8n-core';
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envs = [
		'NRJ8N_F45_AUTHORITY',
		'F45_TEST_PROVIDER',
		'F45_TEST_LOCAL_KEY',
		'F45_TEST_LOCAL_BIN',
	] as const,
	original = new Map(envs.map((n) => [n, process.env[n]]));
const pin = (key: KeyObject) => ({
	keyId: createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex'),
	pem: key.export({ format: 'pem', type: 'spki' }).toString(),
	expiresAtMs: Date.now() + 3600000,
});
const moduleBytes = Buffer.from(
	'0061736d0100000001060160017f017f030201000707010372756e00000a09010700200041016a0b',
	'hex',
);
beforeEach(async () => {
	for (const key of envs) delete process.env[key];
	await testDb.truncate(['WorkflowEntity', 'User', 'Project']);
});
afterEach(() => {
	vi.restoreAllMocks();
	for (const key of envs) {
		const old = original.get(key);
		if (old === undefined) delete process.env[key];
		else process.env[key] = old;
	}
});
describe('F45 authenticated native Code node isolation control plane', () => {
	test('requires exact code node, signed isolated runtime and durable receipt lookup; runs pinned scalar Wasmtime when required', async () => {
		await createOwner();
		const [member, stranger] = await Promise.all([createMember(), createMember()]),
			project = await createTeamProject(undefined, member),
			node = {
				id: 'code-node',
				name: 'Code',
				type: 'n8n-nodes-base.code',
				typeVersion: 2,
				position: [0, 0] as [number, number],
				parameters: {},
			},
			workflow = await createWorkflow({ nodes: [node] }, project),
			other = await createWorkflow({}, project),
			principal = { tenantId: project.id, actorId: member.id };
		const root = '/api/v2/nrj8n/isolated-code-sandboxes',
			path = root + '/' + project.id + '/' + workflow.id + '/runs',
			dispatch = root + '/' + project.id + '/dispatch',
			agent = server.authAgentFor(member, { noRest: true }),
			input = {
				nodeRef: node.id,
				profileRef: 'gvisor',
				inputRef: 'input-1',
				inputDigest: sandboxDigest('protected-input'),
			};
		expect(
			await Container.get(SharedWorkflowRepository).existsBy({
				projectId: project.id,
				workflowId: workflow.id,
			}),
		).toBe(true);
		const unconfigured = await agent.post(path).set('Idempotency-Key', 'unconfigured').send(input);
		expect(
			unconfigured.status,
			JSON.stringify({ path, body: unconfigured.body, text: unconfigured.text?.slice(0, 500) }),
		).toBe(503);
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') return;
		const gateway = generateKeyPairSync('ed25519'),
			receiptSigner = generateKeyPairSync('ed25519'),
			localKey = generateKeyPairSync('ed25519'),
			gatewayPin = pin(gateway.publicKey),
			receiptPin = pin(receiptSigner.publicKey),
			localPin = pin(localKey.publicKey);
		process.env.F45_TEST_PROVIDER = 'provider-test-token-'.repeat(3);
		const profile: SandboxProfile = {
			tenantId: project.id,
			workspaceId: project.id,
			workflowRef: workflow.id,
			nodeRef: node.id,
			profileRef: 'gvisor',
			artifactRef: 'artifact',
			artifactDigest: sandboxDigest('compiled-source'),
			runtime: 'gvisor',
			language: 'js',
			runtimeImageDigest: sandboxDigest('pinned-runtime'),
			memoryLimitMb: 64,
			cpuQuotaMs: 1000,
			wallMs: 4000,
			fuel: 100000,
			maxOutputBytes: 1024,
			hostFs: 'denied',
			hostNetwork: 'denied',
			ephemeral: true,
		};
		const binding = {
			profile,
			actorIds: [member.id],
			workerActorIds: [member.id],
			providerTokenEnv: 'F45_TEST_PROVIDER',
			inputs: [{ inputRef: input.inputRef, inputDigest: input.inputDigest }],
		};
		const bin = process.env.NRJ8N_WASMTIME_BIN,
			sha = process.env.NRJ8N_WASMTIME_SHA256;
		const localProfile: SandboxProfile = {
			...profile,
			profileRef: 'wasm',
			runtime: 'wasmtime',
			language: 'wasm',
			artifactRef: 'module',
			artifactDigest: createHash('sha256').update(moduleBytes).digest('hex'),
			runtimeImageDigest: sha ?? '0'.repeat(64),
			memoryLimitMb: 16,
			cpuQuotaMs: 3000,
			wallMs: 5000,
			maxOutputBytes: 32,
		};
		const localBinding = {
			profile: localProfile,
			actorIds: [member.id],
			workerActorIds: [member.id],
			moduleBase64: moduleBytes.toString('base64'),
			inputs: [{ inputRef: 'scalar', inputDigest: sandboxDigest(41), scalar: 41 }],
		};
		if (bin && sha) {
			process.env.F45_TEST_LOCAL_BIN = bin;
			process.env.F45_TEST_LOCAL_KEY = localKey.privateKey
				.export({ format: 'pem', type: 'pkcs8' })
				.toString();
		} else expect(process.env.NRJ8N_F45_REQUIRE_WASMTIME).not.toBe('1');
		process.env.NRJ8N_F45_AUTHORITY = JSON.stringify({
			providers: [
				{
					runtime: 'gvisor',
					imageDigest: profile.runtimeImageDigest,
					base: 'https://sandbox.example.test/bridge',
					keys: [gatewayPin],
					receiptKeys: [receiptPin],
				},
			],
			bindings: bin && sha ? [binding, localBinding] : [binding],
			...(bin && sha
				? {
						local: {
							pathEnv: 'F45_TEST_LOCAL_BIN',
							sha256: sha,
							privateKeyEnv: 'F45_TEST_LOCAL_KEY',
							keyId: localPin.keyId,
						},
					}
				: {}),
		});
		let mode: 'normal' | 'unknown' | 'forged' | 'lost' = 'unknown',
			calls = 0;
		const receipts = new Map<string, { receipt: SandboxExecutionReceipt; signature: string }>();
		const transport = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			const uri = new URL(typeof url === 'string' ? url : url instanceof URL ? url.href : url.url),
				purpose = uri.pathname.replace('/bridge/', '');
			expect(uri.hostname).toBe('sandbox.example.test');
			expect(init?.redirect).toBe('error');
			if (typeof init?.body !== 'string') throw Error('Missing signed runtime request.');
			const envelope = JSON.parse(init.body) as {
				principal: unknown;
				request: {
					profile: SandboxProfile;
					operationId: string;
					inputRef?: string;
					inputDigest?: string;
				};
			};
			expect(envelope.principal).toEqual(principal);
			expect(envelope.request.profile).toEqual(profile);
			expect(new Headers(init.headers).get('Authorization')).toBe(
				'Bearer ' + process.env.F45_TEST_PROVIDER,
			);
			const operationId = envelope.request.operationId;
			let result: unknown;
			if (purpose === 'operation/lookup') {
				const prior = receipts.get(operationId);
				result =
					mode === 'unknown'
						? { state: 'unknown' }
						: prior
							? { state: 'found', ...prior }
							: { state: 'absent' };
			} else if (purpose === 'operation/idempotency') {
				result = { idempotent: true };
			} else if (purpose === 'operation/execute') {
				expect(envelope.request.inputRef).toBe(input.inputRef);
				expect(envelope.request.inputDigest).toBe(input.inputDigest);
				calls++;
				if (receipts.has(operationId)) throw Error('Duplicate external session created.');
				const receipt: SandboxExecutionReceipt = {
					bindingDigest: sandboxDigest(profile),
					operationId,
					tenantId: project.id,
					workspaceId: project.id,
					runtime: 'gvisor',
					runtimeImageDigest: profile.runtimeImageDigest,
					artifactDigest: profile.artifactDigest,
					inputDigest: input.inputDigest,
					outputDigest: sandboxDigest('result'),
					outputRef: 'result-ref',
					outputBytes: 8,
					isolation: 'ephemeral',
					hostFs: 'denied',
					hostNetwork: 'denied',
					memoryPeakBytes: 1024,
					cpuMs: 20,
					evidenceKind: 'native-cgroup',
					memoryLimitBytes: 64 * 1024 * 1024,
					cpuLimitMs: 1000,
					fuelLimit: 100000,
					elapsedMs: 30,
					coldStartMs: 15,
					outcome: 'completed',
					sessionRef: 'session-' + calls,
					keyId: receiptPin.keyId,
				};
				const signed = {
					receipt,
					signature: signSandboxReceipt(receipt, receiptSigner.privateKey),
				};
				receipts.set(operationId, signed);
				result = signed;
				if (mode === 'lost') throw Error('Runtime acknowledgment lost.');
			} else throw Error('Unexpected sandbox purpose ' + purpose);
			const body = {
				principal,
				purpose,
				requestDigest: sandboxDigest(envelope.request),
				keyId: gatewayPin.keyId,
				expiresAtMs: Date.now() + 60000,
				result,
			};
			return await Promise.resolve(
				new Response(
					JSON.stringify({
						body,
						signature: sign(
							null,
							Buffer.from(canonicalNrj8nJson(['nrj8n-f45-runtime-v1', body])),
							mode === 'forged' ? receiptSigner.privateKey : gateway.privateKey,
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
		expect(
			(
				await agent
					.post(path)
					.set('Idempotency-Key', 'spoof')
					.send({ ...input, sourceCode: 'never run', hostNetwork: 'allow' })
			).status,
		).toBe(400);
		expect(
			(
				await agent
					.post(path)
					.set('Idempotency-Key', 'wrong-input')
					.send({ ...input, inputDigest: 'a'.repeat(64) })
			).status,
		).toBe(403);
		expect(
			(
				await agent
					.post(path.replace(workflow.id, other.id))
					.set('Idempotency-Key', 'wrong-workflow')
					.send(input)
			).status,
		).toBe(403);
		expect(
			(
				await server
					.authAgentFor(stranger, { noRest: true })
					.post(path)
					.set('Idempotency-Key', 'foreign')
					.send(input)
			).status,
		).toBe(403);
		const made = await agent.post(path).set('Idempotency-Key', 'capture').send(input);
		expect(made.status, diagnostic(made.body)).toBe(200);
		expect(made.body.data.result.state).toBe('queued');
		const runId = made.body.data.result.id as string;
		const ready = async () => {
			const prefix = Container.get(DatabaseConfig).tablePrefix,
				table = '"' + (prefix + 'nrj8n_mutation_outbox').replaceAll('"', '""') + '"';
			await source.query(
				`UPDATE ${table} SET available_at=clock_timestamp() WHERE tenant_id=$1 AND topic='nrj8n.f45.execute' AND delivered_at IS NULL`,
				[project.id],
			);
		};
		expect((await agent.post(dispatch).send({})).status).toBe(503);
		expect(calls).toBe(0);
		mode = 'forged';
		await ready();
		expect((await agent.post(dispatch).send({})).status).toBe(403);
		expect(calls).toBe(0);
		mode = 'lost';
		await ready();
		expect((await agent.post(dispatch).send({})).status).toBe(503);
		expect(calls).toBe(1);
		mode = 'normal';
		await ready();
		const recovered = await agent.post(dispatch).send({});
		expect(recovered.status, diagnostic(recovered.body)).toBe(200);
		expect(recovered.body.data).toEqual({ id: runId, state: 'completed' });
		expect(calls).toBe(1);
		const result = await agent.get(path + '/' + runId);
		expect(result.status, diagnostic(result.body)).toBe(200);
		expect(result.body.data.receipt).toMatchObject({
			runtime: 'gvisor',
			hostFs: 'denied',
			hostNetwork: 'denied',
			evidenceKind: 'native-cgroup',
		});
		expect((await agent.get(path.replace(workflow.id, other.id) + '/' + runId)).status).toBe(403);
		if (bin && sha) {
			const prior = transport.mock.calls.length,
				local = await agent
					.post(path)
					.set('Idempotency-Key', 'local-wasm')
					.send({
						nodeRef: node.id,
						profileRef: 'wasm',
						inputRef: 'scalar',
						inputDigest: sandboxDigest(41),
					});
			expect(local.status, diagnostic(local.body)).toBe(200);
			const localId = local.body.data.result.id as string;
			const done = await agent.post(dispatch).send({});
			expect(done.status, diagnostic(done.body)).toBe(200);
			expect(done.body.data).toEqual({ id: localId, state: 'completed' });
			const output = await agent.get(path + '/' + localId);
			expect(output.status, diagnostic(output.body)).toBe(200);
			expect(output.body.data.receipt).toMatchObject({
				runtime: 'wasmtime',
				outputDigest: sandboxDigest(42),
				evidenceKind: 'wasmtime-fuel-wall-linear',
				cpuMs: null,
				memoryPeakBytes: null,
				coldStartMs: null,
			});
			expect(transport.mock.calls.length).toBe(prior);
		}
	}, 90000);
});
