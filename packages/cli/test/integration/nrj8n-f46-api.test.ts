import { createTeamProject, createWorkflow, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { ErrorReporter, signShadowReceipt, type ShadowContext, type ShadowReceipt } from 'n8n-core';
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envs = ['NRJ8N_F46_AUTHORITY', 'F46_TEST_CAPTURE_TOKEN', 'F46_TEST_SANDBOX_TOKEN'] as const,
	original = new Map(envs.map((k) => [k, process.env[k]]));
function canonical(v: unknown): string {
	if (v === null || typeof v !== 'object') return JSON.stringify(v);
	if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
	const r = v as Record<string, unknown>;
	return (
		'{' +
		Object.keys(r)
			.sort()
			.map((k) => JSON.stringify(k) + ':' + canonical(r[k]))
			.join(',') +
		'}'
	);
}
const hash = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex');
const keyId = (k: KeyObject) =>
	createHash('sha256')
		.update(k.export({ type: 'spki', format: 'der' }))
		.digest('hex');
const keyRecord = (k: KeyObject) => ({
	keyId: keyId(k),
	pem: k.export({ type: 'spki', format: 'pem' }).toString(),
	expiresAtMs: Date.now() + 3600000,
});
beforeEach(async () => {
	for (const k of envs) delete process.env[k];
	await testDb.truncate(['WorkflowEntity', 'User', 'Project']);
});
afterEach(() => {
	vi.restoreAllMocks();
	for (const k of envs) {
		const v = original.get(k);
		if (v === undefined) delete process.env[k];
		else process.env[k] = v;
	}
});
describe('F46 native authenticated shadow replay API with signed capture and isolated sandbox protocol', () => {
	test('requires native scope and authentic evidence, replays only exact captures and returns redacted case diffs', async () => {
		await createOwner();
		const [member, stranger] = await Promise.all([createMember(), createMember()]),
			project = await createTeamProject(undefined, member),
			other = await createTeamProject(undefined, stranger),
			workflow = await createWorkflow({}, project),
			otherWorkflow = await createWorkflow({}, other);
		const root = '/api/v2/nrj8n/shadow-mode-production-replay/',
			base = root + project.id + '/' + workflow.id + '/runs',
			agent = server.authAgentFor(member, { noRest: true }),
			candidate = 'b'.repeat(64),
			baseline = 'a'.repeat(64),
			input = { workflowId: workflow.id, candidateRevision: candidate, passThresholdBps: 9500 };
		expect(
			(await server.restlessAgent.post(base).set('Idempotency-Key', 'capture').send(input)).status,
		).toBe(401);
		expect(
			(
				await server
					.authAgentFor(stranger, { noRest: true })
					.post(base)
					.set('Idempotency-Key', 'capture')
					.send(input)
			).status,
		).toBe(403);
		expect(
			(
				await agent
					.post(base)
					.set('x-actor-id', 'spoof')
					.set('Idempotency-Key', 'capture')
					.send(input)
			).status,
		).toBe(403);
		expect((await agent.post(base).send(input)).status).toBe(400);
		expect(
			(
				await agent
					.post(base)
					.set('Idempotency-Key', 'capture')
					.send({ ...input, candidateRevision: 'draft' })
			).status,
		).toBe(400);
		expect((await agent.post(base).set('Idempotency-Key', 'capture').send(input)).status).toBe(503);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const capture = generateKeyPairSync('ed25519'),
			sandbox = generateKeyPairSync('ed25519'),
			receipt = generateKeyPairSync('ed25519');
		process.env.F46_TEST_CAPTURE_TOKEN = 'fixture-capture-token-1234';
		process.env.F46_TEST_SANDBOX_TOKEN = 'fixture-sandbox-token-1234';
		process.env.NRJ8N_F46_AUTHORITY = JSON.stringify({
			capture: {
				base: 'https://capture.example.test',
				tokenEnv: 'F46_TEST_CAPTURE_TOKEN',
				keys: [keyRecord(capture.publicKey)],
			},
			sandbox: {
				base: 'https://sandbox.example.test',
				tokenEnv: 'F46_TEST_SANDBOX_TOKEN',
				keys: [keyRecord(sandbox.publicKey)],
			},
			receiptKeys: [keyRecord(receipt.publicKey)],
			bindings: [
				{
					tenantId: project.id,
					workflowId: workflow.id,
					grants: [
						{ actorId: member.id, actions: ['create', 'read', 'replay', 'promote', 'reject'] },
					],
				},
			],
		});
		const baselineMetrics = {
				latencyMs: 100,
				costMicros: 90,
				tokens: 50,
				jsonValid: true,
				qualityBps: 9000,
			},
			candidateMetrics = {
				latencyMs: 50,
				costMicros: 45,
				tokens: 25,
				jsonValid: true,
				qualityBps: 9500,
			};
		const cases = Array.from({ length: 1000 }, (_, i) => ({
			eventId: 'event-' + String(i).padStart(4, '0'),
			captureDigest: hash({ i }),
			inputRef: 'opaque/capture/' + i,
			baseline: baselineMetrics,
		}));
		let forged = true,
			executionCount = 0;
		const operations = new Map<string, { receipt: ShadowReceipt; signature: string }>();
		const transport = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			const u = new URL(typeof url === 'string' ? url : url instanceof URL ? url.href : url.url);
			expect(init?.redirect).toBe('error');
			if (typeof init?.body !== 'string') throw Error('Expected signed protocol request.');
			const raw = JSON.parse(init.body) as {
					principal: { tenantId: string; actorId: string };
					workflowId: string;
					request: unknown;
				},
				purpose = u.pathname.slice(1),
				service = u.hostname === 'capture.example.test' ? 'capture' : 'sandbox',
				signer = service === 'capture' ? capture : sandbox;
			expect(raw.principal).toEqual({ tenantId: project.id, actorId: member.id });
			expect(raw.workflowId).toBe(workflow.id);
			let result: unknown;
			if (purpose === 'shadow/capture-latest') {
				expect(raw.request).toEqual({
					candidateRevision: candidate,
					count: 1000,
					selection: 'latest-production-only',
					redaction: 'opaque-dlp-capture-refs',
					idempotencyKey: 'capture',
				});
				result = {
					tenantId: project.id,
					workflowId: workflow.id,
					baselineRevision: baseline,
					candidateRevision: candidate,
					snapshotId: 'latest-sample',
					cases,
				};
			} else if (purpose === 'shadow/lookup') {
				const c = raw.request as ShadowContext,
					existing = operations.get(c.operationId);
				result = existing ? { state: 'complete', ...existing } : { state: 'absent' };
			} else if (purpose === 'shadow/execute') {
				const r = raw.request as { context: ShadowContext; inputRef: string; policy: unknown };
				expect(r.inputRef).toBe('opaque/capture/1');
				expect(r.policy).toEqual({
					mode: 'shadow',
					network: 'deny-external-writes',
					credentials: 'stub-only',
				});
				const measured: ShadowReceipt = {
					...r.context,
					signerKeyId: keyId(receipt.publicKey),
					outputDigest: hash('result'),
					metrics: candidateMetrics,
					policy: 'deny-external-writes',
					credentials: 'stub-only',
					externalWrites: 0,
					blockedWrites: 1,
				};
				const signed = {
					receipt: measured,
					signature: signShadowReceipt(measured, receipt.privateKey),
				};
				operations.set(r.context.operationId, signed);
				result = signed;
				executionCount++;
			} else throw Error('Unexpected native shadow request ' + purpose);
			const body = {
				service,
				principal: raw.principal,
				workflowId: raw.workflowId,
				purpose,
				requestDigest: hash(raw.request),
				keyId: keyId(signer.publicKey),
				expiresAtMs: Date.now() + 60000,
				result,
			};
			const signature = sign(
				null,
				Buffer.from(canonical(['nrj8n-f46-native-v1', body])),
				forged ? receipt.privateKey : signer.privateKey,
			).toString('hex');
			return await Promise.resolve(new Response(JSON.stringify({ body, signature })));
		});
		expect((await agent.post(base).set('Idempotency-Key', 'capture').send(input)).status).toBe(403);
		forged = false;
		const errors = vi.spyOn(Container.get(ErrorReporter), 'error'),
			diagnostic = (body: unknown) =>
				JSON.stringify({
					body,
					errors: errors.mock.calls.map(([e]) => (e instanceof Error ? e.stack : String(e))),
				});
		const made = await agent.post(base).set('Idempotency-Key', 'capture').send(input);
		expect(made.status, diagnostic(made.body)).toBe(200);
		const id = made.body.data.result.id as string,
			path = base + '/' + id;
		expect(
			(await agent.post(base).set('Idempotency-Key', 'capture').send(input)).body.data.deduplicated,
		).toBe(true);
		expect((await agent.get(path)).body.data).toMatchObject({
			workflowId: workflow.id,
			completed: 0,
			status: 'running',
			promotionConfigured: false,
		});
		expect(
			(await agent.get(root + project.id + '/' + otherWorkflow.id + '/runs/' + id)).status,
		).toBe(403);
		expect((await agent.post(path + '/process').send({ limit: 21 })).status).toBe(400);
		forged = true;
		const ambiguous = await agent.post(path + '/process').send({ limit: 1 });
		expect(ambiguous.status, diagnostic(ambiguous.body)).toBe(200);
		expect(ambiguous.body.data).toEqual({ processed: 0, unresolved: 1 });
		expect(executionCount).toBe(0);
		forged = false;
		const processed = await agent.post(path + '/process').send({ limit: 1 });
		expect(processed.status, diagnostic(processed.body)).toBe(200);
		expect(processed.body.data).toEqual({ processed: 1, unresolved: 0 });
		expect(executionCount).toBe(1);
		expect((await agent.get(path)).body.data.completed).toBe(1);
		const page = await agent.get(path + '/cases?limit=1&after=event-0000');
		expect(page.status).toBe(200);
		expect(page.body.data).toEqual([
			{
				eventId: cases[1].eventId,
				baseline: baselineMetrics,
				candidate: candidateMetrics,
				externalWrites: 0,
				blockedWrites: 1,
				receiptDigest: expect.any(String),
			},
		]);
		expect(page.body.data[0]).not.toHaveProperty('inputRef');
		expect((await agent.post(path + '/finalize').send({})).status).toBe(409);
		expect(
			(
				await agent
					.post(path + '/decision')
					.set('Idempotency-Key', 'promotion')
					.send({ version: 1, action: 'promote' })
			).status,
		).toBe(409);
		expect(
			(
				await server.restlessAgent
					.post(root + 'bridge/evaluation/read')
					.set('Authorization', 'Bearer ' + 'wrong'.repeat(10))
					.send({
						principal: { tenantId: project.id, actorId: member.id },
						scope: { workspaceId: project.id, workflowId: workflow.id },
						request: {
							runId: id,
							evidenceDigest: 'c'.repeat(64),
							snapshotDigest: 'd'.repeat(64),
							baselineRevision: baseline,
							candidateRevision: candidate,
							summaryDigest: 'e'.repeat(64),
						},
					})
			).status,
		).toBe(403);
		expect(transport).toHaveBeenCalled();
	}, 60000);
});
