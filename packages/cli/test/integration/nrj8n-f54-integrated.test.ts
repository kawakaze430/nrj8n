import {
	createTeamProject,
	createWorkflow,
	linkUserToProject,
	testDb,
} from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import * as Core from 'n8n-core';
import { canonicalNrj8nJson, previewDigest } from 'n8n-core';
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
const required = process.env.NRJ8N_F54_REQUIRE_F03 === '1';
const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envs = [
		'NRJ8N_F54_AUTHORITY',
		'F54_COMBINED_POLICY',
		'F54_COMBINED_DELIVERY',
		'F54_COMBINED_KEY',
	] as const,
	original = new Map(envs.map((n) => [n, process.env[n]]));
const digest = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const pin = (k: KeyObject) => ({
	keyId: createHash('sha256')
		.update(k.export({ format: 'der', type: 'spki' }))
		.digest('hex'),
	pem: k.export({ format: 'pem', type: 'spki' }).toString(),
	expiresAtMs: Date.now() + 3600000,
});
describe.runIf(required)(
	'actual pinned F03 + F54 native approval integration (no canonical port fixture)',
	() => {
		beforeEach(async () => await testDb.truncate(['WorkflowEntity', 'User', 'Project']));
		afterEach(() => {
			vi.restoreAllMocks();
			for (const n of envs) {
				const v = original.get(n);
				if (v === undefined) delete process.env[n];
				else process.env[n] = v;
			}
		});
		it('commits genuine F03 approval and edit rejection from the F54 native card endpoint', async () => {
			expect(Container.get(DataSource).options.type).toBe('postgres');
			expect(Reflect.get(Core, 'readF03CardSnapshot')).toBeTypeOf('function');
			expect(Reflect.get(Core, 'commitF03CardDecisionInTransaction')).toBeTypeOf('function');
			const [owner, reviewer, unassigned] = await Promise.all([
					createOwner(),
					createMember(),
					createMember(),
				]),
				project = await createTeamProject(undefined, owner);
			await Promise.all(
				[reviewer, unassigned].map(
					async (p) => await linkUserToProject(p, project, 'project:admin'),
				),
			);
			const workflow = await createWorkflow({}, project),
				ownerAgent = server.authAgentFor(owner, { noRest: true }),
				reviewerAgent = server.authAgentFor(reviewer, { noRest: true }),
				unassignedAgent = server.authAgentFor(unassigned, { noRest: true });
			const root03 =
					'/api/v2/nrj8n/human-in-the-loop-approval-nodes/' + project.id + '/' + workflow.id,
				root54 = '/api/v2/nrj8n/multi-channel-interactive-hitl-approval-cards',
				scope54 = root54 + '/' + project.id + '/' + workflow.id;
			const raw = {
				workflowId: workflow.id,
				nodeId: workflow.nodes[0].id,
				title: 'Canonical gate',
				requiredQuorum: 1,
				approvers: [reviewer.id],
				expiresInSeconds: 3600,
			};
			const first = await ownerAgent
					.post(root03)
					.set('Idempotency-Key', 'integrated-one')
					.send(raw),
				second = await ownerAgent
					.post(root03)
					.set('Idempotency-Key', 'integrated-two')
					.send({ ...raw, title: 'Edit gate' });
			expect(first.status, JSON.stringify(first.body)).toBe(201);
			expect(second.status, JSON.stringify(second.body)).toBe(201);
			const one = first.body.data.approvalId as string,
				two = second.body.data.approvalId as string;
			const policy = generateKeyPairSync('ed25519'),
				delivery = generateKeyPairSync('ed25519'),
				policyPin = pin(policy.publicKey),
				preview = 'Proposed invoice: amount changes from 100 to 120.',
				notBeforeMs = Date.now() - 1000,
				expiresAtMs = Date.now() + 120000;
			process.env.F54_COMBINED_POLICY = 'combined-policy-token-'.repeat(3);
			process.env.F54_COMBINED_DELIVERY = 'combined-delivery-token-'.repeat(3);
			process.env.F54_COMBINED_KEY = randomBytes(32).toString('hex');
			process.env.NRJ8N_F54_AUTHORITY = JSON.stringify({
				policy: { base: 'https://policy.example.test/bridge', keys: [policyPin] },
				delivery: { base: 'https://delivery.example.test/bridge', keys: [pin(delivery.publicKey)] },
				callbackKeys: [],
				tenants: [
					{
						tenantId: project.id,
						activeKeyId: 'key1',
						keys: [{ keyId: 'key1', secretEnv: 'F54_COMBINED_KEY' }],
					},
				],
				bindings: [one, two].map((approvalId) => ({
					tenantId: project.id,
					workflowId: workflow.id,
					approvalId,
					recipientActorId: reviewer.id,
					channel: 'web',
					destinationRef: 'native-web',
					providerActorRef: 'native-member',
					previewKind: 'invoice_amount',
					issuerActorIds: [owner.id],
					workerActorIds: [owner.id],
					policyTokenEnv: 'F54_COMBINED_POLICY',
					deliveryTokenEnv: 'F54_COMBINED_DELIVERY',
				})),
			});
			const transport = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
				const uri = new URL(
					typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
				);
				expect(uri.href).toBe('https://policy.example.test/bridge/card/plan');
				expect(init?.redirect).toBe('error');
				if (typeof init?.body !== 'string') throw Error('Expected canonical plan request.');
				const wire = JSON.parse(init.body) as {
						principal: unknown;
						request: Record<string, unknown>;
					},
					r = wire.request;
				expect([one, two]).toContain(r.approvalId);
				expect(r.workflowId).toBe(workflow.id);
				expect(r.recipientActorId).toBe(reviewer.id);
				expect(r.approvalVersion).toBe(1);
				expect(r.approvalChecksum).toMatch(/^[a-f0-9]{64}$/);
				const body = {
					principal: wire.principal,
					purpose: 'card/plan',
					keyId: policyPin.keyId,
					requestDigest: digest(r),
					expiresAtMs: Date.now() + 30000,
					result: {
						tenantId: project.id,
						workflowId: workflow.id,
						approvalId: r.approvalId,
						approvalVersion: r.approvalVersion,
						approvalChecksum: r.approvalChecksum,
						recipientActorId: reviewer.id,
						channel: 'web',
						destinationRef: 'native-web',
						previewKind: 'invoice_amount',
						preview,
						previewDigest: previewDigest(preview),
						notBeforeMs,
						expiresAtMs,
					},
				};
				return await Promise.resolve(
					new Response(
						JSON.stringify({
							body,
							signature: sign(
								null,
								Buffer.from(canonicalNrj8nJson(['nrj8n-r22-card-v1', body])),
								policy.privateKey,
							).toString('hex'),
						}),
					),
				);
			});
			const cards = await Promise.all(
				[one, two].map(
					async (id, i) =>
						await ownerAgent
							.post(scope54 + '/cards')
							.set('Idempotency-Key', 'card-' + i)
							.send({ approvalId: id, recipientActorId: reviewer.id, channel: 'web' }),
				),
			);
			for (const card of cards) expect(card.status, JSON.stringify(card.body)).toBe(200);
			const cardIds = cards.map((c) => c.body.data.result.id as string);
			const queued = await ownerAgent.post(root54 + '/' + project.id + '/queue-due').send({});
			expect(queued.status, JSON.stringify(queued.body)).toBe(200);
			expect(queued.body.data).toMatchObject({ queued: 2, blocked: 0 });
			const reviews = await Promise.all(
				cardIds.map(
					async (id) => await reviewerAgent.get(scope54 + '/cards/' + id + '/web-review'),
				),
			);
			for (const review of reviews) {
				expect(review.status, JSON.stringify(review.body)).toBe(200);
				expect(review.body.data.rendered.plainText).toBe(preview);
			}
			expect(
				(await unassignedAgent.get(scope54 + '/cards/' + cardIds[0] + '/web-review')).status,
			).toBe(404);
			const token1 = reviews[0].body.data.rendered.actions[0].token as string,
				token2 = reviews[1].body.data.rendered.actions[0].token as string;
			expect(
				(
					await reviewerAgent
						.post(scope54 + '/approvals/' + two + '/web-decision')
						.set('Idempotency-Key', 'cross')
						.send({ token: token1, action: 'approve' })
				).status,
			).toBe(403);
			const approved = await reviewerAgent
				.post(scope54 + '/approvals/' + one + '/web-decision')
				.set('Idempotency-Key', 'approve')
				.send({ token: token1, action: 'approve' });
			expect(approved.status, JSON.stringify(approved.body)).toBe(200);
			expect(approved.body.data.result).toMatchObject({
				approvalId: one,
				approvalVersion: 2,
				outcome: 'approved',
			});
			const edited = await reviewerAgent
				.post(scope54 + '/approvals/' + two + '/web-decision')
				.set('Idempotency-Key', 'edit')
				.send({ token: token2, action: 'edit', editSummary: 'Correct the invoice amount' });
			expect(edited.status, JSON.stringify(edited.body)).toBe(200);
			expect(edited.body.data.result).toMatchObject({
				approvalId: two,
				approvalVersion: 2,
				outcome: 'edit_requested',
			});
			const state1 = await reviewerAgent.get(root03 + '/' + one),
				state2 = await reviewerAgent.get(root03 + '/' + two);
			expect(state1.body.data).toMatchObject({
				status: 'approved',
				quorumMet: true,
				version: 2,
				ownDecision: 'approve',
				canVote: false,
			});
			expect(state2.body.data).toMatchObject({
				status: 'rejected',
				quorumMet: false,
				version: 2,
				ownDecision: 'reject',
				canVote: false,
			});
			expect(
				(
					await reviewerAgent
						.post(scope54 + '/approvals/' + one + '/web-decision')
						.set('Idempotency-Key', 'second-vote')
						.send({ token: token1, action: 'reject' })
				).status,
			).toBe(403);
			expect(transport.mock.calls.length).toBeGreaterThan(5);
		}, 90000);
	},
);
