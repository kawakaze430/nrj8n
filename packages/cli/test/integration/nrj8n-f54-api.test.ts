import {
	createTeamProject,
	createWorkflow,
	linkUserToProject,
	testDb,
} from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import * as Core from 'n8n-core';
import {
	canonicalNrj8nJson,
	previewDigest,
	type CanonicalCardPort,
	type CardDeliveryProof,
} from 'n8n-core';
import {
	createHash,
	generateKeyPairSync,
	randomBytes,
	randomUUID,
	sign,
	type KeyObject,
} from 'node:crypto';
import { vi } from 'vitest';
import { Nrj8nF03CardPortFactory } from '@/services/nrj8n-f03-card-port.service';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envs = [
		'NRJ8N_F54_AUTHORITY',
		'F54_POLICY_TOKEN',
		'F54_DELIVERY_TOKEN',
		'F54_TENANT_KEY',
	] as const,
	original = new Map(envs.map((n) => [n, process.env[n]]));
const digest = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const pin = (key: KeyObject) => ({
	keyId: createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex'),
	pem: key.export({ type: 'spki', format: 'pem' }).toString(),
	expiresAtMs: Date.now() + 3600000,
});
beforeEach(async () => {
	for (const k of envs) delete process.env[k];
	await testDb.truncate(['WorkflowEntity', 'User', 'Project']);
});
afterEach(() => {
	vi.restoreAllMocks();
	for (const k of envs) {
		const value = original.get(k);
		if (value === undefined) delete process.env[k];
		else process.env[k] = value;
	}
});
describe('F54 native scoped interactive card and signed provider boundary', () => {
	test('requires canonical port; delivers through idempotent signed gateway, validates identity, commits web and Slack actions once', async () => {
		const [owner, reviewer, outsider] = await Promise.all([
				createOwner(),
				createMember(),
				createMember(),
			]),
			project = await createTeamProject(undefined, owner);
		await linkUserToProject(reviewer, project, 'project:admin');
		const workflow = await createWorkflow({}, project),
			principal = { tenantId: project.id, actorId: owner.id },
			recipient = { tenantId: project.id, actorId: reviewer.id };
		const root = '/api/v2/nrj8n/multi-channel-interactive-hitl-approval-cards',
			path = root + '/' + project.id + '/' + workflow.id,
			agent = server.authAgentFor(owner, { noRest: true }),
			recipientAgent = server.authAgentFor(reviewer, { noRest: true });
		const webId = randomUUID(),
			slackId = randomUUID(),
			webInput = { approvalId: webId, recipientActorId: reviewer.id, channel: 'web' },
			slackInput = { approvalId: slackId, recipientActorId: reviewer.id, channel: 'slack' };
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(
				(
					await agent
						.post(path + '/cards')
						.set('Idempotency-Key', 'unavailable')
						.send(webInput)
				).status,
			).toBe(503);
			return;
		}
		if (!('readF03CardSnapshot' in Core))
			expect(
				(
					await agent
						.post(path + '/cards')
						.set('Idempotency-Key', 'missing-f03')
						.send(webInput)
				).status,
			).toBe(503);
		// Standalone F54 host test uses a real transactional fixture for the F03
		// port; the actual implementation and DB tests live in PR #7.
		const table = '"f54_fixture_' + randomUUID().replaceAll('-', '') + '"',
			prefix = Container.get(DatabaseConfig).tablePrefix;
		await source.query(`CREATE TABLE ${table}(id TEXT PRIMARY KEY,snapshot JSONB NOT NULL)`);
		const notBeforeMs = Date.now() - 1000,
			expiresAtMs = Date.now() + 120000;
		const snapshots = [webId, slackId].map((approvalId) => ({
			approvalId,
			tenantId: project.id,
			workflowId: workflow.id,
			nodeId: workflow.nodes[0].id,
			creatorId: owner.id,
			version: 1,
			status: 'pending',
			expiresAtMs: expiresAtMs + 10000,
			auditChecksum: digest([approvalId, 'snapshot']),
			recipientAssigned: true,
			recipientHasVoted: false,
		}));
		try {
			for (const snapshot of snapshots)
				await source.query(`INSERT INTO ${table}(id,snapshot) VALUES($1,$2::jsonb)`, [
					snapshot.approvalId,
					JSON.stringify(snapshot),
				]);
			let commits = 0;
			vi.spyOn(Container.get(Nrj8nF03CardPortFactory), 'create').mockImplementation((authorize) => {
				const read: CanonicalCardPort['read'] = async (db, tenant, id, actor) => {
					if (tenant !== project.id || actor !== reviewer.id) return null;
					return (
						(
							await db.query<{ snapshot: (typeof snapshots)[number] }>(
								`SELECT snapshot FROM ${table} WHERE id=$1`,
								[id],
							)
						).rows[0]?.snapshot ?? null
					);
				};
				return {
					read,
					commit: async (db, p, b, action, editSummary) => {
						const row = (
							await db.query<{ snapshot: (typeof snapshots)[number] }>(
								`SELECT snapshot FROM ${table} WHERE id=$1 FOR UPDATE`,
								[b.approvalId],
							)
						).rows[0]?.snapshot;
						if (
							!row ||
							row.version !== b.approvalVersion ||
							row.recipientHasVoted ||
							!(await authorize(db, p, row.workflowId, [p.actorId]))
						)
							throw Error('Fixture canonical decision denied.');
						const next = {
							...row,
							version: row.version + 1,
							status: action === 'approve' ? 'approved' : 'rejected',
							recipientHasVoted: true,
							auditChecksum: digest([row.auditChecksum, action, editSummary]),
						};
						await db.query(`UPDATE ${table} SET snapshot=$2::jsonb WHERE id=$1`, [
							row.approvalId,
							JSON.stringify(next),
						]);
						commits++;
						return {
							approvalId: row.approvalId,
							approvalVersion: next.version,
							outcome:
								action === 'edit'
									? 'edit_requested'
									: action === 'approve'
										? 'approved'
										: 'rejected',
							decisionDigest: next.auditChecksum,
						};
					},
				};
			});
			const policy = generateKeyPairSync('ed25519'),
				delivery = generateKeyPairSync('ed25519'),
				callback = generateKeyPairSync('ed25519'),
				policyPin = pin(policy.publicKey),
				deliveryPin = pin(delivery.publicKey),
				callbackPin = pin(callback.publicKey),
				preview = 'Invoice changes from 100 to 120 (fixture)';
			process.env.F54_POLICY_TOKEN = 'policy-fixture-token-'.repeat(3);
			process.env.F54_DELIVERY_TOKEN = 'delivery-fixture-token-'.repeat(3);
			process.env.F54_TENANT_KEY = randomBytes(32).toString('hex');
			const bindings = [webInput, slackInput].map((input) => ({
				...input,
				tenantId: project.id,
				workflowId: workflow.id,
				destinationRef: 'dest-' + input.channel,
				providerActorRef: 'provider-reviewer',
				previewKind: 'invoice_amount',
				issuerActorIds: [owner.id],
				workerActorIds: [owner.id],
				policyTokenEnv: 'F54_POLICY_TOKEN',
				deliveryTokenEnv: 'F54_DELIVERY_TOKEN',
			}));
			process.env.NRJ8N_F54_AUTHORITY = JSON.stringify({
				policy: { base: 'https://r22.example.test/bridge', keys: [policyPin] },
				delivery: { base: 'https://channel.example.test/bridge', keys: [deliveryPin] },
				callbackKeys: [{ ...callbackPin, tenantId: project.id, channel: 'slack' }],
				tenants: [
					{
						tenantId: project.id,
						activeKeyId: 'one',
						keys: [{ keyId: 'one', secretEnv: 'F54_TENANT_KEY' }],
					},
				],
				bindings,
			});
			const receipts = new Map<string, CardDeliveryProof['receipt']>(),
				tokens = new Map<string, string>();
			let sends = 0,
				lost = true,
				forgedPlan = false;
			const transport = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
				const uri = new URL(
						typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
					),
					isPolicy = uri.hostname === 'r22.example.test',
					purpose = uri.pathname.replace('/bridge/', '');
				if (typeof init?.body !== 'string') throw Error('Missing gateway JSON.');
				const env = JSON.parse(init.body) as {
					principal: unknown;
					request: Record<string, unknown>;
				};
				expect(init.redirect).toBe('error');
				expect(new Headers(init.headers).get('Authorization')).toBe(
					'Bearer ' + (isPolicy ? process.env.F54_POLICY_TOKEN : process.env.F54_DELIVERY_TOKEN),
				);
				let result: unknown;
				if (purpose === 'card/plan') {
					const requested = env.request,
						f = bindings.find(
							(b) => b.approvalId === requested.approvalId && b.channel === requested.channel,
						);
					if (!f) throw Error('No matching fixture card plan.');
					expect(requested.workflowId).toBe(workflow.id);
					expect(requested.recipientActorId).toBe(reviewer.id);
					expect(requested.approvalChecksum).toBe(digest([f.approvalId, 'snapshot']));
					result = {
						tenantId: project.id,
						workflowId: workflow.id,
						approvalChecksum: requested.approvalChecksum,
						approvalId: f.approvalId,
						recipientActorId: reviewer.id,
						channel: f.channel,
						approvalVersion: requested.approvalVersion,
						previewKind: f.previewKind,
						preview,
						previewDigest: previewDigest(preview),
						destinationRef: f.destinationRef,
						notBeforeMs,
						expiresAtMs,
					};
				} else {
					expect(env.principal).toEqual(principal);
					const r = env.request,
						deliveryKey = r.deliveryKey as string;
					if (purpose === 'delivery/lookup') {
						const receipt = receipts.get(deliveryKey);
						result = receipt ? { state: 'found', receipt } : { state: 'absent' };
					} else if (purpose === 'delivery/idempotency') result = { idempotent: true };
					else if (purpose === 'delivery/send') {
						if (receipts.has(deliveryKey)) throw Error('Duplicate provider message.');
						const rendered = r.rendered as {
							channel: string;
							actions?: Array<{ token: string }>;
							blocks?: Array<{ type: string; elements?: Array<{ value: string }> }>;
						};
						expect(rendered.channel).toBe(r.channel);
						expect(JSON.stringify(rendered)).toContain(preview);
						const token =
							rendered.channel === 'web'
								? rendered.actions?.[0]?.token
								: rendered.blocks?.find((b) => b.type === 'actions')?.elements?.[0]?.value;
						if (!token) throw Error('Actual signed action token required.');
						tokens.set(rendered.channel, token);
						const receipt = {
							cardId: r.cardId as string,
							deliveryKey,
							channel: r.channel as 'web' | 'slack',
							destinationRef: r.destinationRef as string,
							providerMessageRef: 'message:' + (r.channel as 'web' | 'slack'),
							sentAtMs: Date.now(),
						};
						receipts.set(deliveryKey, receipt);
						sends++;
						result = receipt;
						if (lost) {
							lost = false;
							throw Error('Provider acknowledgment lost.');
						}
					} else throw Error('Unexpected provider purpose ' + purpose);
				}
				const body = {
					principal: env.principal,
					purpose,
					keyId: (isPolicy ? policyPin : deliveryPin).keyId,
					requestDigest: digest(env.request),
					expiresAtMs: Date.now() + 30000,
					result,
				};
				const signer = isPolicy ? (forgedPlan ? delivery : policy) : delivery;
				return await Promise.resolve(
					new Response(
						JSON.stringify({
							body,
							signature: sign(
								null,
								Buffer.from(
									canonicalNrj8nJson([
										isPolicy ? 'nrj8n-r22-card-v1' : 'nrj8n-f54-delivery-v1',
										body,
									]),
								),
								signer.privateKey,
							).toString('hex'),
						}),
					),
				);
			});
			expect(
				(
					await agent
						.post(path + '/cards')
						.set('Idempotency-Key', 'fake-preview')
						.send({ ...webInput, preview: 'invented' })
				).status,
			).toBe(400);
			expect(
				(
					await server
						.authAgentFor(outsider, { noRest: true })
						.post(path + '/cards')
						.set('Idempotency-Key', 'foreign')
						.send(webInput)
				).status,
			).toBe(403);
			forgedPlan = true;
			expect(
				(
					await agent
						.post(path + '/cards')
						.set('Idempotency-Key', 'forged')
						.send(webInput)
				).status,
			).toBe(403);
			forgedPlan = false;
			const web = await agent
					.post(path + '/cards')
					.set('Idempotency-Key', 'web')
					.send(webInput),
				slack = await agent
					.post(path + '/cards')
					.set('Idempotency-Key', 'slack')
					.send(slackInput);
			expect(web.status, JSON.stringify(web.body)).toBe(200);
			expect(slack.status, JSON.stringify(slack.body)).toBe(200);
			const webCard = web.body.data.result.id as string,
				slackCard = slack.body.data.result.id as string;
			expect(
				(await agent.post(root + '/' + project.id + '/queue-due').send({})).body.data,
			).toMatchObject({ queued: 2, blocked: 0 });
			const dispatch = async () => await agent.post(root + '/' + project.id + '/dispatch').send({});
			expect((await dispatch()).status).toBe(503);
			expect(sends).toBe(1);
			const outbox = '"' + (prefix + 'nrj8n_mutation_outbox').replaceAll('"', '""') + '"';
			await source.query(
				`UPDATE ${outbox} SET available_at=clock_timestamp() WHERE tenant_id=$1 AND topic='com.kestrel.r03.multi_channel_interactive_hitl_approval_cards.v1' AND delivered_at IS NULL`,
				[project.id],
			);
			for (let i = 0; i < 2; i++) {
				const result = await dispatch();
				expect(result.status, JSON.stringify(result.body)).toBe(200);
				expect(result.body.data.state).toBe('delivered');
			}
			expect(sends).toBe(2);
			expect(receipts.size).toBe(2);
			const evidenceTable =
					'"' + (prefix + 'nrj8n_f54_delivery_evidence').replaceAll('"', '""') + '"',
				evidence = (await source.query(
					`SELECT receipt,proof FROM ${evidenceTable} WHERE tenant_id=$1`,
					[project.id],
				)) as unknown[];
			expect(evidence).toHaveLength(2);
			for (const token of tokens.values()) expect(JSON.stringify(evidence)).not.toContain(token);
			const inbox = await recipientAgent.get(path + '/web-inbox');
			expect(inbox.status, JSON.stringify(inbox.body)).toBe(200);
			expect(inbox.body.data.items).toEqual([
				{
					cardId: webCard,
					approvalId: webId,
					approvalVersion: 1,
					previewKind: 'invoice_amount',
					expiresAtMs,
				},
			]);
			expect(inbox.body.data.nextCursor).toBeNull();
			expect(JSON.stringify(inbox.body)).not.toContain(preview);
			expect((await agent.get(path + '/web-inbox')).body.data.items).toEqual([]);
			expect(
				(await recipientAgent.get(path + '/web-inbox?after=' + webCard)).body.data.items,
			).toEqual([]);
			expect((await recipientAgent.get(path + '/web-inbox?after=not-an-id')).status).toBe(400);
			const review = await recipientAgent.get(path + '/cards/' + webCard + '/web-review');
			expect(review.status, JSON.stringify(review.body)).toBe(200);
			expect(review.body.data.rendered.plainText).toBe(preview);
			expect((await agent.get(path + '/cards/' + webCard + '/web-review')).status).toBe(404);
			const webToken = review.body.data.rendered.actions[0].token as string;
			expect(webToken).toBe(tokens.get('web'));
			expect(
				(
					await recipientAgent
						.post(path + '/approvals/' + slackId + '/web-decision')
						.set('Idempotency-Key', 'wrong-approval')
						.send({ token: webToken, action: 'approve' })
				).status,
			).toBe(403);
			const accepted = await recipientAgent
				.post(path + '/approvals/' + webId + '/web-decision')
				.set('Idempotency-Key', 'accept')
				.send({ token: webToken, action: 'approve' });
			expect(accepted.status, JSON.stringify(accepted.body)).toBe(200);
			expect(accepted.body.data.result).toMatchObject({ approvalId: webId, outcome: 'approved' });
			expect(commits).toBe(1);
			expect((await recipientAgent.get(path + '/web-inbox')).body.data.items).toEqual([]);
			const slackToken = tokens.get('slack');
			expect(slackToken?.slice(0, 36)).toBe(slackCard);
			const input = { token: slackToken, action: 'edit', editSummary: 'Check the invoice total' },
				body = {
					principal: recipient,
					approvalId: slackId,
					channel: 'slack',
					providerActorRef: 'provider-reviewer',
					eventId: 'event-42',
					requestDigest: digest(input),
					keyId: callbackPin.keyId,
					expiresAtMs: Date.now() + 30000,
				};
			const message = {
				body,
				signature: sign(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f54-provider-callback-v1', body])),
					callback.privateKey,
				).toString('hex'),
				input,
			};
			const callbackPath = root + '/bridge/provider-callback';
			expect(
				(
					await server.restlessAgent
						.post(callbackPath)
						.send({ ...message, body: { ...body, providerActorRef: 'wrong' } })
				).status,
			).toBe(403);
			expect(
				(
					await server.restlessAgent
						.post(callbackPath)
						.send({ ...message, input: { ...input, action: 'approve', editSummary: undefined } })
				).status,
			).toBe(403);
			const action = await server.restlessAgent.post(callbackPath).send(message);
			expect(action.status, JSON.stringify(action.body)).toBe(200);
			expect(action.body.result).toMatchObject({ approvalId: slackId, outcome: 'edit_requested' });
			expect(commits).toBe(2);
			expect((await server.restlessAgent.post(callbackPath).send(message)).status).toBe(403);
			expect(commits).toBe(2);
			expect(transport.mock.calls.length).toBeGreaterThan(10);
		} finally {
			await source.query(`DROP TABLE ${table}`);
		}
	}, 90000);
});
