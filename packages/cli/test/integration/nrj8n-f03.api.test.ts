import {
	createTeamProject,
	createWorkflow,
	linkUserToProject,
	testDb,
} from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRelationRepository } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, generateKeyPairSync, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from 'n8n-core';
import { once } from 'node:events';
import WebSocket from 'ws';

import { AuthService } from '@/auth/auth.service';
import { AUTH_COOKIE_NAME } from '@/constants';
import { installHitlWebSocket } from '@/services/nrj8n-hitl-websocket';
import { HITL_WS_PATH, HITL_WS_PROTOCOL, HITL_TICKET_PREFIX } from '@/services/nrj8n-hitl-stream-ticket';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const testServer = setupTestServer({
	endpointGroups: ['nrj8n-hitl-approval'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});

const route = (projectId: string, workflowId: string) =>
	`/nrj8n/projects/${projectId}/workflows/${workflowId}/human-in-the-loop-approval-nodes`;

describe('F03 mounted human approval API', () => {
	beforeEach(async () => await testDb.truncate(['User', 'Project']));
	it('authenticates, enforces actual workflow/project ownership, active assignment and replay authorization', async () => {
		const [owner, reviewerA, reviewerB, unassigned, outsider] = await Promise.all([
			createOwner(),
			createMember(),
			createMember(),
			createMember(),
			createMember(),
		]);
		const [project, other] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, owner),
		]);
		await Promise.all(
			[reviewerA, reviewerB, unassigned].map(
				async (member) => await linkUserToProject(member, project, 'project:admin'),
			),
		);
		const [workflow, foreign] = await Promise.all([
			createWorkflow({}, project),
			createWorkflow({}, other),
		]);
		const url = route(project.id, workflow.id);
		const ownerAgent = testServer.authAgentFor(owner);
		const input = {
			workflowId: workflow.id,
			nodeId: workflow.nodes[0].id,
			title: 'Gate',
			requiredQuorum: 2,
			approvers: [reviewerA.id, reviewerB.id],
			expiresInSeconds: 3600,
			metadata: { private: 'not visible in status responses' },
		};
		expect(
			(await testServer.authlessAgent.post(url).set('Idempotency-Key', 'create').send(input))
				.status,
		).toBe(401);
		expect(
			(
				await testServer
					.authAgentFor(outsider)
					.post(url)
					.set('Idempotency-Key', 'create')
					.send(input)
			).status,
		).toBe(403);
		expect(
			(
				await ownerAgent
					.post(url)
					.set('Idempotency-Key', 'create')
					.set('x-actor-id', reviewerA.id)
					.send(input)
			).status,
		).toBe(403);
		const db = Container.get(DataSource);
		if (db.options.type !== 'postgres') {
			expect((await ownerAgent.post(url).set('Idempotency-Key', 'create').send(input)).status).toBe(
				503,
			);
			return;
		}
		expect(
			(
				await ownerAgent
					.post(route(project.id, foreign.id))
					.set('Idempotency-Key', 'foreign')
					.send({ ...input, workflowId: foreign.id })
			).status,
		).toBe(404);
		expect(
			(
				await ownerAgent
					.post(url)
					.set('Idempotency-Key', 'wrong-node')
					.send({ ...input, nodeId: 'missing' })
			).status,
		).toBe(404);
		expect(
			(
				await ownerAgent
					.post(url)
					.set('Idempotency-Key', 'wrong-approver')
					.send({ ...input, approvers: [reviewerA.id, outsider.id] })
			).status,
		).toBe(403);
		const created = await ownerAgent.post(url).set('Idempotency-Key', 'create').send(input);
		expect(created.status).toBe(201);
		const id = String(created.body.data.approvalId);
		const detail = `${url}/${id}`;
		const replay = await ownerAgent.post(url).set('Idempotency-Key', 'create').send(input);
		expect(replay.status).toBe(200);
		expect(replay.body.data.approvalId).toBe(id);
		expect((await ownerAgent.get(`${route(other.id, foreign.id)}/${id}`)).status).toBe(404);
		expect((await testServer.authAgentFor(unassigned).get(detail)).status).toBe(404);
		const reviewerAgent = testServer.authAgentFor(reviewerA);
		const status = await reviewerAgent.get(detail);
		expect(status.status).toBe(200);
		expect(status.body.data).toMatchObject({
			status: 'pending',
			ownDecision: null,
			requiredQuorum: 2,
		});
		expect(status.body.data).not.toHaveProperty('metadata');
		expect(status.body.data).not.toHaveProperty('approvers');
		const vote = { version: 1, decision: 'approve', lamportClock: 0 };
		expect(
			(
				await reviewerAgent
					.post(`${detail}/decision`)
					.set('Idempotency-Key', 'spoof')
					.send({ ...vote, actorId: reviewerB.id })
			).status,
		).toBe(400);
		expect(
			(
				await ownerAgent
					.post(`${detail}/decision`)
					.set('Idempotency-Key', 'owner-not-assigned')
					.send(vote)
			).status,
		).toBe(404);
		const [first, second] = await Promise.all([
			reviewerAgent.post(`${detail}/decision`).set('Idempotency-Key', 'vote-a').send(vote),
			testServer
				.authAgentFor(reviewerB)
				.post(`${detail}/decision`)
				.set('Idempotency-Key', 'vote-b')
				.send(vote),
		]);
		expect(first.status).toBe(200);
		expect(second.status).toBe(200);
		expect([first.body.data.status, second.body.data.status].sort()).toEqual([
			'approved',
			'pending',
		]);
		const progress = await reviewerAgent.get(`${detail}/progress`).set('Last-Event-ID', '1');
		expect(progress.status).toBe(200);
		expect(progress.headers['content-type']).toContain('text/event-stream');
		expect(progress.text).toContain('"status":"approved"');
		expect(progress.text).not.toContain('not visible in status responses');
		await Container.get(ProjectRelationRepository).delete({
			projectId: project.id,
			userId: reviewerA.id,
		});
		expect((await reviewerAgent.get(detail)).status).toBe(403);
		expect(
			(await reviewerAgent.post(`${detail}/decision`).set('Idempotency-Key', 'vote-a').send(vote))
				.status,
		).toBe(403);
	});
});

const digest = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const publicId = (key: KeyObject) =>
	createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex');
describe('F03 versioned durable F41 approval runtime', () => {
	it('creates exactly one 30-day gate, exposes only authorized inbox state and signs the terminal quorum receipt', async () => {
		if (Container.get(DataSource).options.type !== 'postgres') return;
		await testDb.truncate(['User', 'Project']);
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
		const workflow = await createWorkflow({}, project),
			principal = { tenantId: project.id, actorId: owner.id };
		const nodeId = workflow.nodes[0].id,
			executionId = 'f41-execution',
			revision = 'a'.repeat(64),
			runId = digest(['f41-run', project.id, workflow.id, executionId]),
			operationId = digest(['f41-step', runId, nodeId]);
		const request = {
			tenantId: project.id,
			workflowId: workflow.id,
			executionId,
			revision,
			runId,
			stepId: nodeId,
			kind: 'approval',
			operationId,
			inputDigest: 'b'.repeat(64),
			inputRef: 'f41-input',
			adapterRef: 'f03:approval',
		};
		const policy = {
			nodeId,
			title: '30-day approval gate',
			requiredQuorum: 2,
			approvers: [a.id, b.id],
			expiresInSeconds: 2592000,
		};
		const projection = generateKeyPairSync('ed25519'),
			receiptSigner = generateKeyPairSync('ed25519');
		const envs = [
				'NRJ8N_F03_AUTHORITY',
				'F03_PROJECTION_KEY',
				'F03_RECEIPT_KEY',
				'F03_WORKER_TOKEN',
			] as const,
			original = new Map(envs.map((name) => [name, process.env[name]]));
		try {
			process.env.F03_PROJECTION_KEY = projection.privateKey
				.export({ format: 'pem', type: 'pkcs8' })
				.toString();
			process.env.F03_RECEIPT_KEY = receiptSigner.privateKey
				.export({ format: 'pem', type: 'pkcs8' })
				.toString();
			process.env.F03_WORKER_TOKEN = 'f03-worker-token-'.repeat(3);
			process.env.NRJ8N_F03_AUTHORITY = JSON.stringify({
				projectionPrivateKeyEnv: 'F03_PROJECTION_KEY',
				receiptPrivateKeyEnv: 'F03_RECEIPT_KEY',
				bindings: [{ principal, request, policy, tokenEnv: 'F03_WORKER_TOKEN' }],
			});
			const root = '/api/v2/nrj8n/human-in-the-loop-approval-nodes',
				path = root + '/' + project.id + '/' + workflow.id,
				bridge = root + '/bridge/step/',
				wire = { principal, workflowId: workflow.id, request },
				token = 'Bearer ' + process.env.F03_WORKER_TOKEN;
			const ownerAgent = testServer.authAgentFor(owner, { noRest: true }),
				reviewerA = testServer.authAgentFor(a, { noRest: true }),
				reviewerB = testServer.authAgentFor(b, { noRest: true }),
				outsider = testServer.authAgentFor(unassigned, { noRest: true });
			const call = async (purpose: string, body: object = wire) =>
				await testServer.restlessAgent
					.post(bridge + purpose)
					.set('Authorization', token)
					.send(body);
			expect(
				(
					await testServer.restlessAgent
						.post(bridge + 'execute')
						.set('Authorization', 'Bearer ' + 'false'.repeat(10))
						.send(wire)
				).status,
			).toBe(403);
			expect(
				(await call('execute', { ...wire, request: { ...request, inputDigest: 'c'.repeat(64) } }))
					.status,
			).toBe(403);
			expect(
				(await call('execute', { ...wire, request: { ...request, adapterRef: 'other' } })).status,
			).toBe(403);
			const untrusted = { workflowId: workflow.id, ...policy };
			expect(
				(
					await ownerAgent
						.post(path)
						.set('Idempotency-Key', 'f03-f41:' + operationId)
						.send(untrusted)
				).status,
			).toBe(400);
			expect(
				(
					await ownerAgent
						.post(path)
						.set('Idempotency-Key', 'fake-proof')
						.send({ ...untrusted, metadata: { nrj8nF41Binding: {} } })
				).status,
			).toBe(400);
			const absent = await call('lookup');
			expect(absent.status).toBe(200);
			expect(absent.body.body.result).toEqual({ state: 'absent' });
			const capable = await call('idempotency');
			expect(capable.status).toBe(200);
			expect(capable.body.body.result).toEqual({ idempotent: true });
			const before = Date.now();
			const createResults = await Promise.all([call('execute'), call('execute')]);
			for (const response of createResults) {
				expect(response.status, JSON.stringify(response.body)).toBe(200);
				expect(response.body.body.result).toBeNull();
				expect(
					verify(
						null,
						Buffer.from(canonicalNrj8nJson(['nrj8n-f03-runtime-v1', response.body.body])),
						projection.publicKey,
						Buffer.from(response.body.signature, 'hex'),
					),
				).toBe(true);
			}
			const pending = await call('lookup');
			expect(pending.body.body.result).toEqual({ state: 'unknown' });
			const inbox = await reviewerA.get(path);
			expect(inbox.status, JSON.stringify(inbox.body)).toBe(200);
			expect(inbox.body.data.items).toHaveLength(1);
			const entry = inbox.body.data.items[0],
				id = entry.id as string,
				detail = path + '/' + id;
			expect(entry).toMatchObject({ status: 'pending', requiredQuorum: 2, canVote: true });
			expect(Date.parse(entry.expiresAt)).toBeGreaterThanOrEqual(before + 2592000000);
			expect(Date.parse(entry.expiresAt)).toBeLessThanOrEqual(Date.now() + 2592000000);
			expect(JSON.stringify(inbox.body)).not.toContain('nrj8nF41Binding');
			expect(JSON.stringify(inbox.body)).not.toContain(request.inputDigest);
			expect((await outsider.get(path)).body.data.items).toEqual([]);
			expect(
				(
					await outsider
						.post(detail + '/decision')
						.set('Idempotency-Key', 'outsider')
						.send({ version: 1, decision: 'approve', lamportClock: 0 })
				).status,
			).toBe(404);
			expect((await call('output')).status).toBe(403);
			const vote = { version: 1, decision: 'approve', lamportClock: 0 };
			const votes = await Promise.all([
				reviewerA
					.post(detail + '/decision')
					.set('Idempotency-Key', 'first')
					.send(vote),
				reviewerB
					.post(detail + '/decision')
					.set('Idempotency-Key', 'second')
					.send(vote),
			]);
			expect(votes.map((v) => v.status)).toEqual([200, 200]);
			expect(votes.map((v) => v.body.data.status).sort()).toEqual(['approved', 'pending']);
			const terminal = await call('lookup');
			expect(terminal.status, JSON.stringify(terminal.body)).toBe(200);
			expect(terminal.body.body).toMatchObject({
				principal,
				workflowId: workflow.id,
				purpose: 'step/lookup',
				requestDigest: digest(request),
				keyId: publicId(projection.publicKey),
				result: { state: 'found' },
			});
			expect(
				verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f03-runtime-v1', terminal.body.body])),
					projection.publicKey,
					Buffer.from(terminal.body.signature, 'hex'),
				),
			).toBe(true);
			const receipt = terminal.body.body.result.receipt;
			expect(receipt).toMatchObject({
				tenantId: project.id,
				workflowId: workflow.id,
				executionId,
				revision,
				runId,
				stepId: nodeId,
				kind: 'approval',
				operationId,
				inputDigest: request.inputDigest,
				outcome: 'completed',
				outputRef: 'f03-approval:' + id,
				keyId: publicId(receiptSigner.publicKey),
			});
			const bytes = Buffer.from(
				JSON.stringify([
					'nrj8n-f41-step-v1',
					receipt.tenantId,
					receipt.workflowId,
					receipt.executionId,
					receipt.revision,
					receipt.runId,
					receipt.stepId,
					receipt.kind,
					receipt.operationId,
					receipt.inputDigest,
					receipt.outputDigest,
					receipt.outputRef,
					receipt.outcome,
					receipt.receiptId,
					receipt.keyId,
				]),
				'utf8',
			);
			expect(
				verify(null, bytes, receiptSigner.publicKey, Buffer.from(receipt.signatureHex, 'hex')),
			).toBe(true);
			const output = await call('output');
			expect(output.status).toBe(200);
			expect(output.body.body.result).toMatchObject({
				approvalId: id,
				version: 3,
				status: 'approved',
			});
			expect(digest(output.body.body.result)).toBe(receipt.outputDigest);
			expect((await call('execute')).body.body.result).toEqual(receipt);
			const stream = await reviewerA.get(detail + '/progress').set('Last-Event-ID', '1');
			expect(stream.status).toBe(200);
			expect(stream.text).toContain('"status":"approved"');
			await Container.get(ProjectRelationRepository).delete({
				projectId: project.id,
				userId: a.id,
			});
			expect((await call('lookup')).status).toBe(403);
		} finally {
			for (const name of envs) {
				const value = original.get(name);
				if (value === undefined) delete process.env[name];
				else process.env[name] = value;
			}
		}
	}, 90000);
});

describe('F03 binary WebSocket and compact reconnect', () => {
	it('authenticates one-use session-bound tickets, sends ordered binary deltas and compacts missed votes', async () => {
		const source = Container.get(DataSource);
		await testDb.truncate(['User', 'Project']);
		const owner = await createOwner(), a = await createMember(), b = await createMember();
		const project = await createTeamProject(undefined, owner);
		await linkUserToProject(a, project, 'project:admin');
		await linkUserToProject(b, project, 'project:admin');
		const workflow = await createWorkflow({}, project);
		const path = '/api/v2/nrj8n/human-in-the-loop-approval-nodes/' + project.id + '/' + workflow.id;
		const ownerAgent = testServer.authAgentFor(owner, { noRest: true });
		const actor = testServer.authAgentFor(a, { noRest: true });
		const reviewer = testServer.authAgentFor(b, { noRest: true });
		const input = {
			workflowId: workflow.id, nodeId: workflow.nodes[0].id, title: 'Binary progress gate',
			requiredQuorum: 2, approvers: [a.id, b.id], expiresInSeconds: 3600,
			metadata: { private: 'binary-private-fixture' },
		};
		const created = await ownerAgent.post(path).set('Idempotency-Key', 'binary-create').send(input);
		if (source.options.type !== 'postgres') {
			expect(created.status).toBe(503);
			return;
		}
		expect(created.status).toBe(201);
		const id = String(created.body.data.approvalId), detail = path + '/' + id;
		const address = testServer.httpServer.address();
		if (!address || typeof address === 'string') throw new Error('Test server port missing.');
		const origin = 'http://127.0.0.1:' + address.port;
		const auth = Container.get(AuthService);
		const cookie = AUTH_COOKIE_NAME + '=' + auth.issueJWT(a, a.mfaEnabled, 'test-browser-id');
		const otherCookie = AUTH_COOKIE_NAME + '=' + auth.issueJWT(b, b.mfaEnabled, 'test-browser-id');
		const mint = async (afterVersion: number, session = cookie, requestDetail = detail) =>
			await testServer.restlessAgent.post(requestDetail + '/stream-ticket').set('Host', '127.0.0.1:' + address.port)
				.set('Origin', origin).set('Cookie', session).send({ schemaVersion: 1, afterVersion });
		const stop = installHitlWebSocket(testServer.httpServer, source, Container.get(DatabaseConfig), auth);
		const sockets: WebSocket[] = [];
		const open = (ticket: string, session = cookie, requestOrigin = origin) => {
			const ws = new WebSocket(origin.replace('http:', 'ws:') + HITL_WS_PATH,
				[HITL_WS_PROTOCOL, HITL_TICKET_PREFIX + ticket], { headers: { Origin: requestOrigin, Cookie: session } });
			sockets.push(ws);
			return ws;
		};
		const readFrame = async (next: Promise<unknown[]>) => {
			const [data, binary] = await next;
			expect(binary).toBe(true);
			expect(Buffer.isBuffer(data)).toBe(true);
			if (!Buffer.isBuffer(data)) throw new Error('Expected binary frame.');
			const text = data.toString('utf8');
			expect(text).not.toContain('binary-private-fixture');
			expect(text).not.toContain(b.id);
			return JSON.parse(text) as Record<string, unknown>;
		};
		try {
			expect((await mint(99)).status).toBe(400);
			const minted = await mint(0);
			expect(minted.status).toBe(200);
			const ticket = String(minted.body.data.ticket);
			expect(ticket).toMatch(/^[a-f0-9]{64}$/);
			// The wrong session and a foreign origin must not consume a valid ticket.
			await expect(once(open(ticket, otherCookie), 'open')).rejects.toThrow();
			await expect(once(open(ticket, cookie, 'https://foreign.example.test'), 'open')).rejects.toThrow();
			const socket = open(ticket);
			const first = once(socket, 'message', { signal: AbortSignal.timeout(5000) });
			await once(socket, 'open', { signal: AbortSignal.timeout(5000) });
			expect(socket.protocol).toBe(HITL_WS_PROTOCOL);
			expect(await readFrame(first)).toMatchObject({
				schemaVersion: 1, kind: 'snapshot', id, baseVersion: 0, version: 1, lamportClock: 0,
				snapshot: { status: 'pending', canVote: true, ownDecision: null },
			});
			await expect(once(open(ticket), 'open')).rejects.toThrow();
			const next = once(socket, 'message', { signal: AbortSignal.timeout(5000) });
			const vote = { version: 1, decision: 'approve', lamportClock: 0 };
			expect((await actor.post(detail + '/decision').set('Idempotency-Key', 'binary-a').send(vote)).status).toBe(200);
			expect(await readFrame(next)).toMatchObject({
				kind: 'delta', id, baseVersion: 1, version: 2, lamportClock: 1,
				delta: { status: 'pending', approvals: 1, ownDecision: 'approve', canVote: false },
			});
			const disconnected = once(socket, 'close');
			socket.close();
			await disconnected;
			expect((await reviewer.post(detail + '/decision').set('Idempotency-Key', 'binary-b').send(vote)).status).toBe(200);
			const reconnect = await mint(1);
			expect(reconnect.status).toBe(200);
			const resumed = open(String(reconnect.body.data.ticket));
			const compacted = once(resumed, 'message', { signal: AbortSignal.timeout(5000) });
			await once(resumed, 'open', { signal: AbortSignal.timeout(5000) });
			expect(await readFrame(compacted)).toMatchObject({
				kind: 'snapshot', baseVersion: 1, version: 3, lamportClock: 2,
				snapshot: { status: 'approved', approvals: 2, quorumMet: true, canVote: false },
			});
			// A server-side expired ticket must be rejected without reading approval state.
			const expiry = await mint(3);
			expect(expiry.status).toBe(200);
			const expiredTicket = String(expiry.body.data.ticket);
			const tickets = source.driver.escape(Container.get(DatabaseConfig).tablePrefix + 'nrj8n_f03_stream_tickets');
			const expiredDigest = createHash('sha256').update(expiredTicket, 'utf8').digest('hex');
			await source.query(`UPDATE ${tickets} SET expires_at=clock_timestamp()-interval '1 millisecond' WHERE token_digest=$1`, [expiredDigest]);
			await expect(once(open(expiredTicket), 'open')).rejects.toThrow();

			// A live subscription must stop after the reviewer loses membership.
			const otherGate = await ownerAgent.post(path).set('Idempotency-Key', 'binary-revoke')
				.send({ ...input, title: 'Revoke live gate' });
			expect(otherGate.status).toBe(201);
			const otherDetail = path + '/' + String(otherGate.body.data.approvalId);
			const grant = await mint(0, cookie, otherDetail);
			expect(grant.status).toBe(200);
			const revoked = open(String(grant.body.data.ticket));
			const waiting = once(revoked, 'message', { signal: AbortSignal.timeout(5000) });
			await once(revoked, 'open', { signal: AbortSignal.timeout(5000) });
			expect(await readFrame(waiting)).toMatchObject({ kind: 'snapshot', version: 1 });
			const ended = once(revoked, 'close', { signal: AbortSignal.timeout(5000) });
			await Container.get(ProjectRelationRepository).delete({ projectId: project.id, userId: a.id });
			expect((await ended)[0]).toBe(1008);
			expect((await mint(3)).status).toBe(403);
		} finally {
			for (const socket of sockets) socket.terminate();
			await stop();
		}
	}, 90000);
});
