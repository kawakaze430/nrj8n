import { createTeamProject, linkUserToProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { vi } from 'vitest';

import { Nrj8nHybridSearchHost } from '@/services/nrj8n-hybrid-search-host';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-hybrid-search'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
});
function canonical(value: unknown): string {
	if (value === null || typeof value !== 'object') return JSON.stringify(value);
	if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
	const record = value as Record<string, unknown>;
	return (
		'{' +
		Object.keys(record)
			.sort()
			.map((k) => JSON.stringify(k) + ':' + canonical(record[k]))
			.join(',') +
		'}'
	);
}
const digest = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex');

describe('F14 native signed R24/F52/R22 search', () => {
	test('index receipt, independent document ACL, signed retrieval and fail-closed fallback', async () => {
		const owner = await createOwner(),
			[worker, other] = await Promise.all([createMember(), createMember()]);
		const project = await createTeamProject(undefined, owner),
			foreign = await createTeamProject(undefined, owner);
		await linkUserToProject(worker, project, 'project:admin');
		await linkUserToProject(other, project, 'project:admin');
		const root = '/api/v2/nrj8n/r24-hybrid-lexical-vector-search-adapter/',
			path = root + project.id;
		const actor = server.authAgentFor(owner, { noRest: true }),
			stranger = server.authAgentFor(other, { noRest: true });
		const input = { indexName: 'project-index', documentId: 'a', revision: 'r1' };
		const create = async (key: string, document: unknown = input) =>
			await actor
				.post(path + '/index')
				.set('Idempotency-Key', key)
				.send({ schemaVersion: 1, document });
		const query = async (agent = actor) =>
			await agent
				.post(path + '/query')
				.send({ schemaVersion: 1, search: { indexName: input.indexName, query: 'private-query' } });
		expect((await server.restlessAgent.get(path + '/index')).status).toBe(401);
		expect((await actor.get(path + '/index').set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await create('sqlite')).status).toBe(503);
			return;
		}
		const keys = [
			generateKeyPairSync('ed25519'),
			generateKeyPairSync('ed25519'),
			generateKeyPairSync('ed25519'),
		];
		const endpoints = [
			'https://f52.example.test/doc',
			'https://r24.example.test/hybrid',
			'https://r22.example.test/acl',
		].map((url, i) => ({
			url,
			tokenEnv: 'NRJ8N_F14_TOKEN_TEST_' + i,
			publicKeyPem: keys[i].publicKey.export({ type: 'spki', format: 'pem' }).toString(),
		}));
		for (const [i, e] of endpoints.entries()) vi.stubEnv(e.tokenEnv, 'fixture-search-token-' + i);
		vi.stubEnv(
			'NRJ8N_F14_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				bindings: [
					{
						tenantId: project.id,
						workerActorId: worker.id,
						workerIndexes: [input.indexName],
						grants: [
							{
								actorId: owner.id,
								indexes: [input.indexName],
								actions: ['index', 'query', 'read'],
							},
							{ actorId: other.id, indexes: [input.indexName], actions: ['query', 'read'] },
						],
						f52: endpoints[0],
						r24: endpoints[1],
						r22: endpoints[2],
					},
				],
			}),
		);
		let vectorReady = false,
			vectorDown = false,
			badSignature = false,
			flipGeneration = false,
			generation = 'g1',
			syncCalls = 0;
		const scope = () => ({
			tenantId: project.id,
			indexName: input.indexName,
			indexRevision: 'index-r1',
			aclGeneration: generation,
			indexRef: 'r24:index',
		});
		const candidates = ['hidden', 'a', 'b'].map((documentId) => ({ documentId, revision: 'r1' }));
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			if (typeof init?.body !== 'string') throw Error('Missing request.');
			const target = new URL(
					typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
				),
				i = endpoints.findIndex((x) => x.url === target.href);
			expect(i).toBeGreaterThanOrEqual(0);
			expect(init.redirect).toBe('error');
			const headers = new Headers(init.headers);
			expect(headers.get('Authorization')).toBe('Bearer fixture-search-token-' + i);
			const m = JSON.parse(init.body) as {
				contract: string;
				schemaVersion: number;
				principal: { tenantId: string; actorId: string };
				operationId: string;
				purpose: string;
				nonce: string;
				request: Record<string, unknown>;
			};
			expect(m.principal.tenantId).toBe(project.id);
			expect(m.contract).toBe(
				i === 0
					? 'nrj8n.f52.cdc.document.v1'
					: i === 1
						? 'contracts.search.hybrid.http.v1'
						: 'contracts.auth.rebac.grpc.v1',
			);
			const q = m.request;
			let result: unknown;
			if (m.purpose === 'source') {
				expect(i).toBe(0);
				const request = q.input as typeof input;
				result = {
					...request,
					tenantId: project.id,
					contentRef: 'source-ref',
					contentDigest: 'a'.repeat(64),
					aclDigest: 'b'.repeat(64),
				};
			} else if (m.purpose === 'sync') {
				expect(i).toBe(1);
				syncCalls++;
				expect(m.principal.actorId).toBe(worker.id);
				expect(headers.get('Idempotency-Key')).toBe(m.operationId + ':sync');
				expect(q.requireSourceRevisionCas).toBe(true);
				expect(q.allowMonotonicVectorRepair).toBe(true);
				const doc = q.document as {
					tenantId: string;
					indexName: string;
					documentId: string;
					revision: string;
					contentDigest: string;
					aclDigest: string;
				};
				result = {
					tenantId: doc.tenantId,
					indexName: doc.indexName,
					documentId: doc.documentId,
					revision: doc.revision,
					contentDigest: doc.contentDigest,
					aclDigest: doc.aclDigest,
					operationId: m.operationId,
					receiptId: vectorReady ? 'both' : 'lexical',
					lexicalIndexed: true,
					vectorIndexed: vectorReady,
				};
			} else if (m.purpose === 'index') result = scope();
			else if (m.purpose === 'lexical' || m.purpose === 'vector') {
				expect(q.query).toBe('private-query');
				if (vectorDown && m.purpose === 'vector')
					return new Response('unavailable', { status: 503 });
				result = {
					state: 'ranked',
					scope: q.scope,
					requestId: q.requestId,
					channel: m.purpose,
					candidates: m.purpose === 'lexical' ? candidates : [candidates[2], candidates[1]],
				};
			} else {
				expect(m.purpose).toBe('acl');
				expect(i).toBe(2);
				const s = q.scope as ReturnType<typeof scope>;
				result =
					m.principal.actorId === other.id
						? []
						: (q.candidates as typeof candidates)
								.filter((x) => x.documentId !== 'hidden')
								.map((x) => ({
									...x,
									tenantId: s.tenantId,
									indexName: s.indexName,
									indexRevision: s.indexRevision,
									aclGeneration: s.aclGeneration,
									contentRef: 'ref-' + x.documentId,
									allowed: true,
								}));
				if (flipGeneration) generation = 'g2';
			}
			const body = {
				contract: m.contract,
				schemaVersion: 1,
				tenantId: project.id,
				actorId: m.principal.actorId,
				purpose: m.purpose,
				operationId: m.operationId,
				nonce: m.nonce,
				requestDigest: digest(q),
				expiresAtMs: Date.now() + 60000,
				result,
			};
			const signatureHex =
				badSignature && m.purpose === 'vector'
					? '0'.repeat(128)
					: sign(
							null,
							Buffer.from(canonical(['nrj8n-f14-wire-v1', body])),
							keys[i].privateKey,
						).toString('hex');
			return new Response(JSON.stringify({ body, signatureHex }));
		});
		expect((await create('forged', { ...input, content: 'raw' })).status).toBe(400);
		expect((await create('wrong-index', { ...input, indexName: 'other-index' })).status).toBe(403);
		const created = await create('one');
		expect(created.status).toBe(202);
		const id = String(created.body.data.id);
		expect((await create('one')).body.data.id).toBe(id);
		expect((await create('one', { ...input, revision: 'changed' })).status).toBe(409);
		expect((await stranger.get(path + '/index/' + id)).status).toBe(404);
		expect(
			(await stranger.get(path + '/index').query({ indexName: input.indexName })).body.data.items,
		).toEqual([]);
		expect((await actor.get(root + foreign.id + '/index/' + id)).status).toBe(404);
		const host = Container.get(Nrj8nHybridSearchHost),
			principal = { tenantId: project.id, actorId: worker.id };
		expect(await host.dispatchConfigured({ tenantId: project.id, actorId: other.id })).toEqual([]);
		expect(await host.dispatchConfigured(principal)).toMatchObject([
			{ id, status: 'degraded_lexical' },
		]);
		const db = Container.get(DataSource),
			prefix = Container.get(DatabaseConfig).tablePrefix,
			outbox = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${outbox} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND topic='nrj8n.search.sync'`,
			[project.id],
		);
		vectorReady = true;
		expect(await host.dispatchConfigured(principal)).toMatchObject([{ id, status: 'indexed' }]);
		expect(syncCalls).toBe(2);
		expect((await actor.get(path + '/index/' + id + '/progress')).text).toContain('indexed');
		const searched = await query();
		expect(searched.body.data.mode).toBe('hybrid');
		expect(searched.body.data.results).toMatchObject([
			{ documentId: 'a', lexicalRank: 1, vectorRank: 2, contentRef: 'ref-a' },
			{ documentId: 'b', lexicalRank: 2, vectorRank: 1 },
		]);
		expect(JSON.stringify(searched.body)).not.toContain('hidden');
		expect((await query(stranger)).body.data.results).toEqual([]);
		vectorDown = true;
		const degraded = await query();
		expect(degraded.body.data.mode).toBe('lexical_only');
		expect(degraded.headers['x-degraded-fallback']).toBe('true');
		vectorDown = false;
		badSignature = true;
		expect((await query()).status).toBe(409);
		badSignature = false;
		flipGeneration = true;
		expect((await query()).status).toBe(409);
	}, 90000);
});
