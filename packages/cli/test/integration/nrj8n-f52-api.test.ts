import { createTeamProject, linkUserToProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { canonicalNrj8nJson, cdcTextDigest, cdcWireDigest } from 'n8n-core';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-cdc'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
describe('F52 native signed CDC gateways and cursor commit', () => {
	it('verifies trusted source and ACL, prevents unassigned dispatch and indexes only redacted text into both targets', async () => {
		const db = Container.get(DataSource);
		if (db.options.type !== 'postgres') return;
		const [owner, worker, other] = await Promise.all([
			createOwner(),
			createMember(),
			createMember(),
		]);
		const project = await createTeamProject(undefined, owner);
		await Promise.all(
			[worker, other].map(
				async (person) => await linkUserToProject(person, project, 'project:admin'),
			),
		);
		const names = ['source', 'acl', 'dlp', 'r24', 'r42'] as const;
		const gateways = Object.fromEntries(
			names.map((name) => {
				const pair = generateKeyPairSync('ed25519'),
					pin = {
						keyId: createHash('sha256')
							.update(pair.publicKey.export({ type: 'spki', format: 'der' }))
							.digest('hex'),
						pem: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
						expiresAtMs: Date.now() + 600000,
					};
				return [
					name,
					{
						pair,
						pin,
						base: 'https://' + name + '.example.test/v1',
						tokenEnv: 'F52_TEST_' + name.toUpperCase(),
					},
				];
			}),
		);
		const envs = ['NRJ8N_F52_GATEWAYS', ...names.map((name) => gateways[name].tokenEnv)],
			old = new Map(envs.map((name) => [name, process.env[name]]));
		const text = 'customer alice@example.test',
			redacted = 'customer [REDACTED_EMAIL]',
			range = {
				sourceType: 'postgres_wal',
				streamName: 'wal-project',
				fromCursor: '0/1',
				toCursor: '0/2',
				targets: ['r24_meilisearch', 'r42_lightrag'],
			},
			doc = {
				eventId: 'event-1',
				documentId: 'doc-1',
				sourceRevision: 'rev-1',
				operation: 'upsert',
				contentRef: 'source-ref',
				contentDigest: cdcTextDigest(text),
				observedAt: new Date(Date.now() - 1000).toISOString(),
			};
		let forged = true,
			applyCount = 0;
		const applied = new Map<string, unknown>();
		try {
			for (const name of names)
				process.env[gateways[name].tokenEnv] = 'fixture-token-' + name + '-'.repeat(40);
			process.env.NRJ8N_F52_GATEWAYS = JSON.stringify({
				...Object.fromEntries(
					names.map((name) => [
						name,
						{
							base: gateways[name].base,
							tokenEnv: gateways[name].tokenEnv,
							keys: [gateways[name].pin],
						},
					]),
				),
				bindings: [
					{
						tenantId: project.id,
						sourceType: range.sourceType,
						streamName: range.streamName,
						captureActors: [owner.id],
						targets: range.targets,
					},
				],
				workers: [{ tenantId: project.id, actorId: worker.id }],
			});
			vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
				const uri = new URL(
						typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
					),
					name = uri.hostname.split('.')[0],
					gateway = gateways[name];
				if (!gateway || typeof init?.body !== 'string') throw Error('Unexpected gateway');
				expect(new Headers(init.headers).get('Authorization')).toBe(
					'Bearer ' + process.env[gateway.tokenEnv],
				);
				expect(init.redirect).toBe('error');
				const wire = JSON.parse(init.body) as {
					principal: { tenantId: string; actorId: string };
					purpose: string;
					nonce: string;
					requestDigest: string;
					request: Record<string, unknown>;
				};
				expect(wire.principal.tenantId).toBe(project.id);
				expect(wire.requestDigest).toBe(cdcWireDigest(wire.request));
				const request = wire.request;
				let result: unknown;
				switch (wire.purpose) {
					case 'connector/page':
						expect(wire.principal.actorId).toBe(owner.id);
						result = { ...range, flushReason: 'idle', records: [doc] };
						break;
					case 'r22/acl':
						expect(wire.principal.actorId).toBe(owner.id);
						result = [
							{
								eventId: doc.eventId,
								documentId: doc.documentId,
								aclVersion: 'acl-v1',
								tags: ['project:' + project.id],
							},
						];
						break;
					case 'connector/content':
						expect(wire.principal.actorId).toBe(worker.id);
						expect(request.contentDigest).toBe(doc.contentDigest);
						result = { text };
						break;
					case 'r22/dlp':
						expect(request.text).toBe(text);
						result = {
							safe: true,
							policyVersion: 'dlp-v1',
							inputDigest: cdcTextDigest(text),
							outputDigest: cdcTextDigest(redacted),
							text: redacted,
							redactedCount: 1,
						};
						break;
					case 'index/lookup': {
						const receipt = applied.get(String(request.operationId));
						result = receipt ? { state: 'found', receipt } : { state: 'absent' };
						break;
					}
					case 'index/idempotency':
						result = { idempotent: true };
						break;
					case 'index/apply': {
						expect(request.redactedText).toBe(redacted);
						expect(JSON.stringify(request)).not.toContain('alice@example.test');
						expect(request.aclTags).toEqual(['project:' + project.id]);
						const op = String(request.operationId);
						expect(applied.has(op)).toBe(false);
						applyCount++;
						result = {
							operationId: op,
							eventId: request.eventId,
							documentId: request.documentId,
							sourceOrder: request.sourceOrder,
							target: request.target,
							providerReceiptId: name + '-receipt',
							indexState: 'searchable',
							redactedDigest: request.redactedDigest,
						};
						applied.set(op, result);
						break;
					}
					default:
						throw Error('Unexpected provider purpose');
				}
				const body = {
					principal: wire.principal,
					purpose: wire.purpose,
					nonce: wire.nonce,
					requestDigest: wire.requestDigest,
					keyId: gateway.pin.keyId,
					expiresAtMs: Date.now() + 20000,
					result,
				};
				const signature =
					forged && wire.purpose === 'connector/page'
						? '0'.repeat(128)
						: sign(
								null,
								Buffer.from(canonicalNrj8nJson(['nrj8n-f52-gateway-v1', body])),
								gateway.pair.privateKey,
							).toString('hex');
				return await Promise.resolve(new Response(JSON.stringify({ body, signature })));
			});
			const root = '/r03/v1/cdc/' + project.id,
				ownerAgent = server.authAgentFor(owner, { noRest: true }),
				workerAgent = server.authAgentFor(worker, { noRest: true }),
				otherAgent = server.authAgentFor(other, { noRest: true }),
				cursor = root + '/streams/postgres_wal/wal-project';
			expect(
				(
					await otherAgent
						.post(root + '/capture')
						.set('Idempotency-Key', 'denied')
						.send(range)
				).status,
			).toBe(403);
			expect(
				(
					await ownerAgent
						.post(root + '/capture')
						.set('Idempotency-Key', 'forged')
						.send(range)
				).status,
			).toBe(403);
			forged = false;
			const captured = await ownerAgent
				.post(root + '/capture')
				.set('Idempotency-Key', 'capture')
				.send(range);
			expect(captured.status, JSON.stringify(captured.body)).toBe(200);
			expect(captured.body.data.result).toMatchObject({
				actualDocumentCount: 1,
				indexedTargetReceipts: 0,
				status: 'queued',
			});
			expect((await ownerAgent.get(cursor)).body.data.committedCursor).toBe('0/1');
			expect((await otherAgent.post(root + '/dispatch').send({})).status).toBe(403);
			expect(applyCount).toBe(0);
			const result1 = await workerAgent.post(root + '/dispatch').send({});
			expect(result1.status, JSON.stringify(result1.body)).toBe(200);
			expect(applyCount).toBe(1);
			expect((await ownerAgent.get(cursor)).body.data.committedCursor).toBe('0/1');
			const result2 = await workerAgent.post(root + '/dispatch').send({});
			expect(result2.status, JSON.stringify(result2.body)).toBe(200);
			expect(applyCount).toBe(2);
			expect((await ownerAgent.get(cursor)).body.data).toMatchObject({
				committedCursor: '0/2',
				pendingBatchId: null,
			});
			expect((await workerAgent.post(root + '/dispatch').send({})).body.data).toBeNull();
			const prefix = Container.get(DatabaseConfig).tablePrefix,
				table = '"' + (prefix + 'nrj8n_cdc_stream_batches_f52').replaceAll('"', '""') + '"';
			const data = (await db.query('SELECT payload FROM ' + table + ' WHERE tenant_id=$1', [
				project.id,
			])) as unknown[];
			expect(data).toHaveLength(1);
			expect(JSON.stringify(data)).not.toContain('alice@example.test');
		} finally {
			vi.restoreAllMocks();
			for (const name of envs) {
				const v = old.get(name);
				if (v === undefined) delete process.env[name];
				else process.env[name] = v;
			}
		}
	}, 90000);
});
