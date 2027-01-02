import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomUUID } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	HybridSearchService,
	type HybridSearchAuthority,
} from 'n8n-core';
describe('F14 actual hybrid rank fusion and search ACL', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('requires index receipts and rejects cross-tenant ranked or ACL responses', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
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
		const input = { indexName: 'index', documentId: 'a', revision: 'rev' };
		let vectorReady = false,
			badScope = false,
			badAcl = false,
			vectorUnavailable = false;
		const index = {
			tenantId,
			indexName: 'index',
			indexRevision: 'idx-rev',
			aclGeneration: 'acl-v1',
			indexRef: 'r24-ref',
		};
		const candidates = ['hidden', 'a', 'b'].map((documentId) => ({ documentId, revision: 'rev' }));
		const authority: HybridSearchAuthority = {
			authorize: async (p, name) => p.tenantId === tenantId && name === 'index',
			resolveDocument: async (_p, req) => ({
				...req,
				tenantId,
				contentRef: 'protected-content',
				contentDigest: 'a'.repeat(64),
				aclDigest: 'b'.repeat(64),
			}),
			syncIndex: async (_p, d, operationId) => ({
				...d,
				operationId,
				receiptId: vectorReady ? 'vector-receipt' : 'lexical-receipt',
				lexicalIndexed: true,
				vectorIndexed: vectorReady,
			}),
			resolveIndex: async () => index,
			lexical: async (_p, s, requestId) => ({
				state: 'ranked',
				scope: badScope ? { ...s, tenantId: 'other' } : s,
				requestId,
				channel: 'lexical',
				candidates,
			}),
			vector: async (_p, s, requestId) =>
				vectorUnavailable
					? { state: 'unavailable' }
					: {
							state: 'ranked',
							scope: s,
							requestId,
							channel: 'vector',
							candidates: [candidates[2], candidates[1]],
						},
			filterAuthorized: async (_p, s, items) =>
				items
					.filter((x) => x.documentId !== 'hidden')
					.map((x) => ({
						...x,
						...s,
						tenantId: badAcl ? 'other' : s.tenantId,
						contentRef: 'ref-' + x.documentId,
						allowed: true,
					})),
		};
		const service = new HybridSearchService(db, coordinator, authority);
		await expect(
			service.create({ ...owner, tenantId: randomUUID() }, 'bad', input),
		).rejects.toMatchObject({ code: 'SEARCH_FORBIDDEN' });
		const pending = await service.create(owner, 'index', input);
		expect(pending.status).toBe('pending');
		expect((await service.create(owner, 'index', input)).id).toBe(pending.id);
		await expect(
			service.create(owner, 'index', { ...input, revision: 'changed' }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		expect(await service.update(worker, { id: pending.id })).toMatchObject({
			status: 'degraded_lexical',
		});
		vectorReady = true;
		expect(await service.update(worker, { id: pending.id })).toMatchObject({ status: 'indexed' });
		const result = await service.query(owner, { indexName: 'index', query: 'fixture query' });
		expect(result.mode).toBe('hybrid');
		expect(result.results.map((r) => r.documentId)).toEqual(['a', 'b']);
		expect(result.results[0]).toMatchObject({ lexicalRank: 1, vectorRank: 2, contentRef: 'ref-a' });
		expect(result.results[1]).toMatchObject({ lexicalRank: 2, vectorRank: 1 });
		expect(JSON.stringify(result)).not.toContain('hidden');
		vectorUnavailable = true;
		expect(
			await service.query(owner, { indexName: 'index', query: 'fixture query' }),
		).toMatchObject({ mode: 'lexical_only', degradedFallbackUsed: true });
		badScope = true;
		await expect(
			service.query(owner, { indexName: 'index', query: 'fixture query' }),
		).rejects.toMatchObject({ code: 'SEARCH_RESULT_SCOPE_MISMATCH' });
		badScope = false;
		badAcl = true;
		await expect(
			service.query(owner, { indexName: 'index', query: 'fixture query' }),
		).rejects.toMatchObject({ code: 'SEARCH_ACL_SCOPE_MISMATCH' });
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, pending.id)).toBeNull();
	});
});
