import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	assertCanvasEditLock,
	createNrj8nQueryExecutor,
	LiveCanvasCrdtService,
	Nrj8nMutationCoordinator,
	type CanvasAuthorizer,
	type CanvasDocumentProvider,
	type CanvasCommentValidator,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F77 actual PostgreSQL review threads and lease-bound canvas overlay', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('isolates 20 editors, allows one node lease, retains review threads and checks canonical projection', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			editors = Array.from({ length: 20 }, (_, i) => ({
				tenantId,
				actorId: 'actor-' + i,
				clientId: 'client-' + i,
			})),
			owner = editors[0];
		const workflowId = 'workflow-a',
			documentId = 'document-a';
		const authorize: CanvasAuthorizer = async (p, w, action, nodeId) =>
			(
				w === workflowId &&
					editors.some(
						(e) =>
							e.tenantId === p.tenantId && e.actorId === p.actorId && e.clientId === p.clientId,
					) &&
					(!['create', 'resolve', 'archive'].includes(action) || p.actorId === owner.actorId) &&
					(!nodeId || ['node-a', 'node-b'].includes(nodeId))
			);
		let available = true;
		const documents: CanvasDocumentProvider = async (p, w) =>
			(
				available && p.tenantId === tenantId && w === workflowId
					? {
							tenantId,
							workflowId,
							documentId,
							revision: 4,
							stateDigest: 'a'.repeat(64),
							nodeIds: ['node-a', 'node-b'],
							cursors: editors.map((e, i) => ({
								actorId: e.actorId,
								clientId: e.clientId,
								x: i,
								y: i,
								nodeId: 'node-a',
								expiresAtMs: Date.now() + 30_000,
							})),
						}
					: null
			);
		const content: CanvasCommentValidator = async (_p, _w, _node, body) =>
			!body.includes('SECRET');
		const db = createNrj8nQueryExecutor({
			async query(sql, params, useStructuredResult) {
				const queryRunner = source.createQueryRunner();
				try {
					return await queryRunner.query(sql, params, useStructuredResult);
				} finally {
					await queryRunner.release();
				}
			},
		}, prefix);
		{
			const coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
			const service = new LiveCanvasCrdtService(db, coordinator, authorize, documents, content);
			available = false;
			await expect(service.create(owner, 'offline', { workflowId })).rejects.toMatchObject({
				code: 'CANVAS_DOCUMENT_UNAVAILABLE',
			});
			available = true;
			const created = await Promise.all(
				Array.from(
					{ length: 3 },
					async () => await service.create(owner, 'create', { workflowId }),
				),
			);
			expect(created.filter((r) => !r.deduplicated)).toHaveLength(1);
			const id = created[0].result.id;
			expect(await service.getById({ ...owner, tenantId: randomUUID() }, id)).toBeNull();
			expect((await service.getById(owner, id))?.snapshot.cursors).toHaveLength(20);
			const attempts = await Promise.allSettled(
				editors.map(async (editor) => ({
					editor,
					answer: await service.update(editor, id, 'acquire', {
						action: 'acquire',
						nodeId: 'node-a',
					}),
				})),
			);
			const winners = attempts.filter((result) => result.status === 'fulfilled');
			expect(winners).toHaveLength(1);
			const won = winners[0];
			if (won.status !== 'fulfilled' || !won.value.answer?.result.leaseToken)
				throw new Error('Missing winning node lease');
			const lease = won.value.answer.result.leaseToken,
				editor = won.value.editor,
				other = editors.find((e) => e.actorId !== editor.actorId);
			if (!other) throw new Error('Missing second editor');
			expect((await service.getById(owner, id))?.locks).toHaveLength(1);
			expect(JSON.stringify((await service.getById(owner, id))?.locks)).not.toContain(lease);
			const runner = source.createQueryRunner();
			await runner.connect();
			await runner.startTransaction();
			const transactionDb = createNrj8nQueryExecutor(runner, prefix);
			try {
				await assertCanvasEditLock(transactionDb, editor, id, documentId, 'node-a', lease);
				await expect(
					assertCanvasEditLock(transactionDb, other, id, documentId, 'node-a', lease),
				).rejects.toMatchObject({ code: 'CANVAS_LOCK_REQUIRED' });
				await expect(
					assertCanvasEditLock(transactionDb, editor, id, 'another-document', 'node-a', lease),
				).rejects.toMatchObject({ code: 'CANVAS_LOCK_REQUIRED' });
				await runner.commitTransaction();
			} catch (error) {
				await runner.rollbackTransaction();
				throw error;
			} finally {
				await runner.release();
			}
			await expect(
				service.update(other, id, 'wrong-release', {
					action: 'release',
					nodeId: 'node-a',
					leaseToken: lease,
				}),
			).rejects.toMatchObject({ code: 'CANVAS_LEASE_CHANGED' });
			await service.update(editor, id, 'renew', {
				action: 'renew',
				nodeId: 'node-a',
				leaseToken: lease,
			});
			await service.update(editor, id, 'release', {
				action: 'release',
				nodeId: 'node-a',
				leaseToken: lease,
			});
			expect((await service.getById(owner, id))?.locks).toHaveLength(0);
			await expect(
				service.update(owner, id, 'secret', {
					action: 'comment',
					nodeId: 'node-a',
					parentId: null,
					body: 'SECRET',
				}),
			).rejects.toMatchObject({ code: 'CANVAS_COMMENT_DENIED' });
			const root = (
				await service.update(owner, id, 'root', {
					action: 'comment',
					nodeId: 'node-a',
					parentId: null,
					body: 'Review this transformation',
				})
			)?.result.commentId;
			if (!root) throw new Error('Missing review root');
			await expect(
				service.update(other, id, 'wrong-node', {
					action: 'comment',
					nodeId: 'node-b',
					parentId: root,
					body: 'wrong',
				}),
			).rejects.toThrow('Comment parent/root is mismatched');
			const reply = await service.update(other, id, 'reply', {
				action: 'comment',
				nodeId: 'node-a',
				parentId: root,
				body: 'Reviewed',
			});
			expect(reply?.result.commentId).toBeTruthy();
			expect(
				(
					await service.update(other, id, 'reply', {
						action: 'comment',
						nodeId: 'node-a',
						parentId: root,
						body: 'Reviewed',
					})
				)?.deduplicated,
			).toBe(true);
			await expect(
				service.update(other, id, 'resolve-unauthorized', { action: 'resolve', rootId: root }),
			).rejects.toMatchObject({ code: 'CANVAS_ACCESS_DENIED' });
			await service.update(owner, id, 'resolve', { action: 'resolve', rootId: root });
			await expect(
				service.update(other, id, 'late-reply', {
					action: 'comment',
					nodeId: 'node-a',
					parentId: root,
					body: 'late',
				}),
			).rejects.toThrow('Comment parent/root is mismatched or resolved');
			const view = await service.getById(owner, id);
			expect(view?.comments).toHaveLength(2);
			expect(view?.comments.find((c) => c.id === root)?.resolved_at).not.toBeNull();
			const table = '"' + (prefix + 'nrj8n_canvas_comments_f77').replace(/"/g, '""') + '"';
			await expect(
				db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND session_id=$2`, [tenantId, id]),
			).rejects.toThrow('Review comments are immutable');
			if (!view) throw new Error('Missing view');
			expect((await service.remove(owner, id, 'archive', view.version))?.result.status).toBe(
				'archived',
			);
		}
	}, 60_000);
});
