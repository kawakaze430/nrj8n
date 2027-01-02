import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	HitlApprovalCardService,
	type HitlCardAuthority,
	type CardPlan,
	type CardBinding,
	signApprovalCard,
	previewDigest,
} from 'n8n-core';
import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

describe('F54 real PostgreSQL signed card delivery and canonical decision transaction', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('schedules primary and backup, binds actual preview and recipient, rejects forged actions and commits one canonical decision', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			issuer = { tenantId, actorId: 'issuer' },
			worker = { tenantId, actorId: 'worker' },
			primary = { tenantId, actorId: 'primary' },
			backup = { tenantId, actorId: 'backup' },
			other = { tenantId: randomUUID(), actorId: 'primary' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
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
		const fixture = '"f54_fixture_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(approval_id TEXT PRIMARY KEY,version INTEGER NOT NULL,outcome TEXT NOT NULL)`,
		);
		try {
			await db.query(
				`INSERT INTO ${fixture} VALUES('approve-case',1,'pending'),('edit-case',1,'pending'),('reject-case',1,'pending')`,
			);
			const now = Number(
				(
					await db.query<{ ms: string }>(
						'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms',
					)
				).rows[0]?.ms,
			);
			const signedKey = { keyId: 'tenant-key', secret: randomBytes(32) },
				preview = 'DLP_APPROVED_PREVIEW\n- old\n+ new';
			let changed = false,
				allowed = true,
				invalidReceipt = false;
			const authority: HitlCardAuthority = {
				resolvePlan: async (p, request, phase) => {
					if (
						!allowed ||
						p.tenantId !== tenantId ||
						(phase === 'issue' && p.actorId !== 'issuer') ||
						(phase === 'deliver' && p.actorId !== 'worker') ||
						(phase === 'decide' && p.actorId !== request.recipientActorId) ||
						!['primary', 'backup'].includes(request.recipientActorId)
					)
						return null;
					const plan: CardPlan = {
						...request,
						tenantId,
						approvalVersion: 1,
						previewKind: 'pr_diff',
						preview: changed ? preview + ' modified' : preview,
						previewDigest: previewDigest(changed ? preview + ' modified' : preview),
						destinationRef: 'recipient:' + request.recipientActorId,
						notBeforeMs: request.recipientActorId === 'backup' ? now + 10000 : now - 100,
						expiresAtMs: now + 120000,
					};
					return plan;
				},
				authorizeScheduler: async (p) => p.tenantId === tenantId && p.actorId === 'worker',
				activeKey: async () => signedKey,
				resolveKey: async (_p, keyId) => (keyId === signedKey.keyId ? signedKey : null),
				commitDecision: async (tx, p, b, action, edit) => {
					if (
						p.tenantId !== tenantId ||
						p.actorId !== b.recipientActorId ||
						b.previewDigest !== previewDigest(preview)
					)
						throw new Error('Canonical fixture denied.');
					const outcome =
						action === 'approve' ? 'approved' : action === 'reject' ? 'rejected' : 'edit_requested';
					if (action === 'edit' && !edit) throw new Error('Edit request missing.');
					const r = await tx.query(
						`UPDATE ${fixture} SET version=version+1,outcome=$2 WHERE approval_id=$1 AND version=$3 RETURNING version`,
						[b.approvalId, outcome, b.approvalVersion],
					);
					if (r.rowCount !== 1) throw new Error('Canonical approval already changed.');
					return {
						approvalId: b.approvalId,
						approvalVersion: b.approvalVersion + 1,
						outcome: invalidReceipt ? 'approved' : outcome,
						decisionDigest: previewDigest(outcome),
					};
				},
			};
			const service = new HitlApprovalCardService(db, coordinator, authority);
			const req = {
				approvalId: 'approve-case',
				recipientActorId: 'primary',
				channel: 'slack',
			} as const;
			await expect(
				service.create(issuer, 'role', { ...req, approverRole: 'admin' }),
			).rejects.toThrow();
			await expect(service.create(other, 'foreign', req)).rejects.toThrow();
			const card = (await service.create(issuer, 'primary', req)).result;
			expect((await service.create(issuer, 'primary', req)).deduplicated).toBe(true);
			await expect(
				service.create(issuer, 'primary', { ...req, channel: 'teams' }),
			).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
			const backupCard = (
				await service.create(issuer, 'backup', {
					...req,
					recipientActorId: 'backup',
					channel: 'teams',
				})
			).result;
			await expect(service.queueDue(worker, backupCard.id)).rejects.toMatchObject({
				code: 'HITL_NOT_DUE',
			});
			await expect(service.queueDueForTenant(primary)).rejects.toMatchObject({
				code: 'HITL_SCHEDULER_DENIED',
			});
			expect(await service.queueDueForTenant(worker)).toMatchObject({ queued: 1 });
			const delivered = await service.prepareDelivery(worker, card.id);
			const table = '"' + (prefix + 'nrj8n_hitl_card_grants_f54').replace(/"/g, '""') + '"';
			async function token(id: string) {
				const r = await db.query<{ binding_json: CardBinding }>(
					`SELECT binding_json FROM ${table} WHERE id=$1 AND tenant_id=$2`,
					[id, tenantId],
				);
				const b = r.rows[0]?.binding_json;
				if (!b) throw new Error('Fixture card missing.');
				return signApprovalCard(b, signedKey.secret);
			}
			const primaryToken = await token(card.id);
			expect(JSON.stringify(delivered)).toContain(primaryToken);
			expect(JSON.stringify(delivered)).toContain('plain_text');
			expect(JSON.stringify(delivered)).toContain('DLP_APPROVED_PREVIEW');
			await expect(
				service.update(other, 'slack', 'foreign', { token: primaryToken, action: 'approve' }),
			).rejects.toThrow();
			await expect(
				service.update(backup, 'slack', 'wrong-actor', { token: primaryToken, action: 'approve' }),
			).rejects.toMatchObject({ code: 'HITL_TOKEN_INVALID' });
			await expect(
				service.update(primary, 'teams', 'wrong-channel', {
					token: primaryToken,
					action: 'approve',
				}),
			).rejects.toMatchObject({ code: 'HITL_TOKEN_INVALID' });
			await expect(
				service.update(primary, 'slack', 'role', {
					token: primaryToken,
					action: 'approve',
					approverRole: 'admin',
				}),
			).rejects.toThrow();
			changed = true;
			await expect(
				service.update(primary, 'slack', 'changed', { token: primaryToken, action: 'approve' }),
			).rejects.toMatchObject({ code: 'HITL_PLAN_CHANGED' });
			changed = false;
			allowed = false;
			await expect(
				service.update(primary, 'slack', 'denied', { token: primaryToken, action: 'approve' }),
			).rejects.toThrow();
			allowed = true;
			const results = await Promise.allSettled(
				Array.from(
					{ length: 12 },
					async (_, i) =>
						await service.update(primary, 'slack', 'race-' + i, {
							token: primaryToken,
							action: 'approve',
						}),
				),
			);
			expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
			expect(
				(await db.query(`SELECT outcome,version FROM ${fixture} WHERE approval_id='approve-case'`))
					.rows[0],
			).toMatchObject({ outcome: 'approved', version: 2 });
			await sleep(Math.max(0, now + 10100 - Date.now()));
			expect(await service.queueDueForTenant(worker)).toMatchObject({ queued: 1 });
			const backupDelivery = await service.prepareDelivery(worker, backupCard.id);
			expect(JSON.stringify(backupDelivery)).toContain('AdaptiveCard');
			await expect(
				service.update(backup, 'teams', 'too-late', {
					token: await token(backupCard.id),
					action: 'approve',
				}),
			).rejects.toThrow('Canonical approval already changed');
			const editCard = (
				await service.create(issuer, 'edit', { ...req, approvalId: 'edit-case', channel: 'web' })
			).result;
			await service.queueDue(worker, editCard.id);
			const editToken = await token(editCard.id);
			invalidReceipt = true;
			await expect(
				service.update(primary, 'web', 'invalid-edit', {
					token: editToken,
					action: 'edit',
					editSummary: 'Change requested',
				}),
			).rejects.toMatchObject({ code: 'HITL_RECEIPT_INVALID' });
			expect(
				(await db.query(`SELECT version FROM ${fixture} WHERE approval_id='edit-case'`)).rows[0],
			).toMatchObject({ version: 1 });
			invalidReceipt = false;
			const edited = await service.update(primary, 'web', 'valid-edit', {
				token: editToken,
				action: 'edit',
				editSummary: 'Change requested',
			});
			expect(edited.result.outcome).toBe('edit_requested');
			const rejectCard = (
				await service.create(issuer, 'reject', {
					...req,
					approvalId: 'reject-case',
					channel: 'r25_email',
				})
			).result;
			await service.queueDue(worker, rejectCard.id);
			expect(
				(
					await service.update(primary, 'r25_email', 'reject', {
						token: await token(rejectCard.id),
						action: 'reject',
					})
				).result.outcome,
			).toBe('rejected');
			const rows = await db.query(`SELECT * FROM ${table} WHERE tenant_id=$1`, [tenantId]),
				outbox = await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30);
			expect(outbox).toHaveLength(4);
			for (const artifact of [rows.rows, outbox]) {
				const serialized = JSON.stringify(artifact);
				expect(serialized).not.toContain(primaryToken);
				expect(serialized).not.toContain(preview);
				expect(serialized).not.toContain(signedKey.secret.toString('hex'));
			}
			await expect(db.query(`DELETE FROM ${table} WHERE id=$1`, [card.id])).rejects.toThrow(
				'Approval card evidence is immutable',
			);
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	}, 90_000);
});
