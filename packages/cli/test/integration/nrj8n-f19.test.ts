import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	ImporterTemplateService,
	type ImporterAuthority,
} from 'n8n-core';
import { randomBytes, randomUUID } from 'node:crypto';

describe('F19 actual PostgreSQL import preview and disabled draft materialization', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('converts supported export topology, strips source credentials, denies unmapped and races one disabled draft', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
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
		const fixture = '"f19_fixture_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(id TEXT PRIMARY KEY,workspace TEXT NOT NULL,draft JSONB NOT NULL)`,
		);
		try {
			let invalid = false;
			const auth: ImporterAuthority = {
				authorize: async (pr, w) =>
					pr.tenantId === tenantId && pr.actorId === 'owner' && w === 'workspace',
				resolveNodeVersions: async (_pr, _w, types) => Object.fromEntries(types.map((t) => [t, 1])),
				createDisabledDraft: async (tx, _pr, w, draft, draftDigest) => {
					const id = randomUUID();
					await tx.query(`INSERT INTO ${fixture} VALUES($1,$2,$3::jsonb)`, [
						id,
						w,
						JSON.stringify(draft),
					]);
					return { workflowId: id, active: false, draftDigest: invalid ? 'wrong' : draftDigest };
				},
			};
			const service = new ImporterTemplateService(db, coordinator, auth, randomBytes(32)),
				secret = 'DO_NOT_PERSIST_SOURCE_CREDENTIALS';
			const doc = {
				nodes: [
					{ name: 'Start', type: 'n8n-nodes-base.manualTrigger', parameters: {} },
					{
						name: 'HTTP',
						type: 'n8n-nodes-base.httpRequest',
						parameters: { url: secret },
						credentials: { api: secret },
					},
				],
				connections: { Start: { main: [[{ node: 'HTTP', type: 'main', index: 0 }]] } },
			};
			const input = {
				workspaceId: 'workspace',
				templateName: 'Import',
				sourcePlatform: 'n8n',
				document: doc,
			};
			await expect(service.create(other, 'cross', input)).rejects.toMatchObject({
				code: 'IMPORT_ACCESS_DENIED',
			});
			const c = (await service.create(p, 'create', input)).result;
			expect(c.preview).toMatchObject({ unmappedCount: 0, topologicalOrder: ['step-1', 'step-2'] });
			expect(JSON.stringify(c)).not.toContain(secret);
			expect((await service.create(p, 'create', input)).deduplicated).toBe(true);
			await expect(
				service.create(p, 'create', {
					...input,
					document: {
						...doc,
						nodes: [doc.nodes[0], { ...doc.nodes[1], parameters: { url: 'other' } }],
					},
				}),
			).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
			invalid = true;
			await expect(
				service.update(p, c.id, 'bad', { version: 1, action: 'instantiate' }),
			).rejects.toMatchObject({ code: 'IMPORT_DRAFT_MISMATCH' });
			expect((await db.query(`SELECT * FROM ${fixture}`)).rowCount).toBe(0);
			invalid = false;
			const races = await Promise.allSettled(
				Array.from(
					{ length: 10 },
					async (_, i) =>
						await service.update(p, c.id, 'race-' + i, { version: 1, action: 'instantiate' }),
				),
			);
			expect(races.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
			const rows = await db.query(`SELECT * FROM ${fixture}`);
			expect(rows.rowCount).toBe(1);
			expect(rows.rows[0]).toMatchObject({ draft: { active: false } });
			expect(JSON.stringify(rows.rows)).not.toContain(secret);
			const unknown = (
				await service.create(p, 'unknown', {
					...input,
					document: {
						nodes: [{ name: 'danger', type: 'n8n-nodes-base.code', parameters: { code: secret } }],
						connections: {},
					},
				})
			).result;
			expect(unknown.preview.unmappedCount).toBe(1);
			await expect(
				service.update(p, unknown.id, 'danger', { version: 1, action: 'instantiate' }),
			).rejects.toMatchObject({ code: 'IMPORT_UNMAPPED' });
			const make = (
				await service.create(p, 'make', {
					...input,
					sourcePlatform: 'make',
					document: {
						flow: [
							{ id: 1, module: 'gateway:CustomWebHook' },
							{ id: 2, module: 'http:ActionSendData', mapper: { secret } },
						],
					},
				})
			).result;
			expect(make.preview).toMatchObject({
				unmappedCount: 0,
				topologicalOrder: ['step-1', 'step-2'],
			});
			const zapier = (
				await service.create(p, 'zapier', {
					...input,
					sourcePlatform: 'zapier',
					document: {
						steps: [
							{ id: '1', app: 'Webhooks', action: 'post', input: { secret } },
							{ id: '2', app: 'Slack', action: 'send_channel_message' },
						],
					},
				})
			).result;
			expect(zapier.preview).toMatchObject({
				unmappedCount: 0,
				topologicalOrder: ['step-1', 'step-2'],
			});
			const table = '"' + (prefix + 'nrj8n_import_previews_f19').replace(/"/g, '""') + '"';
			expect(
				JSON.stringify(
					(await db.query(`SELECT * FROM ${table} WHERE tenant_id=$1`, [tenantId])).rows,
				),
			).not.toContain(secret);
			await expect(db.query(`DELETE FROM ${table} WHERE id=$1`, [c.id])).rejects.toThrow(
				'Import evidence is immutable',
			);
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	}, 90000);
});
