import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	WorkflowRunbookService,
	type RunbookAuthority,
	type RunbookPublisher,
	type TrustedRunbookSnapshot,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F73 actual revision-derived Markdown/Mermaid runbook evidence', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('regenerates verified revisions, blocks stale current pointer and deduplicates exact artifact publication receipts', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			other = { tenantId, actorId: 'other' },
			worker = { tenantId, actorId: 'publisher' };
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
		const workflow = {
			nodes: [
				{
					id: 'node-a',
					name: 'raw-start',
					type: 'n8n-nodes-base.start',
					parameters: { fixtureSecret: 'DO_NOT_EXPORT_THIS_VALUE' },
				},
				{
					id: 'node-b',
					name: 'raw-http',
					type: 'n8n-nodes-base.httpRequest',
					credentials: { fixtureSecret: 'DO_NOT_EXPORT_THIS_VALUE' },
				},
			],
			connections: { 'raw-start': { main: [[{ node: 'raw-http', type: 'main', index: 0 }]] } },
		};
		const snapshot = (sequence: number, gitCommitSha: string | null): TrustedRunbookSnapshot => ({
			tenantId,
			workflowId: 'workflow',
			revisionRef: 'save-' + sequence,
			sequence,
			gitCommitSha,
			workflowContentDigest: String(sequence).repeat(64),
			title: 'Approved workflow',
			workflow,
			safeNodeLabels: { 'node-a': 'Start', 'node-b': 'HTTP " ]\nclick n1 "javascript:fixture"' },
			policy: {
				credentialScopes: ['invoice:read'],
				slaTargetMs: 5000,
				escalationRef: 'ops-alerts',
				policyDigest: 'f'.repeat(64),
			},
		});
		const snapshots = new Map([
			['save-1', snapshot(1, 'a'.repeat(40))],
			['save-2', snapshot(2, null)],
			['save-3', snapshot(3, 'b'.repeat(40))],
		]);
		const authority: RunbookAuthority = {
			authorize: async (p, r, action) =>
				p.tenantId === tenantId &&
				r.workflowId === 'workflow' &&
				(action === 'publish' ? p.actorId === 'publisher' : p.actorId !== 'publisher'),
			readSnapshot: async (p, r) =>
				p.tenantId === tenantId ? (snapshots.get(r.revisionRef) ?? null) : null,
		};
		const receipts = new Map<string, unknown>();
		let sends = 0;
		const publisher: RunbookPublisher = {
			lookup: async (_p, r) => receipts.get(r.operationId) ?? null,
			publish: async (_p, r, artifact) => {
				sends++;
				expect(artifact.markdown).toContain('invoice:read');
				expect(artifact.markdown).not.toContain('DO_NOT_EXPORT_THIS_VALUE');
				expect(artifact.mermaid).not.toContain('javascript:');
				const receipt = {
					...r,
					markdownRef: 'markdown-' + sends,
					pdfRef: 'fixture-pdf-' + sends,
					pdfDigest: 'a'.repeat(64),
					receiptId: 'receipt-' + sends,
					accepted: true,
				};
				receipts.set(r.operationId, receipt);
				if (sends === 1) throw new Error('simulated persisted publication response lost');
				return receipt;
			},
		};
		const service = new WorkflowRunbookService(db, coordinator, authority, publisher);
		const request = { workflowId: 'workflow', revisionRef: 'save-1' };
		await expect(
			service.create(owner, 'fake', { ...request, nodes: [], runbookStatus: 'synced' }),
		).rejects.toThrow();
		await expect(
			service.create({ ...owner, tenantId: randomUUID() }, 'cross', request),
		).rejects.toMatchObject({ code: 'RUNBOOK_ACCESS_DENIED' });
		const candidates = await Promise.all(
			Array.from(
				{ length: 12 },
				async (_, i) => await service.create(i % 2 ? owner : other, 'new-' + i, request),
			),
		);
		expect(candidates.filter((x) => !x.result.eventDeduplicated)).toHaveLength(1);
		const id = candidates[0].result.id;
		expect(new Set(candidates.map((x) => x.result.id)).size).toBe(1);
		const first = await service.getById(owner, id);
		expect(first).toMatchObject({
			status: 'generated',
			receipt: null,
			artifact: { nodeCount: 2, edgeCount: 1, cycleDetected: false },
		});
		expect(JSON.stringify(first)).not.toContain('DO_NOT_EXPORT_THIS_VALUE');
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, id)).toBeNull();
		const newer = await service.create(owner, 'newer', { ...request, revisionRef: 'save-3' });
		const stale = await service.create(owner, 'late', { ...request, revisionRef: 'save-2' });
		expect(stale.result.latest).toBe(false);
		expect(await service.latest(owner, 'workflow')).toMatchObject({
			id: newer.result.id,
			artifact: { revisionRef: 'save-3', gitCommitSha: 'b'.repeat(40) },
		});
		expect(newer.result.runbookDigest).not.toBe(candidates[0].result.runbookDigest);
		snapshots.set('save-1', {
			...snapshot(1, 'a'.repeat(40)),
			workflowContentDigest: 'e'.repeat(64),
		});
		await expect(service.create(owner, 'rewrite', request)).rejects.toMatchObject({
			code: 'RUNBOOK_REVISION_CONFLICT',
		});
		expect(await service.dispatch(worker)).toEqual({ status: 'publication_retry' });
		expect(sends).toBe(1);
		const outbox = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${outbox} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND event_key=$2`,
			[tenantId, 'runbook:' + id],
		);
		expect(await service.dispatch(worker)).toMatchObject({
			result: { id, status: 'published', receiptId: 'receipt-1' },
		});
		expect(sends).toBe(1);
		const published = await service.getById(owner, id);
		if (!published) throw new Error('Missing published runbook');
		expect(
			(
				await service.update(owner, id, 'archive', {
					action: 'archive_published',
					version: published.version,
				})
			).result.status,
		).toBe('archived');
		await expect(
			service.update(owner, newer.result.id, 'archive-current', {
				action: 'archive_published',
				version: 1,
			}),
		).rejects.toMatchObject({ code: 'RUNBOOK_STATE_CHANGED' });
		await expect(service.delete(owner, id)).rejects.toMatchObject({
			code: 'RUNBOOK_HISTORY_IMMUTABLE',
		});
		const table = '"' + (prefix + 'nrj8n_workflow_runbook_f73').replace(/"/g, '""') + '"';
		await expect(
			db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND id=$2`, [tenantId, id]),
		).rejects.toThrow('Runbook revision history is immutable');
	}, 60_000);
});
