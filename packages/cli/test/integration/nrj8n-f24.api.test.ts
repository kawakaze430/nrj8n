import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	PdfExportService,
	type PdfExportJobPayload,
	PostgresBatch5FeatureRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
} from 'n8n-core';
import { createHash } from 'node:crypto';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const testServer = setupTestServer({
	endpointGroups: ['nrj8n-pdf-export'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));

const input = {
	reportTitle: 'R01 report',
	templateId: 'report.v1',
	pdfProfile: 'PDF/A-2b' as const,
	brandColorHex: '#112233',
	htmlBody: '<h1>Report</h1><p>Revenue & margin</p>',
	renderer: 'chromium' as const,
	slaBudgetMs: 900,
};
const route = (projectId: string) => `/nrj8n/projects/${projectId}/pdf-export-jobs`;

describe('F24 native R01 export thin adapter', () => {
	it('requires native project authorization and denies spoofed identity', async () => {
		const [member, stranger, owner] = await Promise.all([
			createMember(),
			createMember(),
			createOwner(),
		]);
		const project = await createTeamProject(undefined, member);
		expect((await testServer.authlessAgent.get(route(project.id))).status).toBe(401);
		expect((await testServer.authAgentFor(stranger).get(route(project.id))).status).toBe(403);
		const spoofed = await testServer
			.authAgentFor(owner)
			.get(route(project.id))
			.set('x-tenant-id', 'spoofed');
		expect(spoofed.status).toBe(403);
	});

	it('commits one truthful HTML manifest, audit and render intent through real PostgreSQL', async () => {
		const owner = await createOwner();
		const [project, other] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, owner),
		]);
		const agent = testServer.authAgentFor(owner);
		const dataSource = Container.get(DataSource);
		if (dataSource.options.type !== 'postgres') {
			const unavailable = await agent
				.post(route(project.id))
				.set('Idempotency-Key', 'one')
				.send(input);
			expect(unavailable.status).toBe(503);
			return;
		}
		const unsafe = await agent
			.post(route(project.id))
			.set('Idempotency-Key', 'bad')
			.send({
				...input,
				htmlBody: '<img src="http://169.254.169.254/latest/meta-data/">',
			});
		expect(unsafe.status).toBe(400);
		const responses = await Promise.all(
			Array.from(
				{ length: 4 },
				async () =>
					await testServer
						.authAgentFor(owner)
						.post(route(project.id))
						.set('Idempotency-Key', 'one')
						.send(input),
			),
		);
		expect(responses.filter((response) => response.status === 201)).toHaveLength(1);
		expect(responses.filter((response) => response.status === 200)).toHaveLength(3);
		const jobId = String(responses[0].body.data.jobId);
		expect(new Set(responses.map((response) => response.body.data.jobId)).size).toBe(1);
		const read = await agent.get(`${route(project.id)}/${jobId}`);
		expect(read.status).toBe(200);
		expect(read.body.data).toMatchObject({
			status: 'queued',
			artifactMimeType: 'text/html',
			artifactRef: null,
			degradedFallbackUsed: true,
			renderLatencyMs: null,
		});
		expect(read.body.data.htmlFallback).toContain('Revenue &amp; margin');
		expect(read.body.data.htmlFallback).toContain('Content-Security-Policy');
		expect((await agent.get(`${route(other.id)}/${jobId}`)).status).toBe(404);
		const changed = await agent
			.post(route(project.id))
			.set('Idempotency-Key', 'one')
			.send({
				...input,
				reportTitle: 'Changed report',
			});
		expect(changed.status).toBe(409);

		const runner = dataSource.createQueryRunner();
		try {
			await runner.connect();
			const db = createNrj8nQueryExecutor(runner, Container.get(DatabaseConfig).tablePrefix);
			const repo = new PostgresBatch5FeatureRepository<PdfExportJobPayload>(
				db,
				'nrj8n_document_export_jobs_f24',
			);
			const ledger = new PostgresUsageLedgerRepository(db);
			const record = await repo.findById(project.id, jobId);
			if (!record) throw new Error('PDF manifest missing.');
			expect(record.payload.artifactChecksumSha256).toBe(
				createHash('sha256').update(record.payload.canonicalHtml).digest('hex'),
			);
			expect(await ledger.listByTenant(project.id)).toHaveLength(1);
			const events = await new PostgresNrj8nOutbox(db).claim(project.id);
			expect(events).toHaveLength(1);
			expect(events[0].topic).toBe('nrj8n.pdf-export.render');
			expect(events[0].payload).toMatchObject({ jobId });
			await expect(repo.deleteById(project.id, jobId)).rejects.toThrow(
				'Active PDF export cannot be deleted',
			);
			await expect(
				repo.updateWithOptimisticLock({
					tenantId: project.id,
					id: jobId,
					expectedVersion: record.version,
					status: 'rendered',
					payload: record.payload,
					auditChecksum: record.auditChecksum,
				}),
			).rejects.toThrow();
			const artifact = Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n');
			const service = new PdfExportService({
				repo,
				ledger,
				renderPdfFn: async () =>
					await Promise.resolve({ artifactRef: 'r01-test-pdf', pdfBytes: artifact }),
			});
			const rendered = await service.create(
				{ tenantId: project.id, actorId: owner.id },
				'provider-test',
				input,
			);
			expect(rendered.record.status).toBe('rendered');
			expect(rendered.record.payload.artifactMimeType).toBe('application/pdf');
			expect(rendered.record.payload.artifactChecksumSha256).toBe(
				createHash('sha256').update(artifact).digest('hex'),
			);
		} finally {
			await runner.release();
		}
	});
});
