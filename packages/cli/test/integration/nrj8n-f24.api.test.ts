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
	R01_RENDER_CONTRACT,
	R01_VALIDATE_CONTRACT,
} from 'n8n-core';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { vi } from 'vitest';
import { Nrj8nR01PdfHost } from '@/services/nrj8n-r01-pdf-host';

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
/** Small actual PDF 1.7 with a page, content stream and byte-accurate xref.
 * The independent validator fixture proves the wire gate, not real PDF/A conformance. */
function pdfFixture() {
	let text = '%PDF-1.7\n';
	const stream = 'BT /F1 12 Tf 20 40 Td (Fixture report) Tj ET\n';
	const parts = [
		'<< /Type /Catalog /Pages 2 0 R >>',
		'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
		'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 70] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
		'<< /Length ' + Buffer.byteLength(stream) + ' >>\nstream\n' + stream + 'endstream',
		'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
	];
	const offsets: number[] = [];
	for (const [i, part] of parts.entries()) {
		offsets.push(Buffer.byteLength(text));
		text += i + 1 + ' 0 obj\n' + part + '\nendobj\n';
	}
	const xref = Buffer.byteLength(text);
	text += 'xref\n0 ' + (parts.length + 1) + '\n0000000000 65535 f \n';
	for (const offset of offsets) text += String(offset).padStart(10, '0') + ' 00000 n \n';
	text +=
		'trailer\n<< /Size ' + (parts.length + 1) + ' /Root 1 0 R >>\nstartxref\n' + xref + '\n%%EOF\n';
	return Buffer.from(text);
}

describe('F24 canonical R01 v2 render and immutable artifact delivery', () => {
	it('verifies independent signed render and validation, stores real bytes, preserves fallback and isolates projects', async () => {
		const owner = await createOwner(),
			stranger = await createMember();
		const [project, other] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, owner),
		]);
		const root = '/api/v2/nrj8n/r01-deterministic-pdf-branded-report-export/';
		const path = root + project.id,
			agent = testServer.authAgentFor(owner, { noRest: true });
		const dataSource = Container.get(DataSource);
		expect((await testServer.restlessAgent.get(path)).status).toBe(401);
		expect((await testServer.authAgentFor(stranger, { noRest: true }).get(path)).status).toBe(403);
		expect(
			(
				await agent
					.post(path)
					.set('Idempotency-Key', 'bad')
					.send({ schemaVersion: 2, export: input })
			).status,
		).toBe(400);
		if (dataSource.options.type !== 'postgres') {
			expect(
				(
					await agent
						.post(path)
						.set('Idempotency-Key', 'sqlite')
						.send({ schemaVersion: 1, export: input })
				).status,
			).toBe(503);
			return;
		}
		const renderer = generateKeyPairSync('ed25519'),
			validator = generateKeyPairSync('ed25519');
		const config = {
			version: 1,
			renderer: {
				url: 'https://r01.example.test/render',
				tokenEnv: 'F24_RENDER_TOKEN',
				publicKeyPem: renderer.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
			},
			validator: {
				url: 'https://validation.example.test/verify',
				tokenEnv: 'F24_VALIDATE_TOKEN',
				publicKeyPem: validator.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
			},
			bindings: [{ tenantId: project.id, workerActorId: owner.id }],
		};
		vi.stubEnv('NRJ8N_F24_R01_AUTHORITY', JSON.stringify(config));
		vi.stubEnv('F24_RENDER_TOKEN', 'render-fixture-token');
		vi.stubEnv('F24_VALIDATE_TOKEN', 'validator-fixture-token');
		const pdf = pdfFixture(),
			hash = createHash('sha256').update(pdf).digest('hex');
		let renders = 0,
			validations = 0,
			denyValidation = false;
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			const u = new URL(typeof url === 'string' ? url : url instanceof URL ? url.href : url.url);
			expect(init?.method).toBe('POST');
			expect(init?.redirect).toBe('error');
			if (typeof init?.body !== 'string') throw Error('Expected R01 JSON request.');
			const request = JSON.parse(init.body) as {
				contract: string;
				schemaVersion: number;
				tenantId: string;
				jobId: string;
				sourceDigestSha256: string;
				profile: string;
				renderer: string;
				slaBudgetMs: number;
				canonicalHtml?: string;
				pdfBase64?: string;
				artifactChecksumSha256?: string;
				byteLength?: number;
			};
			expect(request.tenantId).toBe(project.id);
			expect(request.schemaVersion).toBe(1);
			expect(request.slaBudgetMs).toBe(900);
			const headers = new Headers(init.headers);
			const meta = {
				tenantId: request.tenantId,
				jobId: request.jobId,
				sourceDigestSha256: request.sourceDigestSha256,
				profile: request.profile,
				renderer: request.renderer,
				slaBudgetMs: request.slaBudgetMs,
				artifactChecksumSha256: hash,
				byteLength: pdf.length,
				expiresAtMs: Date.now() + 60000,
				schemaVersion: 1,
			};
			if (u.href === config.renderer.url) {
				renders++;
				expect(request.contract).toBe(R01_RENDER_CONTRACT);
				expect(headers.get('Authorization')).toBe('Bearer render-fixture-token');
				expect(headers.get('Idempotency-Key')).toBe(
					'r01-render:' + request.jobId + ':' + request.sourceDigestSha256,
				);
				expect(request.canonicalHtml).toContain('Revenue &amp; margin');
				const body = {
					...meta,
					contract: R01_RENDER_CONTRACT,
					artifactRef: 'fixture-' + request.jobId,
				};
				const signatureHex = sign(
					null,
					Buffer.from(canonical(['nrj8n-r01-render-v1', body])),
					renderer.privateKey,
				).toString('hex');
				return new Response(
					JSON.stringify({ body, signatureHex, pdfBase64: pdf.toString('base64') }),
				);
			}
			expect(u.href).toBe(config.validator.url);
			validations++;
			expect(request.contract).toBe(R01_VALIDATE_CONTRACT);
			expect(headers.get('Authorization')).toBe('Bearer validator-fixture-token');
			expect(request.artifactChecksumSha256).toBe(hash);
			expect(request.byteLength).toBe(pdf.length);
			expect(request.pdfBase64).toBe(pdf.toString('base64'));
			const body = {
				...meta,
				contract: R01_VALIDATE_CONTRACT,
				conformant: !denyValidation,
				validator: 'fixture-validator',
				validatorVersion: '1.0.0',
			};
			const signatureHex = sign(
				null,
				Buffer.from(canonical(['nrj8n-r01-validate-v1', body])),
				validator.privateKey,
			).toString('hex');
			return new Response(JSON.stringify({ body, signatureHex }));
		});
		try {
			const create = async (key: string, reportTitle: string) =>
				await agent
					.post(path)
					.set('Idempotency-Key', key)
					.send({ schemaVersion: 1, export: { ...input, reportTitle, pdfProfile: 'PDF-1.7' } });
			const created = await create('r01', 'R01 report');
			expect(created.status, JSON.stringify(created.body)).toBe(201);
			const jobId = String(created.body.data.jobId);
			expect((await create('r01', 'R01 report')).body.data.jobId).toBe(jobId);
			expect((await agent.get(path + '/' + jobId + '/download')).headers['content-type']).toContain(
				'text/html',
			);
			const host = Container.get(Nrj8nR01PdfHost),
				ctx = host.workerContext(),
				worker = { tenantId: project.id, actorId: owner.id };
			const results = await Promise.all(
				Array.from({ length: 4 }, async () => await ctx.worker.dispatch(worker)),
			);
			expect(results.filter((x) => x?.status === 'rendered')).toHaveLength(1);
			expect(renders).toBe(1);
			expect(validations).toBe(1);
			const read = await agent.get(path + '/' + jobId);
			expect(read.body.data).toMatchObject({
				schemaVersion: 1,
				status: 'rendered',
				version: 2,
				artifactMimeType: 'application/pdf',
				artifactChecksumSha256: hash,
				artifactProofDigestSha256: expect.stringMatching(/^[a-f0-9]{64}$/),
				degradedFallbackUsed: false,
			});
			const artifact = await host.download(worker, jobId);
			expect(artifact?.bytes).toEqual(pdf);
			expect(artifact?.mimeType).toBe('application/pdf');
			const download = await agent.get(path + '/' + jobId + '/download');
			expect(download.status).toBe(200);
			expect(download.headers['content-type']).toContain('application/pdf');
			expect(download.headers['content-length']).toBe(String(pdf.length));
			expect(download.headers['content-disposition']).toContain('attachment');
			expect((await agent.get(root + other.id + '/' + jobId + '/download')).status).toBe(404);
			expect((await agent.get(path + '/' + jobId + '/progress')).text).toContain('rendered');
			expect(await ctx.worker.dispatch(worker)).toBeNull();
			expect(renders).toBe(1);
			const table =
				'"' +
				(Container.get(DatabaseConfig).tablePrefix + 'nrj8n_pdf_artifacts_f24').replaceAll(
					'"',
					'""',
				) +
				'"';
			await expect(
				dataSource.query('DELETE FROM ' + table + ' WHERE tenant_id=$1 AND job_id=$2', [
					project.id,
					jobId,
				]),
			).rejects.toThrow('immutable');
			denyValidation = true;
			for (let i = 0; i < 3; i++) {
				const failed = await create('invalid-' + i, 'R01 report ' + i),
					id = String(failed.body.data.jobId);
				expect(failed.status).toBe(201);
				expect(await ctx.worker.dispatch(worker)).toMatchObject({ status: 'held' });
				expect((await agent.get(path + '/' + id)).body.data).toMatchObject({
					status: 'queued',
					artifactMimeType: 'text/html',
					artifactRef: null,
					degradedFallbackUsed: true,
				});
				expect((await host.download(worker, id))?.mimeType).toBe('text/html');
			}
			const before = renders;
			await create('blocked', 'R01 report blocked');
			expect(await ctx.worker.dispatch(worker)).toMatchObject({ status: 'provider_held' });
			expect(renders).toBe(before);
		} finally {
			vi.restoreAllMocks();
			vi.unstubAllEnvs();
		}
	}, 90000);
});
