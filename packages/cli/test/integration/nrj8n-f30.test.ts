import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	NeuralOcrService,
	TesseractCpuAdapter,
	inspectNormalizedPng,
	ocrScopeDigest,
	type NeuralOcrAuthority,
	type VerifiedOcrAttachment,
	type WordBBox,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
describe('F30 actual Tesseract and PostgreSQL attachment/page evidence', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it.runIf(process.env.NRJ8N_F30_TESSERACT_REQUIRED === '1')(
		'runs real CPU OCR, exact neural routing and authorization/immutable reviews',
		async () => {
			const source = Container.get(DataSource);
			expect(source.options.type).toBe('postgres');
			if (source.options.type !== 'postgres') throw Error('F30 requires actual PostgreSQL.');
			const tenantId = randomUUID(),
				owner = { tenantId, actorId: 'owner' },
				worker = { tenantId, actorId: 'worker' },
				other = { tenantId: randomUUID(), actorId: 'owner' },
				peer = { tenantId, actorId: 'peer' },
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
			const png = Buffer.from(
					readFileSync(
						resolve(__dirname, '../fixtures/nrj8n-f30-hello-ocr.png.base64'),
						'utf8',
					).trim(),
					'base64',
				),
				raster = inspectNormalizedPng(png);
			const cpu = new TesseractCpuAdapter();
			let foreign = false,
				enhanceCalls = 0,
				wrongRaster = false;
			const authority: NeuralOcrAuthority = {
				authorize: async (p, w, ref, a) =>
					await Promise.resolve(
						p.tenantId === tenantId &&
							w === 'workspace' &&
							['source', 'bad', 'wrong-raster'].includes(ref) &&
							(a === 'process' ? p.actorId === 'worker' : p.actorId === 'owner'),
					),
				authorizeWorker: async (p) =>
					await Promise.resolve(p.tenantId === tenantId && p.actorId === 'worker'),
				prepare: async (p, i) =>
					await Promise.resolve<VerifiedOcrAttachment>({
						tenantId: foreign ? other.tenantId : p.tenantId,
						workspaceId: i.workspaceId,
						attachmentRef: i.attachmentRef,
						revision: 'v1',
						attachmentDigest: ocrScopeDigest(['attachment', i.attachmentRef]),
						mimeType: 'application/pdf',
						pages: Array.from({ length: i.attachmentRef === 'source' ? 3 : 1 }, (_, n) => ({
							page: n + 1,
							rasterDigest: raster.digest,
							width: raster.width,
							height: raster.height,
							complexTables: i.attachmentRef === 'bad' || n > 0,
						})),
					}),
				raster: async () => {
					const b = Buffer.from(png);
					if (wrongRaster) b[b.length - 1] ^= 1;
					return await Promise.resolve(b);
				},
				enhanceIdempotent: async (p, a, page, binding, engine, bytes) => {
					enhanceCalls++;
					expect(inspectNormalizedPng(bytes).digest).toBe(raster.digest);
					if (page === 3) return await Promise.resolve(null);
					return await Promise.resolve({
						engine,
						binding: a.attachmentRef === 'bad' ? '0'.repeat(64) : binding,
						page,
						width: raster.width,
						height: raster.height,
						rasterDigest: raster.digest,
						words: [{ text: 'TABLE', left: 20, top: 20, width: 100, height: 35, confidence: 0.94 }],
						tableRows: [
							['cell', 'value'],
							['a|b', '<script>'],
						],
					});
				},
				validateCorrection: async (p, a, page, ref, digest) =>
					await Promise.resolve(
						p.actorId === 'owner' &&
							ref === 'corrected-ref' &&
							digest === ocrScopeDigest('corrected'),
					),
			};
			const service = new NeuralOcrService(db, coordinator, authority, cpu),
				input = { workspaceId: 'workspace', attachmentRef: 'source' };
			await expect(
				service.create(owner, 'fake', {
					...input,
					wordBoxes: [{ text: 'fake' }],
					simulatedMsPerPage: 1,
				}),
			).rejects.toThrow();
			await expect(
				service.create(owner, 'raw', { ...input, rawContentBase64: 'AAAA' }),
			).rejects.toThrow();
			await expect(service.create(other, 'cross', input)).rejects.toMatchObject({
				code: 'OCR_ACCESS_DENIED',
			});
			foreign = true;
			await expect(service.create(owner, 'foreign', input)).rejects.toMatchObject({
				code: 'OCR_ATTACHMENT_SCOPE',
			});
			foreign = false;
			const id = (await service.create(owner, 'create', input)).result.id;
			expect((await service.create(owner, 'create', input)).deduplicated).toBe(true);
			expect(await service.getById(owner, id)).toMatchObject({
				pageCount: 3,
				completed: 0,
				status: 'queued',
			});
			await expect(service.getById(other, id)).rejects.toMatchObject({ code: 'OCR_NOT_FOUND' });
			await expect(service.getById(peer, id)).rejects.toMatchObject({ code: 'OCR_ACCESS_DENIED' });
			await expect(service.process(owner)).rejects.toMatchObject({ code: 'OCR_WORKER_DENIED' });
			for (let i = 0; i < 3; i++) await service.process(worker);
			expect(await service.process(worker)).toBeNull();
			expect(await service.getById(owner, id)).toMatchObject({ completed: 3, status: 'processed' });
			const first = await service.readPage(owner, id, 1),
				second = await service.readPage(owner, id, 2),
				third = await service.readPage(owner, id, 3);
			expect(first.result).toMatchObject({
				executedEngine: 'tesseract-cpu',
				selectedEngine: 'tesseract-cpu',
				degraded: false,
			});
			expect((first.result.words as WordBBox[]).map((w) => w.text).join(' ')).toBe('HELLO OCR 123');
			expect(first.result.msPerPage).toBeGreaterThan(0);
			expect(second.result).toMatchObject({
				executedEngine: 'surya-layout',
				selectedEngine: 'surya-layout',
				degraded: false,
				words: [{ text: 'TABLE' }],
			});
			expect(second.result.markdownTable).toContain('a\\|b');
			expect(second.result.markdownTable).not.toContain('<script>');
			expect(third.result).toMatchObject({
				selectedEngine: 'surya-layout',
				executedEngine: 'tesseract-cpu',
				degraded: true,
			});
			expect(enhanceCalls).toBe(2);
			await expect(service.readPage(other, id, 1)).rejects.toMatchObject({ code: 'OCR_NOT_FOUND' });
			await expect(
				service.update(owner, id, 'wrong-digest', {
					page: 1,
					resultDigest: '0'.repeat(64),
					decision: 'verified',
					correctionRef: null,
					correctionDigest: null,
				}),
			).rejects.toMatchObject({ code: 'OCR_REVIEW_CONFLICT' });
			await expect(
				service.update(owner, id, 'wrong-correction', {
					page: 1,
					resultDigest: first.digest,
					decision: 'verified',
					correctionRef: 'forged',
					correctionDigest: ocrScopeDigest('forged'),
				}),
			).rejects.toMatchObject({ code: 'OCR_CORRECTION_SCOPE' });
			const review = {
				page: 1,
				resultDigest: first.digest,
				decision: 'verified',
				correctionRef: 'corrected-ref',
				correctionDigest: ocrScopeDigest('corrected'),
			};
			await service.update(owner, id, 'review', review);
			expect((await service.update(owner, id, 'review', review)).deduplicated).toBe(true);
			const revised = await service.readPage(owner, id, 1);
			expect(revised.reviewStatus).toBe('verified');
			expect(revised.digest).toBe(first.digest);
			expect(revised.result).toEqual(first.result);
			const named = (t: string) => '"' + (prefix + t).replaceAll('"', '""') + '"';
			await expect(
				db.query(
					`UPDATE ${named('nrj8n_f30_pages')} SET review_status='quarantined' WHERE tenant_id=$1 AND job_id=$2 AND page=1`,
					[tenantId, id],
				),
			).rejects.toThrow();
			const bad = (await service.create(owner, 'bad', { ...input, attachmentRef: 'bad' })).result
				.id;
			await expect(service.process(worker)).rejects.toThrow('Neural page scope');
			expect(await service.getById(owner, bad)).toMatchObject({ completed: 0 });
			await db.query(
				`UPDATE ${named('nrj8n_mutation_outbox')} SET available_at=clock_timestamp()+interval '1 hour' WHERE tenant_id=$1 AND topic='nrj8n.f30.extract-page' AND event_key=$2`,
				[tenantId, bad + ':1'],
			);
			const wrong = (
				await service.create(owner, 'wrong', { ...input, attachmentRef: 'wrong-raster' })
			).result.id;
			wrongRaster = true;
			await expect(service.process(worker)).rejects.toMatchObject({ code: 'OCR_RASTER_SCOPE' });
			expect(await service.getById(owner, wrong)).toMatchObject({ completed: 0 });
		},
	);
});
