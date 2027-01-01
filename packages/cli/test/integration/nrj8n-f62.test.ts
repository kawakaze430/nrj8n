import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomUUID, createHash } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	StreamingIteratorService,
	type StreamingAuthority,
	type StreamBatch,
} from 'n8n-core';
describe('F62 real bounded streaming and staged receipt publication', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('streams quote and UTF8 chunk boundaries, denies URL/tenant and recovers actual publication receipt', async () => {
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
		const bytes = Buffer.from('name,notes\r\n"Zoë","multi\nline"\r\n"a","quote ""here"""\r\n');
		const sha256 = createHash('sha256').update(bytes).digest('hex');
		const input = {
			workflowId: 'workflow',
			sourceRef: 'blob-source',
			targetRef: 'blob-target',
			downstreamService: 'r37' as const,
			chunkSizeRows: 2,
		};
		let corrupt = false,
			loseResponse = true,
			unknown = false,
			staged: StreamBatch[] = [],
			publishes = 0,
			abortCount = 0;
		const saved = new Map<
			string,
			NonNullable<Awaited<ReturnType<StreamingAuthority['publish']>>>
		>();
		const authority: StreamingAuthority = {
			authorize: async (p, w) => p.tenantId === tenantId && w === 'workflow',
			resolveDescriptor: async (_p, req) => ({
				...req,
				tenantId,
				sourceVersion: 'src-v1',
				targetVersion: 'target-v1',
				region: 'region-a',
				format: 'csv',
				bytes: bytes.length,
				sha256,
			}),
			openSource: async () => {
				const data = corrupt ? Buffer.from(bytes) : bytes;
				if (corrupt) data[0] = 0x78;
				return (async function* () {
					for (let i = 0; i < data.length; i++) yield data.subarray(i, i + 1);
				})();
			},
			stage: async (_p, req, batch) => {
				staged.push(batch);
				expect(batch.rows.length).toBeLessThanOrEqual(2);
				return {
					operationId: req.operationId,
					index: batch.index,
					batchDigest: batch.digest,
					rowCount: batch.rows.length,
					staged: true,
				};
			},
			lookupPublication: async (_p, req) => {
				if (unknown) return { state: 'unknown' };
				const receipt = saved.get(req.operationId);
				return receipt ? { state: 'found', receipt } : { state: 'absent' };
			},
			publish: async (_p, req, metrics, manifest) => {
				publishes++;
				expect(metrics.sourceDigest).toBe(sha256);
				const receipt = {
					tenantId,
					workflowId: req.workflowId,
					streamId: req.streamId,
					operationId: req.operationId,
					sourceRef: req.sourceRef,
					sourceVersion: req.sourceVersion,
					sourceDigest: req.sha256,
					targetRef: req.targetRef,
					targetVersion: req.targetVersion,
					region: req.region,
					downstreamService: req.downstreamService,
					bytes: metrics.bytes,
					rows: metrics.rows,
					batches: metrics.batches,
					stagedManifestDigest: manifest,
					receiptId: 'published-' + req.streamId,
					published: true,
				};
				saved.set(req.operationId, receipt);
				if (loseResponse) {
					loseResponse = false;
					throw Error('publication response lost');
				}
				return receipt;
			},
			abortStage: async () => {
				abortCount++;
			},
		};
		// Storage contract contains no caller URI, and normalizes descriptors.
		const service = new StreamingIteratorService(db, coordinator, authority);
		await expect(
			service.create(owner, 'url', { ...input, sourceRef: 'http://169.254.169.254/latest' }),
		).rejects.toThrow();
		await expect(
			service.create({ ...owner, tenantId: randomUUID() }, 'other', input),
		).rejects.toMatchObject({ code: 'STREAM_FORBIDDEN' });
		const created = await service.create(owner, 'create', input);
		expect((await service.create(owner, 'create', input)).id).toBe(created.id);
		expect(created).toMatchObject({ status: 'pending', rows: null, bytes: null, receiptId: null });
		unknown = true;
		await expect(service.update(worker, { streamId: created.id })).rejects.toMatchObject({
			code: 'STREAM_PUBLICATION_UNKNOWN',
		});
		expect(staged).toHaveLength(0);
		unknown = false;
		await expect(service.update(worker, { streamId: created.id })).rejects.toThrow(
			'publication response lost',
		);
		expect(staged.flatMap((b) => b.rows)).toEqual([
			['name', 'notes'],
			['Zoë', 'multi\nline'],
			['a', 'quote "here"'],
		]);
		expect(publishes).toBe(1);
		expect(abortCount).toBe(0);
		const completed = await service.update(worker, { streamId: created.id });
		expect(completed).toMatchObject({
			status: 'published',
			version: 2,
			rows: 3,
			batches: 2,
			bytes: bytes.length,
		});
		expect(publishes).toBe(1);
		expect(staged).toHaveLength(2);
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, created.id)).toBeNull();
		corrupt = true;
		staged = [];
		const bad = await service.create(owner, 'corrupt', input);
		await expect(service.update(worker, { streamId: bad.id })).rejects.toThrow(
			'Pinned source length or content digest mismatch',
		);
		expect(publishes).toBe(1);
		expect(abortCount).toBe(1);
		expect(await service.getById(owner, bad.id)).toMatchObject({
			status: 'pending',
			receiptId: null,
		});
	});
});
