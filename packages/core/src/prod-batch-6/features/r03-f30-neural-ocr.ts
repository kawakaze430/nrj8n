import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	inspectNormalizedPng,
	ocrScopeDigest,
	meanOcrConfidence,
	selectConfidenceRoutedEngine,
	routeVerifiedOcrPage,
	type NeuralOcrEngine,
	type NeuralOcrPage,
	type CpuOcrPage,
} from './r03-f30-ocr-protocol';
import { TesseractCpuAdapter } from './r03-f30-tesseract';
export { selectConfidenceRoutedEngine } from './r03-f30-ocr-protocol';
export const NEURAL_OCR_EVENT_TYPE = 'com.kestrel.r03.r34_neural_ocr_r43_attachment_ingestion.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Page = z
	.object({
		page: z.number().int().min(1).max(500),
		rasterDigest: Hex,
		width: z.number().int().min(1).max(4096),
		height: z.number().int().min(1).max(4096),
		complexTables: z.boolean(),
	})
	.strict();
const Attachment = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		attachmentRef: Ref,
		revision: Ref,
		attachmentDigest: Hex,
		mimeType: z.enum(['application/pdf', 'image/png', 'image/jpeg', 'image/tiff']),
		pages: z.array(Page).min(1).max(500),
	})
	.strict();
export const CreateNeuralOcrSchema = z.object({ workspaceId: Ref, attachmentRef: Ref }).strict();
export const UpdateNeuralOcrSchema = z
	.object({
		page: z.number().int().min(1).max(500),
		resultDigest: Hex,
		decision: z.enum(['verified', 'quarantined']),
		correctionRef: Ref.nullable(),
		correctionDigest: Hex.nullable(),
	})
	.strict()
	.refine((x) => (x.correctionRef === null) === (x.correctionDigest === null));
export type VerifiedOcrAttachment = z.infer<typeof Attachment>;
export type CreateNeuralOcrInput = z.infer<typeof CreateNeuralOcrSchema>;
type P = { tenantId: string; actorId: string };
type Job = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	attachment_json: VerifiedOcrAttachment;
	attachment_digest: string;
};
type PageResult = Record<string, unknown> & {
	page: number;
	result_json: Record<string, unknown>;
	result_digest: string;
	review_status: string;
};
async function ocrWait<T>(work: Promise<T>, signal: AbortSignal) {
	if (signal.aborted) {
		void work.catch(() => {});
		throw fail('OCR_CANCELLED', 'OCR page deadline exceeded.', 503);
	}
	let cancel: () => void = () => {};
	const aborted = new Promise<never>((_, reject) => {
		cancel = () => reject(fail('OCR_CANCELLED', 'OCR page deadline exceeded.', 503));
		signal.addEventListener('abort', cancel, { once: true });
	});
	try {
		return await Promise.race([work, aborted]);
	} finally {
		signal.removeEventListener('abort', cancel);
	}
}
export interface NeuralOcrAuthority {
	authorize(
		p: P,
		w: string,
		attachmentRef: string,
		action: 'create' | 'read' | 'process' | 'review',
	): Promise<boolean>;
	authorizeWorker(p: P): Promise<boolean>;
	prepare(p: P, input: CreateNeuralOcrInput): Promise<VerifiedOcrAttachment | null>;
	/** Only sanitized, normalized raster from the isolated R43 attachment worker. */
	raster(
		p: P,
		attachment: VerifiedOcrAttachment,
		page: number,
		signal: AbortSignal,
	): Promise<Buffer>;
	/** Native R34 exact-scope and stable idempotent provider operation. Null means
	 * authoritatively unavailable before starting; unknown/outcome lost must reject. */
	enhanceIdempotent(
		p: P,
		attachment: VerifiedOcrAttachment,
		page: number,
		binding: string,
		engine: Exclude<NeuralOcrEngine, 'tesseract-cpu'>,
		raster: Buffer,
		signal: AbortSignal,
	): Promise<NeuralOcrPage | null>;
	validateCorrection(
		p: P,
		attachment: VerifiedOcrAttachment,
		page: number,
		ref: string,
		digest: string,
	): Promise<boolean>;
}
export class NeuralOcrError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'NeuralOcrError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new NeuralOcrError(status, code, message);
const jobs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_ocr_extraction_jobs_f30'),
	pages = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f30_pages'),
	reviews = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f30_reviews');
const topic = 'nrj8n.f30.extract-page';
async function read(db: SqlQueryExecutor, p: P, id: string) {
	const r = (
		await db.query<Job>(`SELECT * FROM ${jobs(db)} WHERE tenant_id=$1 AND id=$2`, [p.tenantId, id])
	).rows[0];
	if (!r) throw fail('OCR_NOT_FOUND', 'OCR job unavailable.', 404);
	return r;
}
export class NeuralOcrService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: NeuralOcrAuthority,
		private readonly cpu = new TesseractCpuAdapter(),
	) {}
	private async allow(p: P, w: string, ref: string, a: 'create' | 'read' | 'process' | 'review') {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, w, ref, a), true))
			throw fail('OCR_ACCESS_DENIED', 'Attachment access denied.', 403);
	}
	async create(p: P, key: string, raw: unknown) {
		const i = CreateNeuralOcrSchema.parse(raw);
		await this.allow(p, i.workspaceId, i.attachmentRef, 'create');
		const attachment = Attachment.parse(await this.authority.prepare(p, i));
		if (
			attachment.tenantId !== p.tenantId ||
			attachment.workspaceId !== i.workspaceId ||
			attachment.attachmentRef !== i.attachmentRef ||
			attachment.pages.some((x, n) => x.page !== n + 1 || x.width * x.height > 12000000)
		)
			throw fail('OCR_ATTACHMENT_SCOPE', 'Native attachment manifest mismatch.', 403);
		const digest = ocrScopeDigest(attachment);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f30.create',
				idempotencyKey: key,
				request: { ...i, manifestDigest: digest },
			},
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${jobs(db)}(tenant_id,id,workspace_id,attachment_json,attachment_digest) VALUES($1,$2,$3,$4::jsonb,$5)`,
					[p.tenantId, id, i.workspaceId, canonicalNrj8nJson(attachment), digest],
				);
				const box = new PostgresNrj8nOutbox(db);
				for (const page of attachment.pages)
					await box.enqueue({
						tenantId: p.tenantId,
						eventKey: id + ':' + page.page,
						topic,
						payload: { id, page: page.page },
					});
				return { id, pageCount: attachment.pages.length, status: 'queued' };
			},
		);
	}
	async process(p: P) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorizeWorker(p), true))
			throw fail('OCR_WORKER_DENIED', 'OCR worker access denied.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 60, topic);
		if (!claim) return null;
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 45000);
		try {
			const { id, page } = z
					.object({ id: Id, page: z.number().int().min(1).max(500) })
					.strict()
					.parse(claim.payload),
				job = await read(this.db, p, id),
				attachment = job.attachment_json;
			await this.allow(p, job.workspace_id, attachment.attachmentRef, 'process');
			if (ocrScopeDigest(attachment) !== job.attachment_digest)
				throw fail('OCR_ATTACHMENT_SCOPE', 'Attachment manifest integrity mismatch.');
			const expected = attachment.pages[page - 1];
			if (!expected || expected.page !== page)
				throw fail('OCR_PAGE_SCOPE', 'Unknown attachment page.');
			const existing = await this.db.query(
				`SELECT page FROM ${pages(this.db)} WHERE tenant_id=$1 AND job_id=$2 AND page=$3`,
				[p.tenantId, id, page],
			);
			if (existing.rows.length) {
				await box.complete(p.tenantId, claim.id, claim.leaseId);
				return { id, page, duplicate: true };
			}
			const started = performance.now(),
				raster = await ocrWait(
					this.authority.raster(p, attachment, page, controller.signal),
					controller.signal,
				),
				png = inspectNormalizedPng(raster);
			if (
				png.digest !== expected.rasterDigest ||
				png.width !== expected.width ||
				png.height !== expected.height
			)
				throw fail('OCR_RASTER_SCOPE', 'Verified page raster mismatch.', 403);
			const cpu: CpuOcrPage = await this.cpu.recognize(raster, page, png.digest, controller.signal),
				engine = selectConfidenceRoutedEngine(meanOcrConfidence(cpu.words), expected.complexTables),
				binding = ocrScopeDigest(['f30-page', id, job.attachment_digest, page, png.digest, engine]);
			const enhanced =
				engine === 'tesseract-cpu'
					? null
					: await ocrWait(
							this.authority.enhanceIdempotent(
								p,
								attachment,
								page,
								binding,
								engine,
								Buffer.from(raster),
								controller.signal,
							),
							controller.signal,
						);
			if (controller.signal.aborted)
				throw fail('OCR_CANCELLED', 'OCR page deadline exceeded.', 503);
			const result = {
					...routeVerifiedOcrPage(cpu, expected.complexTables, binding, enhanced),
					rasterDigest: png.digest,
					page,
					msPerPage: Math.max(0.001, performance.now() - started),
				},
				digest = ocrScopeDigest(result),
				json = canonicalNrj8nJson(result);
			if (Buffer.byteLength(json) > 1048576)
				throw fail('OCR_RESULT_TOO_LARGE', 'Page evidence exceeds bounded storage.', 413);
			await this.allow(p, job.workspace_id, attachment.attachmentRef, 'process');
			return await this.coordinator.execute(
				{
					...p,
					operation: 'f30.page',
					idempotencyKey: ocrScopeDigest([claim.id, claim.leaseId]),
					request: { id, page, digest },
				},
				async (db) => {
					if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
						throw fail('OCR_LEASE_LOST', 'OCR lease expired.');
					await db.query(
						`INSERT INTO ${pages(db)}(tenant_id,job_id,page,result_json,result_digest,review_status) VALUES($1,$2,$3,$4::jsonb,$5,$6)`,
						[p.tenantId, id, page, json, digest, result.reviewStatus],
					);
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: 'f30-page:' + id + ':' + page,
						topic: NEURAL_OCR_EVENT_TYPE,
						payload: {
							id,
							page,
							digest,
							engine: result.executedEngine,
							reviewStatus: result.reviewStatus,
						},
					});
					await new PostgresUsageLedgerRepository(db).append({
						tenantId: p.tenantId,
						actorId: p.actorId,
						featureId: 'R03-F30',
						entityId: id,
						action: 'page_processed',
						latencyMs: Math.max(0, Math.round(result.msPerPage)),
					});
					return {
						id,
						page,
						digest,
						engine: result.executedEngine,
						reviewStatus: result.reviewStatus,
					};
				},
			);
		} catch (e) {
			await box.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw e;
		} finally {
			clearTimeout(timer);
			controller.abort();
		}
	}
	async getById(p: P, id: string) {
		Id.parse(id);
		const job = await read(this.db, p, id);
		await this.allow(p, job.workspace_id, job.attachment_json.attachmentRef, 'read');
		const result = (
			await this.db.query<{ count: string }>(
				`SELECT count(*)::text AS count FROM ${pages(this.db)} WHERE tenant_id=$1 AND job_id=$2`,
				[p.tenantId, id],
			)
		).rows[0];
		const completed = Number(result?.count ?? 0);
		return {
			id,
			pageCount: job.attachment_json.pages.length,
			completed,
			status: completed === job.attachment_json.pages.length ? 'processed' : 'queued',
		};
	}
	async readPage(p: P, id: string, page: number) {
		Id.parse(id);
		z.number().int().min(1).max(500).parse(page);
		const job = await read(this.db, p, id);
		await this.allow(p, job.workspace_id, job.attachment_json.attachmentRef, 'read');
		const r = (
			await this.db.query<PageResult>(
				`SELECT * FROM ${pages(this.db)} WHERE tenant_id=$1 AND job_id=$2 AND page=$3`,
				[p.tenantId, id, page],
			)
		).rows[0];
		if (!r || ocrScopeDigest(r.result_json) !== r.result_digest)
			throw fail('OCR_RESULT_UNAVAILABLE', 'Page evidence unavailable.', 404);
		const latest = (
			await this.db.query<{
				id: string;
				decision: string;
				correction_ref: string | null;
				correction_digest: string | null;
			}>(
				`SELECT id,decision,correction_ref,correction_digest FROM ${reviews(this.db)} WHERE tenant_id=$1 AND job_id=$2 AND page=$3 ORDER BY created_at DESC,id DESC LIMIT 1`,
				[p.tenantId, id, page],
			)
		).rows[0];
		return {
			page,
			result: r.result_json,
			digest: r.result_digest,
			reviewStatus: latest?.decision ?? r.review_status,
			latestReview: latest ?? null,
		};
	}
	async update(p: P, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const i = UpdateNeuralOcrSchema.parse(raw),
			job = await read(this.db, p, id);
		await this.allow(p, job.workspace_id, job.attachment_json.attachmentRef, 'review');
		const result = await this.readPage(p, id, i.page);
		if (result.digest !== i.resultDigest)
			throw fail('OCR_REVIEW_CONFLICT', 'Page evidence changed.');
		if (
			i.correctionRef !== null &&
			i.correctionDigest !== null &&
			!Object.is(
				await this.authority.validateCorrection(
					p,
					job.attachment_json,
					i.page,
					i.correctionRef,
					i.correctionDigest,
				),
				true,
			)
		)
			throw fail('OCR_CORRECTION_SCOPE', 'Correction reference not authorized.', 403);
		return await this.coordinator.execute(
			{ ...p, operation: 'f30.review', idempotencyKey: key, request: { id, ...i } },
			async (db) => {
				const reviewId = randomUUID();
				await db.query(
					`INSERT INTO ${reviews(db)}(tenant_id,job_id,page,id,actor_id,result_digest,decision,correction_ref,correction_digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
					[
						p.tenantId,
						id,
						i.page,
						reviewId,
						p.actorId,
						i.resultDigest,
						i.decision,
						i.correctionRef,
						i.correctionDigest,
					],
				);
				return { id: reviewId, page: i.page, decision: i.decision };
			},
		);
	}
}
