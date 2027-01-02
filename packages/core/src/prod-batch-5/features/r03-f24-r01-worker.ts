import { createHash, randomInt, randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	PostgresNrj8nOutbox,
	type Nrj8nMutationCoordinator,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { PostgresBatch5FeatureRepository } from '../db/batch5-postgres-repository';
import {
	assertQueuedPdfRender,
	assertDurablePdfManifest,
	checkedPdfFallback,
	durableRenderedPdf,
	PdfExportError,
	type PdfExportJobPayload,
} from './r03-f24-pdf-export';
import {
	type ConfiguredR01PdfRenderer,
	type R01RenderedArtifact,
	R01_RENDER_CONTRACT,
} from './r03-f24-r01-renderer';

const topic = 'nrj8n.pdf-export.render';
const Event = z
	.object({
		jobId: z.string().uuid(),
		actorId: z.string().min(1).max(128),
		sourceDigestSha256: z.string().regex(/^[a-f0-9]{64}$/),
	})
	.strict();
type Principal = { tenantId: string; actorId: string };
export type PdfExportAuthorizer = (
	p: Principal,
	action: 'read' | 'create' | 'render',
) => Promise<boolean>;
type ArtifactRow = {
	pdf_bytes: Buffer;
	byte_length: number;
	artifact_sha256: string;
	evidence_json: unknown;
	evidence_sha256: string;
} & Record<string, unknown>;

const repo = (db: SqlQueryExecutor) =>
	new PostgresBatch5FeatureRepository<PdfExportJobPayload>(db, 'nrj8n_document_export_jobs_f24');
const artifacts = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_pdf_artifacts_f24');
const denied = () => new PdfExportError(403, 'PDF_EXPORT_DENIED', 'PDF export access denied.');
const integrity = () =>
	new PdfExportError(409, 'PDF_EXPORT_INTEGRITY', 'PDF export evidence invalid.');
async function requireAccess(
	authorize: PdfExportAuthorizer,
	p: Principal,
	action: 'read' | 'create' | 'render',
) {
	if (!Object.is(await authorize(p, action), true)) throw denied();
}
export async function readDurablePdfDownload(
	db: SqlQueryExecutor,
	p: Principal,
	id: string,
	authorize: PdfExportAuthorizer,
) {
	await requireAccess(authorize, p, 'read');
	const row = await repo(db).findById(p.tenantId, id);
	if (!row) return null;
	if (row.status === 'queued') {
		return { bytes: checkedPdfFallback(row), mimeType: 'text/html', extension: 'html' };
	}
	if (row.status !== 'rendered') return null;
	const artifact = (
		await db.query<ArtifactRow>(
			`SELECT pdf_bytes,byte_length,artifact_sha256,evidence_json,evidence_sha256 FROM ${artifacts(db)} WHERE tenant_id=$1 AND job_id=$2`,
			[p.tenantId, id],
		)
	).rows[0];
	if (
		!artifact ||
		!Buffer.isBuffer(artifact.pdf_bytes) ||
		artifact.pdf_bytes.length !== artifact.byte_length ||
		createHash('sha256').update(artifact.pdf_bytes).digest('hex') !== artifact.artifact_sha256 ||
		artifact.artifact_sha256 !== row.payload.artifactChecksumSha256 ||
		artifact.byte_length !== row.payload.byteLength ||
		createHash('sha256').update(canonicalNrj8nJson(artifact.evidence_json)).digest('hex') !==
			artifact.evidence_sha256
	)
		throw integrity();
	assertDurablePdfManifest(row, artifact.evidence_sha256);
	await requireAccess(authorize, p, 'read');
	return { bytes: artifact.pdf_bytes, mimeType: 'application/pdf', extension: 'pdf' };
}

/** One tenant-scoped outbox claim; network requests remain outside DB
 * transactions. Claim acknowledgement, immutable exact bytes, manifest and audit
 * commit together, or none of them become visible. */
export class R01PdfExportWorker {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: PdfExportAuthorizer,
		private readonly renderer: ConfiguredR01PdfRenderer,
	) {}

	async dispatch(worker: Principal) {
		await requireAccess(this.authorize, worker, 'render');
		const lease = await this.reserveProvider(worker.tenantId);
		if (!lease) return { status: 'provider_held' };
		let result: 'idle' | 'success' | 'failure' = 'idle';
		try {
			const outbox = new PostgresNrj8nOutbox(this.db);
			const [claim] = await outbox.claim(worker.tenantId, 1, 90, topic);
			if (!claim) return null;
			result = 'failure';
			try {
				const event = Event.parse(claim.payload);
				if (
					claim.tenantId !== worker.tenantId ||
					claim.eventKey !== 'pdf-render:' + event.jobId ||
					claim.topic !== topic
				)
					throw integrity();
				const creator = { tenantId: worker.tenantId, actorId: event.actorId };
				await requireAccess(this.authorize, creator, 'create');
				const row = await repo(this.db).findById(worker.tenantId, event.jobId);
				if (!row) throw integrity();
				const html = assertQueuedPdfRender(row, creator, event.sourceDigestSha256);
				await requireAccess(this.authorize, worker, 'render');
				await requireAccess(this.authorize, creator, 'create');
				const artifact = await this.renderer.render({
					contract: R01_RENDER_CONTRACT,
					schemaVersion: 1,
					tenantId: worker.tenantId,
					jobId: event.jobId,
					sourceDigestSha256: event.sourceDigestSha256,
					profile: row.payload.pdfProfile,
					renderer: row.payload.renderer,
					slaBudgetMs: row.payload.slaBudgetMs,
					canonicalHtml: html,
				});
				const published = await this.finish(worker, creator, event, claim, artifact);
				result = 'success';
				return published;
			} catch {
				const delay = Math.min(3600, 2 ** Math.min(10, claim.attempts) + randomInt(1, 6));
				await outbox.retry(worker.tenantId, claim.id, claim.leaseId, delay);
				return { status: 'held', retryAfterSeconds: delay };
			}
		} finally {
			await this.releaseProvider(worker.tenantId, lease, result);
		}
	}

	private async reserveProvider(tenantId: string) {
		const table = qualifyNrj8nTable(this.db, 'nrj8n_pdf_render_breaker_f24'),
			lease = randomUUID();
		const reserved = await this.db.query<{ lease_id: string }>(
			`INSERT INTO ${table} AS breaker(tenant_id,lease_id,lease_until) VALUES($1,$2,clock_timestamp()+interval '120 seconds')
			ON CONFLICT(tenant_id) DO UPDATE SET lease_id=$2,lease_until=clock_timestamp()+interval '120 seconds'
			WHERE (breaker.lease_until IS NULL OR breaker.lease_until<=clock_timestamp())
				AND (breaker.open_until IS NULL OR breaker.open_until<=clock_timestamp()) RETURNING lease_id`,
			[tenantId, lease],
		);
		return reserved.rows[0]?.lease_id ?? null;
	}

	private async releaseProvider(
		tenantId: string,
		lease: string,
		outcome: 'idle' | 'success' | 'failure',
	) {
		const table = qualifyNrj8nTable(this.db, 'nrj8n_pdf_render_breaker_f24');
		await this.db.query(
			`UPDATE ${table} SET lease_id=NULL,lease_until=NULL,
			failures=CASE WHEN $3='success' THEN 0 WHEN $3='failure' THEN least(failures+1,100) ELSE failures END,
			open_until=CASE WHEN $3='success' THEN NULL
				WHEN $3='failure' AND failures>=2 THEN clock_timestamp()+interval '30 seconds' ELSE open_until END
			WHERE tenant_id=$1 AND lease_id=$2 AND lease_until>clock_timestamp()`,
			[tenantId, lease, outcome],
		);
	}

	private async finish(
		worker: Principal,
		creator: Principal,
		event: z.infer<typeof Event>,
		claim: { id: string; leaseId: string },
		artifact: R01RenderedArtifact,
	) {
		const proofDigest = createHash('sha256')
			.update(canonicalNrj8nJson(artifact.evidence))
			.digest('hex');
		return (
			await this.coordinator.execute(
				{
					...worker,
					operation: 'f24.render.finish',
					idempotencyKey: claim.id + ':' + claim.leaseId,
					request: {
						jobId: event.jobId,
						sourceDigestSha256: event.sourceDigestSha256,
						proofDigest,
					},
				},
				async (db) => {
					await requireAccess(this.authorize, worker, 'render');
					await requireAccess(this.authorize, creator, 'create');
					const current = await repo(db).findById(worker.tenantId, event.jobId);
					if (!current) throw integrity();
					assertQueuedPdfRender(current, creator, event.sourceDigestSha256);
					const rendered = durableRenderedPdf(current, artifact, proofDigest, artifact.latencyMs);
					await db.query(
						`INSERT INTO ${artifacts(db)}(tenant_id,job_id,pdf_bytes,byte_length,artifact_sha256,evidence_json,evidence_sha256)
				VALUES($1,$2,$3,$4,$5,$6::jsonb,$7)`,
						[
							worker.tenantId,
							event.jobId,
							artifact.pdfBytes,
							artifact.pdfBytes.byteLength,
							rendered.payload.artifactChecksumSha256,
							canonicalNrj8nJson(artifact.evidence),
							proofDigest,
						],
					);
					const updated = await repo(db).updateWithOptimisticLock({
						tenantId: worker.tenantId,
						id: event.jobId,
						expectedVersion: current.version,
						status: 'rendered',
						payload: rendered.payload,
						auditChecksum: rendered.auditChecksum,
					});
					await new PostgresUsageLedgerRepository(db).append({
						...worker,
						featureId: 'R03-F24',
						entityId: event.jobId,
						action: 'render',
						latencyMs: artifact.latencyMs,
					});
					if (
						!(await new PostgresNrj8nOutbox(db).complete(worker.tenantId, claim.id, claim.leaseId))
					)
						throw integrity();
					return {
						status: 'rendered',
						jobId: event.jobId,
						version: updated.version,
						artifactChecksumSha256: rendered.payload.artifactChecksumSha256,
					};
				},
			)
		).result;
	}
}
