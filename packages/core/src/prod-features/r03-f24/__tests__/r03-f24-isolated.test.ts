import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { mock } from 'vitest-mock-extended';

import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../../prod-batch-1/db/postgres-repository';
import type { PostgresBatch5FeatureRepository } from '../../../prod-batch-5/db/batch5-postgres-repository';
import * as FeatureModule from '../../../prod-batch-5/features/r03-f24-pdf-export';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F24 (pdf-export) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000012400-CreateNrj8nR03F24Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_document_export_jobs_f24');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-5/features/r03-f24-pdf-export.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

type Payload = FeatureModule.PdfExportJobPayload;
type Row = FeatureStateRow<Payload>;
const principal = { tenantId: 'tenant-a', actorId: 'actor-a' };
const input = {
	reportTitle: 'Quarterly report',
	templateId: 'report.v1',
	pdfProfile: 'PDF/A-2b',
	brandColorHex: '#112233',
	htmlBody: '<h1>Report</h1><p>Revenue & margin</p>',
	renderer: 'chromium',
	slaBudgetMs: 900,
} satisfies FeatureModule.CreatePdfExportJobInput;

function setup(renderPdfFn?: ConstructorParameters<typeof FeatureModule.PdfExportService>[0]['renderPdfFn']) {
	const repo = mock<PostgresBatch5FeatureRepository<Payload>>();
	const ledger = mock<PostgresUsageLedgerRepository>();
	const rows = new Map<string, Row>();
	const key = (tenantId: string, idempotencyKey: string) => JSON.stringify([tenantId, idempotencyKey]);
	repo.findByIdempotencyKey.mockImplementation(async (tenantId, idempotencyKey) =>
		Promise.resolve(rows.get(key(tenantId, idempotencyKey)) ?? null),
	);
	repo.createIdempotent.mockImplementation(async (params) => {
		const id = key(params.tenantId, params.idempotencyKey);
		const current = rows.get(id);
		if (current) return Promise.resolve({ record: current, deduplicated: true });
		const record: Row = {
			...params, id, version: 1,
			createdAt: '2027-01-01T00:00:00.000Z',
			updatedAt: '2027-01-01T00:00:00.000Z',
		};
		rows.set(id, record);
		return Promise.resolve({ record, deduplicated: false });
	});
	repo.updateWithOptimisticLock.mockImplementation(async (params) => {
		const current = rows.get(params.id);
		if (!current || current.tenantId !== params.tenantId || current.version !== params.expectedVersion) {
			return Promise.reject(new Error('VERSION_CONFLICT'));
		}
		const updated = { ...current, ...params, version: current.version + 1 };
		rows.set(params.id, updated);
		return Promise.resolve(updated);
	});
	repo.findById.mockImplementation(async (tenantId, id) => {
		const row = rows.get(id);
		return Promise.resolve(row?.tenantId === tenantId ? row : null);
	});
	return {
		service: new FeatureModule.PdfExportService({ repo, ledger, renderPdfFn }),
		repo,
	};
}

describe('F24 strict R01 thin-adapter behavior', () => {
	it('normalizes the explicit report DSL and rejects active or external markup', () => {
		const safe = FeatureModule.sanitizeReportMarkup('<H1>Report</H1><p>A & B<br /></p>');
		expect(safe).toBe('<h1>Report</h1><p>A &amp; B<br></p>');
		expect(FeatureModule.sanitizeReportMarkup(safe)).toBe(safe);
		for (const unsafe of [
			'<script>alert(1)</script>',
			'<img src="https://example.test/image">',
			'<p onmouseover="alert(1)">x</p>',
			'<p style="background:url(https://example.test)">x</p>',
			'<iframe src="https://example.test"></iframe>',
			'<svg><a href="javascript:alert(1)">x</a></svg>',
			'<p><strong>unbalanced</p>',
			'<p>unterminated<',
		]) {
			expect(() => FeatureModule.sanitizeReportMarkup(unsafe)).toThrow();
		}
		expect(FeatureModule.CreatePdfExportJobSchema.safeParse({
			...input, templateId: 'x" onload="bad',
		}).success).toBe(false);
	});

	it('uses a truthful deterministic HTML fallback without claiming PDF render or SLA', async () => {
		const { service } = setup();
		const first = await service.create(principal, 'one', input);
		expect(first.record.status).toBe('queued');
		expect(first.degradedFallbackUsed).toBe(true);
		expect(first.record.payload.artifactMimeType).toBe('text/html');
		expect(first.record.payload.artifactRef).toBeNull();
		expect(first.record.payload.renderLatencyMs).toBeNull();
		expect(first.record.payload.artifactChecksumSha256).toBe(
			createHash('sha256').update(first.record.payload.canonicalHtml).digest('hex'),
		);
		await expect(service.update(principal, first.record.id, {
			version: first.record.version, status: 'rendered',
		})).rejects.toMatchObject({ code: 'RENDER_REQUIRED' });
	});

	it('checks actual adapter bytes, claims once, and rejects changed idempotency payloads', async () => {
		// This fixture exercises transport signature, checksum and handoff only, not PDF/A conformance.
		const bytes = Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n');
		const renderer = vi.fn().mockResolvedValue({ artifactRef: 'r01-test-artifact', pdfBytes: bytes });
		const { service } = setup(renderer);
		const outcomes = await Promise.all([
			service.create(principal, 'same', input),
			service.create(principal, 'same', input),
		]);
		expect(outcomes.filter((outcome) => !outcome.deduplicated)).toHaveLength(1);
		expect(renderer).toHaveBeenCalledTimes(1);
		const replay = await service.create(principal, 'same', input);
		expect(replay.record.status).toBe('rendered');
		expect(replay.record.payload.artifactMimeType).toBe('application/pdf');
		expect(replay.record.payload.artifactChecksumSha256).toBe(
			createHash('sha256').update(bytes).digest('hex'),
		);
		await expect(service.create(principal, 'same', { ...input, reportTitle: 'Different' }))
			.rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		expect(renderer).toHaveBeenCalledTimes(1);
		const changed = await service.update(principal, replay.record.id, {
			version: replay.record.version, status: 'queued', brandColorHex: '#ABCDEF',
		});
		expect(changed?.payload.artifactRef).toBeNull();
		expect(changed?.payload.artifactMimeType).toBe('text/html');
		expect(changed?.status).toBe('queued');
	});

	it('rejects an invalid provider artifact and never labels the fallback PDF', async () => {
		const renderer = vi.fn().mockResolvedValue({
			artifactRef: 'bad-artifact',
			pdfBytes: Buffer.from('not a pdf'),
		});
		const { service } = setup(renderer);
		const result = await service.create(principal, 'bad', input);
		expect(result.record.status).toBe('queued');
		expect(result.record.payload.artifactMimeType).toBe('text/html');
		expect(result.record.payload.artifactRef).toBeNull();
		expect(await service.getById('tenant-b', result.record.id)).toBeNull();
	});
});
