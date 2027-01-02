import { randomUUID, type KeyObject } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	verifyUsageEvidence,
	verifyStoredUsageEvidence,
	usageSamplingDirective,
	type UsageSamplingPolicy,
	verifyUsageExport,
	usageSigningBytes,
	normalizeUsage,
	type UsageEvidence,
	type SignedUsageEvidence,
	type UsageSource,
	type UsageExportReceipt,
} from './r03-f11-metering-evidence';

export const TELEMETRY_EVENT_TYPE = 'com.kestrel.r03.r07_telemetry_error_usage_metering_hook.v1';
const source = z.enum(['execution-engine', 'r38-ai', 'connector', 'storage']);
export const CreateTelemetryEventSchema = z
	.object({ source, eventId: z.string().regex(/^[a-zA-Z0-9_.:/-]{1,128}$/) })
	.strict();
export const UpdateTelemetryEventSchema = z
	.object({ version: z.number().int().min(1).max(2_147_483_646), action: z.literal('acknowledge') })
	.strict();
export type CreateTelemetryEventInput = z.infer<typeof CreateTelemetryEventSchema>;
export type UpdateTelemetryEventInput = z.infer<typeof UpdateTelemetryEventSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'ingest' | 'read' | 'rollup' | 'acknowledge' | 'export';
export type UsageAuthorizer = (
	p: Principal,
	source: UsageSource | null,
	eventId: string | null,
	action: Action,
	evidence?: UsageEvidence,
) => Promise<boolean>;
export interface UsageEvidenceProvider {
	read(p: Principal, source: UsageSource, eventId: string): Promise<SignedUsageEvidence | null>;
	resolveSigner(p: Principal, source: UsageSource, keyId: string): Promise<KeyObject | null>;
}
interface ExportRequest {
	tenantId: string;
	eventId: string;
	eventDigest: string;
	eventKey: string;
}
/** Provider bridge must deduplicate eventKey at the collector or durable
 * spool boundary. Raw prompts, error text and arbitrary attributes forbidden. */
export interface UsageExporter {
	lookup(p: Principal, request: ExportRequest): Promise<UsageExportReceipt | null>;
	send(p: Principal, request: ExportRequest, event: UsageEvidence): Promise<UsageExportReceipt>;
}
interface UsageRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: 'ingested' | 'exported';
	version: number;
	payload_json: UsageEvidence;
	event_digest: string;
	audit_checksum: string;
	usage_day: string | Date;
	duration_ms: string | number;
	signer_key_id: string;
	signature_hex: string;
	acknowledged_at: string | Date | null;
	export_receipt_json: ReturnType<typeof verifyUsageExport> | null;
}
export class UsageMeteringError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'UsageMeteringError';
	}
}
const events = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_telemetry_metering_f11');
const rollups = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_usage_rollups_f11');
function dto(row: UsageRow) {
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		event: { ...row.payload_json },
		eventDigest: row.event_digest,
		durationMs: Number(row.duration_ms),
		acknowledged: row.acknowledged_at !== null,
		exportReceipt: row.export_receipt_json ? { ...row.export_receipt_json } : null,
	};
}
async function find(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const result = await db.query<UsageRow>(
		`SELECT * FROM ${events(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	return result.rows[0] ?? null;
}
async function audit(db: SqlQueryExecutor, p: Principal, id: string, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F11',
		entityId: id,
		action,
		latencyMs: 0,
	});
}

/** Canonical measured usage event identity. Callers supply an event reference,
 * never units or money. One signed runtime event updates daily rollup exactly
 * once; telemetry delivery is separate from immutable billable facts. */
export class TelemetryMeteringService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: UsageAuthorizer,
		private readonly evidenceProvider: UsageEvidenceProvider,
		private readonly exporter: UsageExporter | null,
	) {}
	private async access(
		p: Principal,
		source: UsageSource | null,
		eventId: string | null,
		action: Action,
		evidence?: UsageEvidence,
	) {
		if (!p.tenantId || !p.actorId || !(await this.authorize(p, source, eventId, action, evidence)))
			throw new UsageMeteringError(403, 'USAGE_ACCESS_DENIED', 'Usage event access denied.');
	}
	private async verifyStored(p: Principal, row: UsageRow) {
		const signer = await this.evidenceProvider.resolveSigner(
			p,
			row.payload_json.source,
			row.signer_key_id,
		);
		if (!signer)
			throw new UsageMeteringError(
				403,
				'USAGE_SIGNER_DENIED',
				'Historical runtime usage signer untrusted.',
			);
		const evidence = verifyStoredUsageEvidence(
			{
				evidence: row.payload_json,
				keyId: row.signer_key_id,
				signatureHex: row.signature_hex,
			},
			signer,
			{ tenantId: p.tenantId, source: row.payload_json.source, eventId: row.payload_json.eventId },
			Date.now(),
		);
		const day =
			row.usage_day instanceof Date
				? row.usage_day.toISOString().slice(0, 10)
				: String(row.usage_day).slice(0, 10);
		if (
			row.tenant_id !== p.tenantId ||
			row.audit_checksum !== evidence.eventDigest ||
			row.event_digest !== evidence.eventDigest ||
			day !== evidence.usageDay ||
			Number(row.duration_ms) !== evidence.durationMs
		)
			throw new UsageMeteringError(409, 'USAGE_INTEGRITY_FAILED', 'Usage evidence inconsistent.');
		return evidence.event;
	}

	async create(p: Principal, idempotencyKey: string, raw: unknown) {
		const input = CreateTelemetryEventSchema.parse(raw);
		await this.access(p, input.source, input.eventId, 'ingest');
		const signed = await this.evidenceProvider.read(p, input.source, input.eventId);
		if (!signed)
			throw new UsageMeteringError(
				404,
				'USAGE_RECEIPT_MISSING',
				'Authoritative runtime usage receipt unavailable.',
			);
		const signer = await this.evidenceProvider.resolveSigner(p, input.source, signed.keyId);
		if (!signer)
			throw new UsageMeteringError(403, 'USAGE_SIGNER_DENIED', 'Runtime usage signer untrusted.');
		const evidence = verifyUsageEvidence(
			signed,
			signer,
			{ tenantId: p.tenantId, ...input },
			Date.now(),
		);
		await this.access(p, input.source, input.eventId, 'ingest', evidence.event);
		const outcome = await this.coordinator.execute(
			{
				...p,
				operation: 'f11.ingest',
				idempotencyKey,
				request: { ...input, eventDigest: evidence.eventDigest },
			},
			async (db) => {
				await this.access(p, input.source, input.eventId, 'ingest', evidence.event);
				const id = randomUUID(),
					event = evidence.event;
				const result = await db.query<UsageRow>(
					`INSERT INTO ${events(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum,event_digest,usage_day,duration_ms,signer_key_id,signature_hex)
			 VALUES($1,$2,$3,'ingested',$4::jsonb,$5,$5,$6::date,$7,$8,$9) ON CONFLICT(tenant_id,source,event_id) DO NOTHING RETURNING *`,
					[
						id,
						p.tenantId,
						id,
						canonicalNrj8nJson(event),
						evidence.eventDigest,
						evidence.usageDay,
						evidence.durationMs,
						signed.keyId,
						signed.signatureHex,
					],
				);
				if (!result.rows[0]) {
					const prior = await db.query<UsageRow>(
						`SELECT * FROM ${events(db)} WHERE tenant_id=$1 AND source=$2 AND event_id=$3`,
						[p.tenantId, input.source, input.eventId],
					);
					if (!prior.rows[0] || prior.rows[0].event_digest !== evidence.eventDigest)
						throw new UsageMeteringError(
							409,
							'USAGE_EVENT_CONFLICT',
							'Canonical usage identity contains different signed facts.',
						);
					await this.verifyStored(p, prior.rows[0]);
					return { ...dto(prior.rows[0]), eventDeduplicated: true };
				}
				await db.query(
					`INSERT INTO ${rollups(db)} AS total(tenant_id,usage_day,unit_kind,billable,units,event_count)
			 VALUES($1,$2::date,$3,$4,$5,1) ON CONFLICT(tenant_id,usage_day,unit_kind,billable)
			 DO UPDATE SET units=total.units+EXCLUDED.units,event_count=total.event_count+1`,
					[p.tenantId, evidence.usageDay, event.unitKind, event.billable, event.units],
				);
				await audit(db, p, id, 'usage_event_ingested');
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f11-export:' + id,
					topic: TELEMETRY_EVENT_TYPE,
					payload: { usageId: id, eventDigest: evidence.eventDigest },
				});
				return { ...dto(result.rows[0]), eventDeduplicated: false };
			},
		);
		const current = await find(this.db, p, outcome.result.id);
		if (!current)
			throw new UsageMeteringError(409, 'USAGE_INTEGRITY_FAILED', 'Usage evidence missing.');
		await this.access(
			p,
			current.payload_json.source,
			current.payload_json.eventId,
			'ingest',
			current.payload_json,
		);
		await this.verifyStored(p, current);
		return outcome;
	}
	async getById(p: Principal, id: string) {
		const row = await find(this.db, p, id);
		if (!row) return null;
		await this.access(
			p,
			row.payload_json.source,
			row.payload_json.eventId,
			'read',
			row.payload_json,
		);
		await this.verifyStored(p, row);
		return dto(row);
	}
	async list(p: Principal, limit = 25, offset = 0) {
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(offset) ||
			offset < 0 ||
			offset > 1000000
		)
			throw new UsageMeteringError(400, 'INVALID_PAGE', 'Invalid usage page.');
		await this.access(p, null, null, 'read');
		const found = await this.db.query<UsageRow>(
			`SELECT * FROM ${events(this.db)} WHERE tenant_id=$1 ORDER BY created_at DESC,id DESC LIMIT $2 OFFSET $3`,
			[p.tenantId, limit, offset],
		);
		const result: Array<ReturnType<typeof dto>> = [];
		for (const row of found.rows) {
			if (
				await this.authorize(
					p,
					row.payload_json.source,
					row.payload_json.eventId,
					'read',
					row.payload_json,
				)
			) {
				await this.verifyStored(p, row);
				result.push(dto(row));
			}
		}
		return result;
	}

	async dailyTotals(p: Principal, day: string) {
		if (
			!/^\d{4}-\d{2}-\d{2}$/.test(day) ||
			!Number.isFinite(Date.parse(day + 'T00:00:00Z')) ||
			new Date(day + 'T00:00:00Z').toISOString().slice(0, 10) !== day
		)
			throw new UsageMeteringError(400, 'USAGE_DAY_INVALID', 'Invalid UTC usage day.');
		await this.access(p, null, null, 'rollup');
		const result = await this.db.query<{
			unit_kind: string;
			billable: boolean;
			units: string;
			event_count: string;
		}>(
			`SELECT unit_kind,billable,units::text,event_count::text FROM ${rollups(this.db)} WHERE tenant_id=$1 AND usage_day=$2::date ORDER BY unit_kind,billable`,
			[p.tenantId, day],
		);
		return {
			day,
			totals: result.rows.map((r) => ({
				unitKind: r.unit_kind,
				billable: r.billable,
				units: r.units,
				eventCount: r.event_count,
			})),
		};
	}
	async update(p: Principal, id: string, idempotencyKey: string, raw: unknown) {
		const input = UpdateTelemetryEventSchema.parse(raw),
			visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.access(
			p,
			visible.payload_json.source,
			visible.payload_json.eventId,
			'acknowledge',
			visible.payload_json,
		);
		await this.verifyStored(p, visible);
		return await this.coordinator.execute(
			{ ...p, operation: 'f11.acknowledge', idempotencyKey, request: { id, ...input } },
			async (db) => {
				const row = await find(db, p, id, true);
				if (!row || row.version !== input.version || row.acknowledged_at !== null)
					throw new UsageMeteringError(
						409,
						'USAGE_VERSION_CONFLICT',
						'Usage acknowledgement changed.',
					);
				await this.access(
					p,
					row.payload_json.source,
					row.payload_json.eventId,
					'acknowledge',
					row.payload_json,
				);
				await this.verifyStored(p, row);
				const updated = await db.query<UsageRow>(
					`UPDATE ${events(db)} SET acknowledged_at=clock_timestamp(),acknowledged_by=$3,version=version+1,updated_at=clock_timestamp()
			 WHERE tenant_id=$1 AND id=$2 AND version=$4 RETURNING *`,
					[p.tenantId, id, p.actorId, row.version],
				);
				if (!updated.rows[0])
					throw new UsageMeteringError(
						409,
						'USAGE_VERSION_CONFLICT',
						'Usage acknowledgement changed.',
					);
				await audit(db, p, id, 'usage_event_acknowledged');
				return dto(updated.rows[0]);
			},
		);
	}
	async remove(p: Principal, id: string) {
		const row = await find(this.db, p, id);
		if (!row) return false;
		await this.access(
			p,
			row.payload_json.source,
			row.payload_json.eventId,
			'acknowledge',
			row.payload_json,
		);
		await this.verifyStored(p, row);
		throw new UsageMeteringError(
			409,
			'USAGE_HISTORY_IMMUTABLE',
			'Usage evidence cannot be deleted; corrections require separate accounting events.',
		);
	}
	/** Topic-scoped durable export. An unavailable exporter leaves the event
	 * ingested; no claim of successful OTLP delivery without receipt. */
	async dispatch(p: Principal) {
		if (!this.exporter) return { status: 'buffered' };
		await this.access(p, null, null, 'export');
		const outbox = new PostgresNrj8nOutbox(this.db);
		const claimed = (await outbox.claim(p.tenantId, 1, 60, TELEMETRY_EVENT_TYPE))[0];
		if (!claimed) return null;
		try {
			const payload = claimed.payload;
			if (
				!payload ||
				typeof payload !== 'object' ||
				Array.isArray(payload) ||
				typeof payload.usageId !== 'string' ||
				typeof payload.eventDigest !== 'string'
			)
				throw new Error('Invalid usage outbox payload.');
			const row = await find(this.db, p, payload.usageId);
			if (
				!row ||
				row.status !== 'ingested' ||
				row.event_digest !== payload.eventDigest ||
				claimed.eventKey !== 'f11-export:' + row.id
			)
				throw new Error('Usage export identity mismatch.');
			await this.access(
				p,
				row.payload_json.source,
				row.payload_json.eventId,
				'export',
				row.payload_json,
			);
			const verified = await this.verifyStored(p, row);
			const request = {
				tenantId: p.tenantId,
				eventId: row.payload_json.eventId,
				eventDigest: row.event_digest,
				eventKey: claimed.eventKey,
			};
			const prior = await this.exporter.lookup(p, request);
			const receipt = prior ?? (await this.exporter.send(p, request, verified));
			const observed = verifyUsageExport(request, receipt, Date.now());
			return (
				await this.coordinator.execute(
					{
						...p,
						operation: 'f11.export',
						idempotencyKey: claimed.eventKey,
						request: { usageId: row.id, receiptId: observed.receiptId },
					},
					async (db) => {
						const locked = await find(db, p, row.id, true);
						if (!locked || locked.status !== 'ingested' || locked.event_digest !== row.event_digest)
							throw new UsageMeteringError(
								409,
								'USAGE_EXPORT_CHANGED',
								'Usage export state changed.',
							);
						await this.access(
							p,
							locked.payload_json.source,
							locked.payload_json.eventId,
							'export',
							locked.payload_json,
						);
						await this.verifyStored(p, locked);
						if (
							!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claimed.id, claimed.leaseId))
						)
							throw new UsageMeteringError(
								409,
								'USAGE_EXPORT_LEASE_EXPIRED',
								'Export lease expired.',
							);
						const updated = await db.query<UsageRow>(
							`UPDATE ${events(db)} SET status='exported',export_receipt_json=$3::jsonb,version=version+1,updated_at=clock_timestamp()
				 WHERE tenant_id=$1 AND id=$2 AND status='ingested' RETURNING *`,
							[p.tenantId, row.id, canonicalNrj8nJson(observed)],
						);
						if (!updated.rows[0]) throw new Error('Usage export commit failed.');
						await audit(db, p, row.id, 'usage_export_receipt');
						return dto(updated.rows[0]);
					},
				)
			).result;
		} catch {
			await outbox.retry(
				p.tenantId,
				claimed.id,
				claimed.leaseId,
				Math.min(300, 5 * Math.max(1, claimed.attempts)),
			);
			return { status: 'buffered_retry' };
		}
	}
}
export {
	usageSigningBytes,
	verifyUsageEvidence,
	verifyStoredUsageEvidence,
	normalizeUsage,
	verifyUsageExport,
	usageSamplingDirective,
};
export type { UsageSamplingPolicy };
export type { UsageEvidence, SignedUsageEvidence, UsageSource, UsageExportReceipt };
