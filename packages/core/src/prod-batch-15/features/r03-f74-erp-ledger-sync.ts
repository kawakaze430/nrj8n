import { createHash } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	ERP_SYSTEMS,
	canonicalOriginKey,
	canonicalJournalOperation,
	convertJournalLines,
	isOriginDestination,
	normalizeJournal,
	verifyJournalReceipt,
	type JournalEvidence,
	type JournalLine,
	type LedgerLocation,
	type LedgerOrigin,
	type JournalReceipt,
} from './r03-f74-journal-evidence';

export const ERP_LEDGER_SYNC_EVENT_TYPE =
	'com.kestrel.r03.bidirectional_erp_accounting_idempotent_ledger_sync_kit.v1';
const POST_TOPIC = 'nrj8n.erp.journal-post';
const ALERT_TOPIC = 'nrj8n.erp.discrepancy';
const ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,128}$/);
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const currency = z.string().regex(/^[A-Z]{3}$/);
const scale = z.number().int().min(0).max(3);
const system = z.enum(ERP_SYSTEMS);
const location = z.object({ system, connectionRef: ref, ledgerRef: ref }).strict();
const origin = z.object({ system, connectionRef: ref, documentId: ref }).strict();
const decimal = z.string().regex(/^(0|[1-9]\d{0,18})(?:\.\d{1,3})?$/);
export const LedgerEntryLineSchema = z
	.object({ accountCode: ref.max(64), debit: decimal, credit: decimal })
	.strict();
export const CreateErpLedgerSyncSchema = z
	.object({
		source: location,
		sourceDocumentId: ref,
		target: location,
		direction: z.enum(['inbound', 'outbound', 'bidirectional']).default('bidirectional'),
	})
	.strict();
export const UpdateErpLedgerSyncSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('archive_reviewed') })
	.strict();
export type CreateErpLedgerSyncInput = z.input<typeof CreateErpLedgerSyncSchema>;
type SyncRequest = z.output<typeof CreateErpLedgerSyncSchema>;
export type UpdateErpLedgerSyncInput = z.infer<typeof UpdateErpLedgerSyncSchema>;
const SourceFact = z
	.object({
		tenantId: ref,
		source: location,
		documentId: ref,
		revision: ref,
		origin,
		originProofDigest: digest,
		sourceEvidenceDigest: digest,
		currency,
		minorScale: scale,
		lines: z.array(LedgerEntryLineSchema).min(2).max(100),
	})
	.strict();
const MappingFact = z
	.object({
		tenantId: ref,
		source: location,
		target: location,
		mappingVersion: ref,
		mappingDigest: digest,
		currency,
		minorScale: scale,
		accounts: z
			.array(z.object({ sourceAccount: ref.max(64), targetAccount: ref.max(64) }).strict())
			.min(1)
			.max(100),
		idempotentPost: z.literal(true),
	})
	.strict();
const LookupSchema = z.discriminatedUnion('state', [
	z.object({ state: z.literal('absent') }).strict(),
	z.object({ state: z.literal('found'), receipt: z.unknown() }).strict(),
]);
const ReceiptSchema = z
	.object({
		operationId: digest,
		originKey: digest,
		target: location,
		journalId: ref,
		receiptId: ref,
		currency,
		minorScale: scale,
		lines: z.array(LedgerEntryLineSchema).min(2).max(100),
		status: z.literal('posted'),
	})
	.strict();
export type ErpSourceFact = z.infer<typeof SourceFact>;
export type ErpMappingFact = z.infer<typeof MappingFact>;
type Principal = { tenantId: string; actorId: string };
type Status = 'pending' | 'posted' | 'discrepancy' | 'archived';
export type ErpLedgerAuthority = {
	authorize(
		principal: Principal,
		request: SyncRequest,
		action: 'create' | 'read' | 'post' | 'archive',
	): Promise<boolean>;
	/** Provider must authenticate the source record and certify original global
	 * document identity through its receipt chain, never user-entered amounts. */
	readSource(principal: Principal, request: SyncRequest): Promise<unknown>;
	/** Approved connection/ledger/currency/account mapping and a verified
	 * provider capability for stable-idempotency-key posting. */
	resolveMapping(principal: Principal, request: SyncRequest): Promise<unknown>;
};
export type ErpLedgerGateway = {
	/** Absent means verified provider absence, not an unavailable request. */
	lookup(request: { operationId: string; originKey: string; target: LedgerLocation }): Promise<
		{ state: 'absent' } | { state: 'found'; receipt: unknown }
	>;
	post(request: {
		operationId: string;
		originKey: string;
		target: LedgerLocation;
		currency: string;
		minorScale: number;
		lines: JournalLine[];
	}): Promise<unknown>;
};
export interface ErpLedgerSyncPayload {
	request: SyncRequest;
	origin: LedgerOrigin;
	originKey: string;
	sourceRevision: string;
	originProofDigest: string;
	sourceEvidenceDigest: string;
	mappingVersion: string;
	mappingDigest: string;
	sourceJournal: JournalEvidence;
	targetJournal: JournalEvidence;
}
type JournalRow = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	status: Status;
	version: number;
	payload_json: ErpLedgerSyncPayload;
	intent_digest: string;
	receipt_json: ReturnType<typeof verifyJournalReceipt> | null;
	discrepancy_code: string | null;
};
type Prepared = { id: string; payload: ErpLedgerSyncPayload; intentDigest: string };
export class ErpLedgerSyncError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'ErpLedgerSyncError';
	}
}
const hash = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
const same = (a: LedgerLocation, b: LedgerLocation) =>
	a.system === b.system && a.connectionRef === b.connectionRef && a.ledgerRef === b.ledgerRef;
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_erp_ledger_sync_f74');
const denied = () =>
	new ErpLedgerSyncError(
		403,
		'ERP_LEDGER_ACCESS_DENIED',
		'Ledger access or verified connection binding denied.',
	);
function validatePrincipal(principal: Principal) {
	ref.parse(principal.tenantId);
	ref.parse(principal.actorId);
}
function mapJournal(source: ErpSourceFact, mapping: ErpMappingFact) {
	const mappedAccounts = new Map<string, string>();
	for (const account of mapping.accounts) {
		if (mappedAccounts.has(account.sourceAccount))
			throw new ErpLedgerSyncError(
				409,
				'ERP_MAPPING_AMBIGUOUS',
				'Duplicate source account mapping.',
			);
		mappedAccounts.set(account.sourceAccount, account.targetAccount);
	}
	const sourceJournal = normalizeJournal(source.currency, source.minorScale, source.lines);
	const mapped = source.lines.map((line) => {
		const target = mappedAccounts.get(line.accountCode);
		if (!target)
			throw new ErpLedgerSyncError(
				409,
				'ERP_MAPPING_MISSING',
				'Verified target account mapping missing.',
			);
		return { ...line, accountCode: target };
	});
	const targetJournal = normalizeJournal(source.currency, source.minorScale, mapped);
	if (targetJournal.totalMinor !== sourceJournal.totalMinor)
		throw new ErpLedgerSyncError(409, 'ERP_PENNY_MISMATCH', 'Mapped journal changed exact amount.');
	return { sourceJournal, targetJournal };
}
async function prepare(
	p: Principal,
	request: SyncRequest,
	authority: ErpLedgerAuthority,
): Promise<Prepared> {
	const source = SourceFact.parse(await authority.readSource(p, request));
	const mapping = MappingFact.parse(await authority.resolveMapping(p, request));
	if (
		source.tenantId !== p.tenantId ||
		mapping.tenantId !== p.tenantId ||
		!same(source.source, request.source) ||
		source.documentId !== request.sourceDocumentId ||
		!same(mapping.source, request.source) ||
		!same(mapping.target, request.target) ||
		mapping.currency !== source.currency ||
		mapping.minorScale !== source.minorScale
	)
		throw denied();
	if (same(request.source, request.target) || isOriginDestination(source.origin, request.target))
		throw new ErpLedgerSyncError(
			409,
			'ERP_REFLECTION_BLOCKED',
			'A reflected document cannot be posted into its own origin.',
		);
	const { sourceJournal, targetJournal } = mapJournal(source, mapping);
	const originKey = canonicalOriginKey(p.tenantId, source.origin),
		id = canonicalJournalOperation(p.tenantId, source.origin, request.target);
	const payload: ErpLedgerSyncPayload = {
		request,
		origin: source.origin,
		originKey,
		sourceRevision: source.revision,
		originProofDigest: source.originProofDigest,
		sourceEvidenceDigest: source.sourceEvidenceDigest,
		mappingVersion: mapping.mappingVersion,
		mappingDigest: mapping.mappingDigest,
		sourceJournal,
		targetJournal,
	};
	return { id, payload, intentDigest: hash(payload) };
}
function dto(row: JournalRow) {
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		originKey: row.payload_json.originKey,
		source: row.payload_json.request.source,
		target: row.payload_json.request.target,
		currency: row.payload_json.targetJournal.currency,
		minorScale: row.payload_json.targetJournal.minorScale,
		totalMinor: row.payload_json.targetJournal.totalMinor,
		journalDigest: row.payload_json.targetJournal.digest,
		receipt: row.receipt_json,
		discrepancyCode: row.discrepancy_code,
	};
}
async function find(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
	return (
		(
			await db.query<JournalRow>(
				`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[tenantId, id],
			)
		).rows[0] ?? null
	);
}
async function queue(db: SqlQueryExecutor, p: Principal, id: string) {
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'erp-journal:' + id,
		topic: POST_TOPIC,
		payload: { intentId: id },
	});
}
type JournalOutcome =
	| { status: 'posted'; receipt: ReturnType<typeof verifyJournalReceipt> }
	| {
			status: 'discrepancy';
			code: 'ERP_SOURCE_OR_MAPPING_CHANGED' | 'ERP_TARGET_JOURNAL_MISMATCH';
	  };
type Lease = { id: string; leaseId: string; jobId: string };
async function finalize(
	coordinator: Nrj8nMutationCoordinator,
	p: Principal,
	lease: Lease,
	outcome: JournalOutcome,
) {
	return await coordinator.execute(
		{
			...p,
			operation: 'f74.journal-outcome',
			idempotencyKey: hash({ id: lease.id, leaseId: lease.leaseId }),
			request: { jobId: lease.jobId, outcomeDigest: hash(outcome) },
		},
		async (db) => {
			const row = await find(db, p.tenantId, lease.jobId, true);
			if (!row || row.status !== 'pending')
				throw new ErpLedgerSyncError(
					409,
					'ERP_JOURNAL_STATE_CHANGED',
					'Journal intent is no longer pending.',
				);
			const outbox = new PostgresNrj8nOutbox(db);
			if (!(await outbox.complete(p.tenantId, lease.id, lease.leaseId)))
				throw new ErpLedgerSyncError(409, 'ERP_JOURNAL_LEASE_LOST', 'Journal lease expired.');
			let resolved = outcome;
			if (outcome.status === 'posted') {
				const target = row.payload_json.request.target;
				const conflict = await db.query(
					`SELECT id FROM ${table(db)} WHERE tenant_id=$1 AND target_system=$2 AND target_connection=$3 AND target_ledger=$4 AND target_journal_id=$5 AND id<>$6`,
					[
						p.tenantId,
						target.system,
						target.connectionRef,
						target.ledgerRef,
						outcome.receipt.journalId,
						row.id,
					],
				);
				if (conflict.rowCount !== 0)
					resolved = { status: 'discrepancy', code: 'ERP_TARGET_JOURNAL_MISMATCH' };
			}
			const receipt = resolved.status === 'posted' ? resolved.receipt : null,
				code = resolved.status === 'discrepancy' ? resolved.code : null;
			await db.query(
				`UPDATE ${table(db)} SET status=$3,receipt_json=$4::jsonb,target_journal_id=$5,discrepancy_code=$6,version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`,
				[
					p.tenantId,
					row.id,
					resolved.status,
					receipt ? canonicalNrj8nJson(receipt) : null,
					receipt?.journalId ?? null,
					code,
				],
			);
			if (code)
				await outbox.enqueue({
					tenantId: p.tenantId,
					eventKey: 'erp-discrepancy:' + row.id,
					topic: ALERT_TOPIC,
					payload: { intentId: row.id, originKey: row.payload_json.originKey, code },
				});
			return {
				id: row.id,
				status: resolved.status,
				journalId: receipt?.journalId ?? null,
				discrepancyCode: code,
			};
		},
	);
}
function receiptOutcome(row: JournalRow, raw: unknown): JournalOutcome {
	try {
		const receipt: JournalReceipt = ReceiptSchema.parse(raw);
		return {
			status: 'posted',
			receipt: verifyJournalReceipt(
				{
					operationId: row.id,
					originKey: row.payload_json.originKey,
					target: row.payload_json.request.target,
					evidence: row.payload_json.targetJournal,
				},
				receipt,
			),
		};
	} catch {
		return { status: 'discrepancy', code: 'ERP_TARGET_JOURNAL_MISMATCH' };
	}
}
export class ErpLedgerSyncService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: ErpLedgerAuthority,
		private readonly gateway: ErpLedgerGateway | null,
	) {}
	async create(p: Principal, key: string, raw: unknown) {
		validatePrincipal(p);
		const request = CreateErpLedgerSyncSchema.parse(raw);
		if (!(await this.authority.authorize(p, request, 'create'))) throw denied();
		const prepared = await prepare(p, request, this.authority);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f74.reserve-journal',
				idempotencyKey: key,
				request: { id: prepared.id, intentDigest: prepared.intentDigest },
			},
			async (db) => {
				const { id, payload, intentDigest } = prepared,
					target = payload.request.target;
				const added = await db.query(
					`INSERT INTO ${table(db)}(id,tenant_id,origin_key,target_system,target_connection,target_ledger,payload_json,intent_digest,status)
				VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,'pending') ON CONFLICT(tenant_id,origin_key,target_system,target_connection,target_ledger) DO NOTHING RETURNING id`,
					[
						id,
						p.tenantId,
						payload.originKey,
						target.system,
						target.connectionRef,
						target.ledgerRef,
						canonicalNrj8nJson(payload),
						intentDigest,
					],
				);
				const row = await find(db, p.tenantId, id, true);
				if (!row || row.intent_digest !== intentDigest)
					throw new ErpLedgerSyncError(
						409,
						'ERP_JOURNAL_IDENTITY_CONFLICT',
						'Original journal identity already reserved with different verified evidence; use a separately authorized correction document.',
					);
				if (added.rowCount === 1) await queue(db, p, id);
				return {
					id,
					status: row.status,
					totalMinor: payload.targetJournal.totalMinor,
					currency: payload.targetJournal.currency,
					eventDeduplicated: added.rowCount === 0,
				};
			},
		);
	}
	async getById(p: Principal, id: string) {
		validatePrincipal(p);
		const row = await find(this.db, p.tenantId, digest.parse(id));
		if (!row || !(await this.authority.authorize(p, row.payload_json.request, 'read'))) return null;
		return dto(row);
	}
	async list(p: Principal, limit = 50, offset = 0) {
		validatePrincipal(p);
		z.number().int().min(1).max(200).parse(limit);
		z.number().int().nonnegative().parse(offset);
		const { rows } = await this.db.query<JournalRow>(
			`SELECT * FROM ${table(this.db)} WHERE tenant_id=$1 ORDER BY created_at DESC,id LIMIT $2 OFFSET $3`,
			[p.tenantId, limit, offset],
		);
		const checked = await Promise.all(
			rows.map(async (row) => ({
				row,
				allowed: await this.authority.authorize(p, row.payload_json.request, 'read'),
			})),
		);
		return checked.filter((x) => x.allowed).map((x) => dto(x.row));
	}
	async dispatch(p: Principal) {
		validatePrincipal(p);
		if (!this.gateway) return { status: 'buffered' };
		const outbox = new PostgresNrj8nOutbox(this.db),
			claim = (await outbox.claim(p.tenantId, 1, 60, POST_TOPIC))[0];
		if (!claim) return { status: 'empty' };
		const intent = z.object({ intentId: digest }).strict().parse(claim.payload),
			row = await find(this.db, p.tenantId, intent.intentId);
		if (!row || row.status !== 'pending')
			throw new ErpLedgerSyncError(
				409,
				'ERP_JOURNAL_STATE_CHANGED',
				'Journal intent is not pending.',
			);
		const lease: Lease = { id: claim.id, leaseId: claim.leaseId, jobId: row.id };
		const request = row.payload_json.request;
		if (!(await this.authority.authorize(p, request, 'post'))) {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw denied();
		}
		const identity = {
			operationId: row.id,
			originKey: row.payload_json.originKey,
			target: request.target,
		};
		// Check the authoritative provider receipt first; a prior ambiguous
		// send can have succeeded even if the current source revision changed.
		let lookup: z.infer<typeof LookupSchema>;
		try {
			lookup = LookupSchema.parse(await this.gateway.lookup(identity));
		} catch {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			return { status: 'buffered_retry' };
		}
		if (lookup.state === 'found')
			return await finalize(this.coordinator, p, lease, receiptOutcome(row, lookup.receipt));
		let current: Prepared;
		try {
			current = await prepare(p, request, this.authority);
		} catch {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			return { status: 'buffered_retry' };
		}
		if (current.id !== row.id || current.intentDigest !== row.intent_digest)
			return await finalize(this.coordinator, p, lease, {
				status: 'discrepancy',
				code: 'ERP_SOURCE_OR_MAPPING_CHANGED',
			});
		let raw: unknown;
		try {
			const evidence = row.payload_json.targetJournal;
			raw = await this.gateway.post({
				...identity,
				currency: evidence.currency,
				minorScale: evidence.minorScale,
				lines: convertJournalLines(evidence),
			});
		} catch {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			return { status: 'buffered_retry' };
		}
		return await finalize(this.coordinator, p, lease, receiptOutcome(row, raw));
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		validatePrincipal(p);
		const input = UpdateErpLedgerSyncSchema.parse(raw),
			visible = await find(this.db, p.tenantId, digest.parse(id));
		if (!visible || !(await this.authority.authorize(p, visible.payload_json.request, 'archive')))
			throw denied();
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f74.archive',
				idempotencyKey: key,
				request: { id, version: input.version },
			},
			async (db) => {
				const row = await find(db, p.tenantId, id, true);
				if (
					!row ||
					row.version !== input.version ||
					!['posted', 'discrepancy'].includes(row.status)
				)
					throw new ErpLedgerSyncError(
						409,
						'ERP_JOURNAL_STATE_CHANGED',
						'Only reviewed terminal evidence may be archived.',
					);
				await db.query(
					`UPDATE ${table(db)} SET status='archived',version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id],
				);
				return { id, status: 'archived', version: row.version + 1 };
			},
		);
	}
	async delete(_p: Principal, _id: string): Promise<boolean> {
		throw new ErpLedgerSyncError(
			409,
			'ERP_JOURNAL_IMMUTABLE',
			'Ledger history must never be deleted.',
		);
	}
}
export {
	normalizeJournal,
	canonicalOriginKey,
	canonicalJournalOperation,
	verifyJournalReceipt,
	formatDecimalMinor,
	parseDecimalMinor,
	convertJournalLines,
} from './r03-f74-journal-evidence';
export type {
	JournalLine,
	LedgerLocation,
	LedgerOrigin,
	JournalReceipt,
	JournalEvidence,
} from './r03-f74-journal-evidence';
