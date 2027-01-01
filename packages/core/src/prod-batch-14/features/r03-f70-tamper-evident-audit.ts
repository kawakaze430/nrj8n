import { createHash, type KeyObject } from 'node:crypto';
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
	GENESIS_AUDIT_HASH,
	verifySourceAudit,
	chainAuditEntry,
	buildAuditManifest,
	packetSigningBytes,
	verifyAuditPacket,
	type AuditSource,
	type SignedAuditEvent,
	type ChainedAuditEntry,
	type SignedAuditPacket,
	type AuditPacketManifest,
	type AuditExportTarget,
} from './r03-f70-audit-chain';

export const TAMPER_EVIDENT_AUDIT_EVENT_TYPE =
	'com.kestrel.r03.soc2_iso27001_tamper_evident_execution_audit_export.v1';
const TOPIC = 'nrj8n.audit.packet-export';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,128}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Seq = z
	.string()
	.regex(/^[1-9][0-9]{0,18}$/)
	.refine((v) => BigInt(v) <= 9223372036854775807n);
const Source = z.enum(['workflow-engine', 'credential-vault', 'hitl-service', 'execution-engine']);
export const AuditEntryInputSchema = z.object({ source: Source, eventId: Ref }).strict();
export const CreateTamperEvidentAuditSchema = z
	.object({
		fromSequence: Seq,
		toSequence: Seq,
		retentionYears: z.number().int().min(1).max(7),
		exportTarget: z.enum(['siem_splunk', 'siem_datadog', 'ocsf_json', 'r01_signed_pdf']),
	})
	.strict();
export const UpdateTamperEvidentAuditSchema = z
	.object({ action: z.literal('verify_chain') })
	.strict();
type Principal = { tenantId: string; actorId: string };
type Request = z.infer<typeof CreateTamperEvidentAuditSchema>;
export type CreateTamperEvidentAuditInput = Request;
export type UpdateTamperEvidentAuditInput = z.infer<typeof UpdateTamperEvidentAuditSchema>;
export type TamperEvidentAuditPayload = SignedAuditPacket;
export type AuditAuthority = {
	authorize(
		p: Principal,
		action: 'append' | 'seal' | 'verify' | 'export',
		scope: { source?: AuditSource; eventId?: string; request?: Request },
	): Promise<boolean>;
	readSource(p: Principal, source: AuditSource, eventId: string): Promise<SignedAuditEvent | null>;
	resolveSourceSigner(p: Principal, source: AuditSource, keyId: string): Promise<KeyObject | null>;
	/** Authorized R08 signing adapter; no private key in an audit row. */
	signPacket(
		p: Principal,
		manifest: AuditPacketManifest,
		bytes: Buffer,
	): Promise<{ keyId: string; signatureHex: string }>;
	resolvePacketSigner(p: Principal, keyId: string): Promise<KeyObject | null>;
};
export type AuditExportRequest = {
	tenantId: string;
	packetId: string;
	packetDigest: string;
	merkleRoot: string;
	retainUntilMs: number;
	exportTarget: AuditExportTarget;
	eventKey: string;
};
export type AuditExporter = {
	lookup(p: Principal, request: AuditExportRequest): Promise<unknown>;
	/** Actual WORM compliance lock + requested SIEM/OCSF/PDF export; the
	 * receipt must attest both durable retention and delivered artifact. */
	export(p: Principal, request: AuditExportRequest, packet: SignedAuditPacket): Promise<unknown>;
};
const Receipt = z
	.object({
		tenantId: Ref,
		packetId: Hex,
		packetDigest: Hex,
		merkleRoot: Hex,
		retainUntilMs: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
		exportTarget: z.enum(['siem_splunk', 'siem_datadog', 'ocsf_json', 'r01_signed_pdf']),
		eventKey: Ref,
		receiptId: Ref,
		storageRef: Ref,
		exportRef: Ref,
		objectLockMode: z.literal('COMPLIANCE'),
		immutableVerified: z.literal(true),
		accepted: z.literal(true),
		format: z.enum(['ocsf_json', 'signed_pdf']),
		schemaVersion: Ref.nullable(),
		pdfDigest: Hex.nullable(),
	})
	.strict();
type ExportReceipt = z.infer<typeof Receipt>;
type Head = Record<string, unknown> & { last_sequence: string; last_hash: string };
type EntryRow = Record<string, unknown> & {
	entry_json: ChainedAuditEntry;
	entry_hash: string;
	event_digest: string;
};
type PacketRow = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	packet_json: SignedAuditPacket;
	packet_digest: string;
	status: 'sealed' | 'exported';
	receipt_json: ExportReceipt | null;
};
export class TamperEvidentAuditError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'TamperEvidentAuditError';
	}
}
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const entries = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_audit_entries_f70');
const heads = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_audit_heads_f70');
const packets = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_tamper_evident_audit_f70');
const denied = () =>
	new TamperEvidentAuditError(403, 'AUDIT_ACCESS_DENIED', 'Audit source or packet access denied.');
function scope(p: Principal) {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
}
const requestOf = (m: AuditPacketManifest): Request => ({
	fromSequence: m.fromSequence,
	toSequence: m.toSequence,
	retentionYears: m.retentionYears,
	exportTarget: m.exportTarget,
});
async function findPacket(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
	return (
		(
			await db.query<PacketRow>(
				`SELECT * FROM ${packets(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[tenantId, id],
			)
		).rows[0] ?? null
	);
}
async function appendEntry(
	db: SqlQueryExecutor,
	p: Principal,
	verified: Awaited<ReturnType<typeof verifySourceAudit>>,
) {
	const event = verified.signed.event;
	await db.query(
		`INSERT INTO ${heads(db)}(tenant_id,last_sequence,last_hash) VALUES($1,0,$2) ON CONFLICT DO NOTHING`,
		[p.tenantId, GENESIS_AUDIT_HASH],
	);
	const head = (
		await db.query<Head>(
			`SELECT last_sequence,last_hash FROM ${heads(db)} WHERE tenant_id=$1 FOR UPDATE`,
			[p.tenantId],
		)
	).rows[0];
	if (!head) throw new Error('Audit chain head missing.');
	const prior = (
		await db.query<EntryRow>(
			`SELECT entry_json,event_digest,entry_hash FROM ${entries(db)} WHERE tenant_id=$1 AND source=$2 AND event_id=$3`,
			[p.tenantId, event.source, event.eventId],
		)
	).rows[0];
	if (prior) {
		if (prior.event_digest !== verified.eventDigest)
			throw new TamperEvidentAuditError(
				409,
				'AUDIT_EVENT_CONFLICT',
				'Signed audit source event identity changed.',
			);
		return {
			sequence: prior.entry_json.sequence,
			entryHash: prior.entry_hash,
			eventDeduplicated: true,
		};
	}
	const sequence = (BigInt(head.last_sequence) + 1n).toString(),
		entry = chainAuditEntry(sequence, head.last_hash, verified.signed);
	await db.query(
		`INSERT INTO ${entries(db)}(tenant_id,sequence,source,event_id,event_digest,prev_hash,entry_hash,entry_json) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb)`,
		[
			p.tenantId,
			sequence,
			event.source,
			event.eventId,
			entry.eventDigest,
			entry.prevHash,
			entry.entryHash,
			canonicalNrj8nJson(entry),
		],
	);
	await db.query(`UPDATE ${heads(db)} SET last_sequence=$2,last_hash=$3 WHERE tenant_id=$1`, [
		p.tenantId,
		sequence,
		entry.entryHash,
	]);
	return { sequence, entryHash: entry.entryHash, eventDeduplicated: false };
}
async function readRange(db: SqlQueryExecutor, p: Principal, request: Request) {
	const count = BigInt(request.toSequence) - BigInt(request.fromSequence) + 1n;
	if (count < 1n || count > 200n)
		throw new TamperEvidentAuditError(
			400,
			'AUDIT_RANGE_INVALID',
			'Audit packet must cover a contiguous range of 1–200 entries.',
		);
	const prefix = BigInt(request.fromSequence) - 1n;
	const prior =
		prefix === 0n
			? null
			: (
					await db.query<{ entry_hash: string }>(
						`SELECT entry_hash FROM ${entries(db)} WHERE tenant_id=$1 AND sequence=$2`,
						[p.tenantId, prefix.toString()],
					)
				).rows[0];
	if (prefix !== 0n && !prior)
		throw new TamperEvidentAuditError(
			409,
			'AUDIT_ANCHOR_MISSING',
			'Prior audit anchor is missing.',
		);
	const rows = (
		await db.query<EntryRow>(
			`SELECT entry_json,event_digest,entry_hash FROM ${entries(db)} WHERE tenant_id=$1 AND sequence BETWEEN $2 AND $3 ORDER BY sequence`,
			[p.tenantId, request.fromSequence, request.toSequence],
		)
	).rows;
	if (
		BigInt(rows.length) !== count ||
		rows.some(
			(r) => r.entry_hash !== r.entry_json.entryHash || r.event_digest !== r.entry_json.eventDigest,
		)
	)
		throw new TamperEvidentAuditError(
			409,
			'AUDIT_RANGE_INVALID',
			'Verified range missing or altered.',
		);
	return {
		anchorHash: prior?.entry_hash ?? GENESIS_AUDIT_HASH,
		entries: rows.map((r) => r.entry_json),
	};
}
async function assertStoredRange(db: SqlQueryExecutor, p: Principal, packet: SignedAuditPacket) {
	const range = await readRange(db, p, requestOf(packet.manifest));
	if (
		range.anchorHash !== packet.manifest.anchorHash ||
		canonicalNrj8nJson(range.entries) !== canonicalNrj8nJson(packet.entries)
	)
		throw new TamperEvidentAuditError(
			409,
			'AUDIT_TAMPER_DETECTED',
			'Stored source range differs from signed packet.',
		);
}
async function verifyPacketSources(
	p: Principal,
	packet: SignedAuditPacket,
	authority: AuditAuthority,
) {
	const signer = await authority.resolvePacketSigner(p, packet.keyId);
	if (!signer) throw denied();
	const proof = verifyAuditPacket(packet, signer);
	const cached = new Map<string, KeyObject>();
	for (const entry of packet.entries) {
		const event = entry.signed.event,
			identity = event.source + ':' + entry.signed.keyId;
		let key = cached.get(identity);
		if (!key) {
			const resolved = await authority.resolveSourceSigner(p, event.source, entry.signed.keyId);
			if (!resolved) throw denied();
			key = resolved;
			cached.set(identity, key);
		}
		verifySourceAudit(
			entry.signed,
			key,
			{ tenantId: p.tenantId, source: event.source, eventId: event.eventId },
			event.occurredAtMs,
		);
	}
	return proof;
}
function verifyReceipt(expected: AuditExportRequest, raw: unknown) {
	const receipt = Receipt.parse(raw);
	if (
		receipt.tenantId !== expected.tenantId ||
		receipt.packetId !== expected.packetId ||
		receipt.packetDigest !== expected.packetDigest ||
		receipt.merkleRoot !== expected.merkleRoot ||
		receipt.exportTarget !== expected.exportTarget ||
		receipt.eventKey !== expected.eventKey ||
		receipt.retainUntilMs < expected.retainUntilMs
	)
		throw new Error('WORM retention or audit export receipt mismatch.');
	if (expected.exportTarget === 'r01_signed_pdf') {
		if (receipt.format !== 'signed_pdf' || !receipt.pdfDigest || receipt.schemaVersion !== null)
			throw new Error('Signed PDF evidence missing.');
	} else if (receipt.format !== 'ocsf_json' || !receipt.schemaVersion || receipt.pdfDigest !== null)
		throw new Error('Validated OCSF evidence missing.');
	return receipt;
}
export class TamperEvidentAuditService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: AuditAuthority,
		private readonly exporter: AuditExporter | null,
	) {}
	async append(p: Principal, raw: unknown) {
		scope(p);
		const request = AuditEntryInputSchema.parse(raw);
		if (!(await this.authority.authorize(p, 'append', request))) throw denied();
		const signed = await this.authority.readSource(p, request.source, request.eventId);
		if (!signed)
			throw new TamperEvidentAuditError(
				503,
				'AUDIT_SOURCE_UNAVAILABLE',
				'Verified audit source event unavailable.',
			);
		const signer = await this.authority.resolveSourceSigner(p, request.source, signed.keyId);
		if (!signer) throw denied();
		const verified = verifySourceAudit(
			signed,
			signer,
			{ ...request, tenantId: p.tenantId },
			Date.now(),
		);
		const idempotencyKey = hash({
			tenantId: p.tenantId,
			source: request.source,
			eventId: request.eventId,
		});
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f70.append',
				idempotencyKey,
				request: { eventDigest: verified.eventDigest },
			},
			async (db) => await appendEntry(db, p, verified),
		);
	}
	async create(p: Principal, key: string, raw: unknown) {
		scope(p);
		const request = CreateTamperEvidentAuditSchema.parse(raw);
		if (!(await this.authority.authorize(p, 'seal', { request }))) throw denied();
		const packetId = hash({ tenantId: p.tenantId, ...request });
		const existing = await findPacket(this.db, p.tenantId, packetId);
		if (existing)
			return await this.coordinator.execute(
				{ ...p, operation: 'f70.seal', idempotencyKey: key, request: { packetId, ...request } },
				async (db) => {
					const row = await findPacket(db, p.tenantId, packetId);
					if (!row || hash(requestOf(row.packet_json.manifest)) !== hash(request))
						throw new TamperEvidentAuditError(
							409,
							'AUDIT_PACKET_CONFLICT',
							'Audit packet identity mismatch.',
						);
					return {
						id: packetId,
						status: row.status,
						packetDigest: row.packet_digest,
						eventDeduplicated: true,
					};
				},
			);
		const range = await readRange(this.db, p, request),
			manifest = buildAuditManifest(
				{
					tenantId: p.tenantId,
					packetId,
					fromSequence: request.fromSequence,
					anchorHash: range.anchorHash,
					sealedAtMs: Date.now(),
					retentionYears: request.retentionYears,
					exportTarget: request.exportTarget,
				},
				range.entries,
			);
		const signature = await this.authority.signPacket(p, manifest, packetSigningBytes(manifest));
		const packet: SignedAuditPacket = {
			manifest,
			entries: range.entries,
			keyId: signature.keyId,
			signatureHex: signature.signatureHex,
		};
		const proof = await verifyPacketSources(p, packet, this.authority);
		return await this.coordinator.execute(
			{ ...p, operation: 'f70.seal', idempotencyKey: key, request: { packetId, ...request } },
			async (db) => {
				const added = await db.query(
					`INSERT INTO ${packets(db)}(id,tenant_id,packet_json,packet_digest,status,retain_until_ms) VALUES($1,$2,$3::jsonb,$4,'sealed',$5)
				ON CONFLICT(id) DO NOTHING RETURNING id`,
					[
						packetId,
						p.tenantId,
						canonicalNrj8nJson(packet),
						proof.packetDigest,
						manifest.retainUntilMs,
					],
				);
				const row = await findPacket(db, p.tenantId, packetId, true);
				if (!row || hash(requestOf(row.packet_json.manifest)) !== hash(request))
					throw new TamperEvidentAuditError(
						409,
						'AUDIT_PACKET_CONFLICT',
						'Audit packet identity mismatch.',
					);
				if (added.rowCount === 1)
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: 'audit-packet:' + packetId,
						topic: TOPIC,
						payload: { packetId },
					});
				return {
					id: packetId,
					status: row.status,
					packetDigest: row.packet_digest,
					eventDeduplicated: added.rowCount === 0,
				};
			},
		);
	}
	async getById(p: Principal, id: string) {
		scope(p);
		const row = await findPacket(this.db, p.tenantId, Hex.parse(id));
		if (
			!row ||
			!(await this.authority.authorize(p, 'verify', {
				request: requestOf(row.packet_json.manifest),
			}))
		)
			return null;
		await assertStoredRange(this.db, p, row.packet_json);
		const proof = await verifyPacketSources(p, row.packet_json, this.authority);
		if (proof.packetDigest !== row.packet_digest)
			throw new TamperEvidentAuditError(
				409,
				'AUDIT_TAMPER_DETECTED',
				'Stored audit digest tampered.',
			);
		const m = row.packet_json.manifest;
		const receipt =
			row.status === 'exported'
				? verifyReceipt(
						{
							tenantId: p.tenantId,
							packetId: row.id,
							packetDigest: row.packet_digest,
							merkleRoot: proof.merkleRoot,
							retainUntilMs: m.retainUntilMs,
							exportTarget: m.exportTarget,
							eventKey: 'audit-packet:' + row.id,
						},
						row.receipt_json,
					)
				: null;
		return {
			id: row.id,
			status: row.status,
			packet: row.packet_json,
			packetDigest: row.packet_digest,
			receipt,
			chainVerified: true,
			wormReceiptVerifiedAtExport: receipt !== null,
		};
	}
	async update(p: Principal, id: string, raw: unknown) {
		UpdateTamperEvidentAuditSchema.parse(raw);
		return await this.getById(p, id);
	}
	async dispatch(p: Principal) {
		scope(p);
		if (!this.exporter) return { status: 'sealed' };
		const outbox = new PostgresNrj8nOutbox(this.db),
			claim = (await outbox.claim(p.tenantId, 1, 60, TOPIC))[0];
		if (!claim) return { status: 'empty' };
		const { packetId } = z.object({ packetId: Hex }).strict().parse(claim.payload),
			row = await findPacket(this.db, p.tenantId, packetId);
		if (
			!row ||
			row.status !== 'sealed' ||
			!(await this.authority.authorize(p, 'export', {
				request: requestOf(row.packet_json.manifest),
			}))
		) {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw denied();
		}
		const proof = await verifyPacketSources(p, row.packet_json, this.authority);
		if (proof.packetDigest !== row.packet_digest)
			throw new TamperEvidentAuditError(
				409,
				'AUDIT_TAMPER_DETECTED',
				'Stored audit digest tampered.',
			);
		const m = row.packet_json.manifest,
			expected = {
				tenantId: p.tenantId,
				packetId,
				packetDigest: proof.packetDigest,
				merkleRoot: proof.merkleRoot,
				retainUntilMs: m.retainUntilMs,
				exportTarget: m.exportTarget,
				eventKey: claim.eventKey,
			};
		let receipt: ExportReceipt;
		try {
			const prior = await this.exporter.lookup(p, expected);
			receipt = verifyReceipt(
				expected,
				prior ?? (await this.exporter.export(p, expected, row.packet_json)),
			);
		} catch {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			return { status: 'sealed_retry' };
		}
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f70.export-receipt',
				idempotencyKey: hash({ id: claim.id, leaseId: claim.leaseId }),
				request: { packetId, receiptDigest: hash(receipt) },
			},
			async (db) => {
				const current = await findPacket(db, p.tenantId, packetId, true);
				if (!current || current.status !== 'sealed')
					throw new TamperEvidentAuditError(409, 'AUDIT_EXPORT_CHANGED', 'Packet status changed.');
				if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
					throw new TamperEvidentAuditError(
						409,
						'AUDIT_EXPORT_LEASE_LOST',
						'Audit export lease expired.',
					);
				await db.query(
					`UPDATE ${packets(db)} SET status='exported',receipt_json=$3::jsonb,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, packetId, canonicalNrj8nJson(receipt)],
				);
				return { id: packetId, status: 'exported', receiptId: receipt.receiptId };
			},
		);
	}
	async delete(_p: Principal, _id: string): Promise<boolean> {
		throw new TamperEvidentAuditError(
			409,
			'AUDIT_HISTORY_IMMUTABLE',
			'Audit chain and packets cannot be deleted.',
		);
	}
}
export {
	GENESIS_AUDIT_HASH,
	auditSigningBytes,
	chainAuditEntry,
	verifyAuditChain,
	auditMerkleRoot,
	auditRetentionUntil,
	buildAuditManifest,
	packetSigningBytes,
	verifyAuditPacket,
	verifySourceAudit,
} from './r03-f70-audit-chain';
export type {
	AuditEvent,
	SignedAuditEvent,
	ChainedAuditEntry,
	SignedAuditPacket,
	AuditPacketManifest,
} from './r03-f70-audit-chain';
