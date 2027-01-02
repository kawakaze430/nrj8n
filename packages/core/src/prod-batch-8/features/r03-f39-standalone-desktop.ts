import { z } from 'zod';

import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch8FeatureRepository } from '../db/batch8-postgres-repository';
import {
	DESKTOP_SYNC_PROTOCOL,
	DESKTOP_DELTA_LIMIT,
	type DesktopDelta,
	type DesktopReceipt,
	parseDesktopBatch,
	parseDesktopDelta,
	parseDesktopReceipt,
	validDesktopId,
} from './r03-f39-desktop-protocol';

export const STANDALONE_DESKTOP_EVENT_TYPE = 'com.kestrel.r03.standalone_desktop_application.v1';
export const DESKTOP_SHELL_CONTRACT = 'contracts.desktop.shell.v1';
export const DESKTOP_IPC_NAMESPACE =
	'invoke://local/standalone_desktop_app_n8n_local_automation_stud';

export class StandaloneDesktopError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'StandaloneDesktopError';
	}
}

export const CreateDesktopSyncSchema = z
	.object({
		deviceId: z.string().refine(validDesktopId),
		osTarget: z.enum(['windows-11', 'macos-14', 'ubuntu-24.04']),
		protocolVersion: z.literal(DESKTOP_SYNC_PROTOCOL),
	})
	.strict();
export const UpdateDesktopSyncSchema = z
	.object({
		protocolVersion: z.literal(DESKTOP_SYNC_PROTOCOL),
		deltas: z.array(z.unknown()).min(1).max(DESKTOP_DELTA_LIMIT),
	})
	.strict();
export type CreateDesktopSyncInput = z.infer<typeof CreateDesktopSyncSchema>;
export type UpdateDesktopSyncInput = z.infer<typeof UpdateDesktopSyncSchema>;
export interface DesktopPrincipal {
	tenantId: string;
	actorId: string;
}

export interface DesktopSyncPayload {
	deviceId: string;
	createdBy: string;
	osTarget: CreateDesktopSyncInput['osTarget'];
	protocolVersion: typeof DESKTOP_SYNC_PROTOCOL;
	requestDigest: string;
	lastSeq: number;
	acceptedCount: number;
	conflictCount: number;
	desktopShellContract: typeof DESKTOP_SHELL_CONTRACT;
	ipcNamespace: typeof DESKTOP_IPC_NAMESPACE;
	syncStatus: 'registered' | 'accepted-to-sync-store' | 'conflicts-recorded';
	stateSha256: string;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

/** A trusted host must resolve current project/device/document ACLs, not caller
 * identity headers, claimed keychain status, or client performance metrics. */
export type DesktopSyncAuthorizer = (
	principal: DesktopPrincipal,
	deviceId: string,
	action: 'register' | 'sync',
	documentId?: string,
) => Promise<boolean>;

type DeviceRow = FeatureStateRow<DesktopSyncPayload>;
interface DesktopDocRow extends Record<string, unknown> {
	revision: number | string;
	last_op_id?: string | null;
	delta_json?: unknown;
}
interface ReceiptRow extends Record<string, unknown> {
	device_id: string;
	seq: number | string;
	op_id: string;
	document_id: string;
	delta_digest: string;
	status: 'accepted' | 'conflict';
	server_revision: number | string;
}

function repoFor(db: SqlQueryExecutor) {
	return new PostgresBatch8FeatureRepository<DesktopSyncPayload>(
		db,
		'nrj8n_desktop_sync_state_f39',
	);
}
function validPrincipal(principal: DesktopPrincipal) {
	for (const value of [principal.tenantId, principal.actorId]) {
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			value.includes('\0') ||
			Buffer.byteLength(value, 'utf8') > 255
		)
			throw new StandaloneDesktopError(400, 'INVALID_PRINCIPAL', 'Invalid desktop scope.');
	}
}
function devicePayload(
	tenantId: string,
	data: Omit<DesktopSyncPayload, 'cloudEvent' | 'stateSha256'>,
): DesktopSyncPayload {
	const stateSha256 = sha256Canonical({ tenantId, ...data });
	return {
		...data,
		stateSha256,
		cloudEvent: buildCloudEventEnvelope({
			type: STANDALONE_DESKTOP_EVENT_TYPE,
			source: '/nrj8n/desktop/sync-store',
			subject: data.deviceId,
			tenantId,
			data: {
				deviceId: data.deviceId,
				lastSeq: data.lastSeq,
				acceptedCount: data.acceptedCount,
				conflictCount: data.conflictCount,
				syncStatus: data.syncStatus,
				protocolVersion: data.protocolVersion,
				desktopShellContract: data.desktopShellContract,
				ipcNamespace: data.ipcNamespace,
			},
		}),
	};
}

export class StandaloneDesktopService {
	constructor(
		private readonly repo: PostgresBatch8FeatureRepository<DesktopSyncPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}
	/** Register real metadata. No client keychain/SLA assertions; an empty
	 * cursor is not evidence that a native app or workflow is reconciled. */
	async create(principal: DesktopPrincipal, raw: CreateDesktopSyncInput) {
		validPrincipal(principal);
		const input = CreateDesktopSyncSchema.parse(raw);
		const requestDigest = sha256Canonical({ actorId: principal.actorId, ...input });
		const replay = (record: DeviceRow) => {
			if (
				record.payload.createdBy !== principal.actorId ||
				record.payload.requestDigest !== requestDigest
			)
				throw new StandaloneDesktopError(
					409,
					'DESKTOP_DEVICE_CONFLICT',
					'Device registration identity changed.',
				);
			return { record, deduplicated: true };
		};
		const prior = await this.repo.findByIdempotencyKey(principal.tenantId, input.deviceId);
		if (prior) return replay(prior);
		const payload = devicePayload(principal.tenantId, {
			...input,
			createdBy: principal.actorId,
			requestDigest,
			lastSeq: 0,
			acceptedCount: 0,
			conflictCount: 0,
			desktopShellContract: DESKTOP_SHELL_CONTRACT,
			ipcNamespace: DESKTOP_IPC_NAMESPACE,
			syncStatus: 'registered',
		});
		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey: input.deviceId,
			payload,
			createdBy: principal.actorId,
		});
		if (deduplicated) return replay(row);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F39',
			entityId: row.id,
			action: 'register_device',
			latencyMs: 0,
		});
		return { record: row, deduplicated: false };
	}
	async list(tenantId: string, limit = 50, offset = 0) {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}
	async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}
	async delete(
		principal: DesktopPrincipal,
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const row = await this.repo.findById(principal.tenantId, id);
		if (!row || row.payload.createdBy !== principal.actorId)
			return { deleted: false, latencyMs: 0 };
		throw new StandaloneDesktopError(
			409,
			'DESKTOP_HISTORY_IMMUTABLE',
			'Device receipt history cannot be deleted.',
		);
	}
}

export async function registerDesktopDeviceTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: DesktopPrincipal,
	key: string,
	raw: CreateDesktopSyncInput,
	authorize: DesktopSyncAuthorizer,
) {
	validPrincipal(principal);
	const input = CreateDesktopSyncSchema.parse(raw);
	if (!(await authorize(principal, input.deviceId, 'register')))
		throw new StandaloneDesktopError(
			403,
			'DESKTOP_DEVICE_FORBIDDEN',
			'Device registration denied.',
		);
	return await coordinator.execute(
		{ ...principal, operation: 'nrj8n.desktop.register', idempotencyKey: key, request: input },
		async (db) => {
			if (!(await authorize(principal, input.deviceId, 'register')))
				throw new StandaloneDesktopError(
					403,
					'DESKTOP_DEVICE_FORBIDDEN',
					'Device registration denied.',
				);
			const result = await new StandaloneDesktopService(
				repoFor(db),
				new PostgresUsageLedgerRepository(db),
			).create(principal, input);
			return {
				deviceRowId: result.record.id,
				deviceId: result.record.payload.deviceId,
				lastSeq: result.record.payload.lastSeq,
				protocolVersion: DESKTOP_SYNC_PROTOCOL,
				syncStatus: result.record.payload.syncStatus,
			};
		},
	);
}

async function authorizeBatch(
	principal: DesktopPrincipal,
	row: DeviceRow,
	deltas: readonly DesktopDelta[],
	authorize: DesktopSyncAuthorizer,
) {
	if (
		row.tenantId !== principal.tenantId ||
		row.payload.createdBy !== principal.actorId ||
		!(await authorize(principal, row.payload.deviceId, 'sync'))
	) {
		throw new StandaloneDesktopError(404, 'DESKTOP_DEVICE_NOT_FOUND', 'Device not found.');
	}
	for (const documentId of new Set(deltas.map((delta) => delta.documentId))) {
		if (!(await authorize(principal, row.payload.deviceId, 'sync', documentId)))
			throw new StandaloneDesktopError(
				403,
				'DESKTOP_DOCUMENT_FORBIDDEN',
				'Document synchronization denied.',
			);
	}
}

function mapReceipt(row: ReceiptRow, delta: DesktopDelta) {
	return parseDesktopReceipt(
		{
			deviceId: row.device_id,
			seq: Number(row.seq),
			opId: row.op_id,
			documentId: row.document_id,
			digest: row.delta_digest,
			status: row.status,
			serverRevision: Number(row.server_revision),
		},
		delta,
	);
}

/** One row per immutable local operation. Distinct devices contend on the actual
 * encrypted document revision, not on a client-supplied boolean. Conflict receipts
 * preserve the losing ciphertext; only a later explicit rebase can change it. */
export async function applyDesktopDeltasTransaction(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	principal: DesktopPrincipal,
	id: string,
	key: string,
	raw: UpdateDesktopSyncInput,
	authorize: DesktopSyncAuthorizer,
) {
	validPrincipal(principal);
	const input = UpdateDesktopSyncSchema.parse(raw);
	const prior = await repoFor(db).findById(principal.tenantId, id);
	if (!prior || prior.payload.createdBy !== principal.actorId)
		throw new StandaloneDesktopError(404, 'DESKTOP_DEVICE_NOT_FOUND', 'Device not found.');
	const deltas = parseDesktopBatch(prior.payload.deviceId, input.deltas);
	await authorizeBatch(principal, prior, deltas, authorize);
	// Do not duplicate even encrypted workflow bodies into idempotency results.
	const batchDigest = sha256Canonical(deltas.map((delta) => delta.digest));
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.desktop.sync',
			idempotencyKey: key,
			request: { deviceRowId: id, protocolVersion: input.protocolVersion, batchDigest },
		},
		async (transaction) => {
			const table = qualifyNrj8nTable(transaction, 'nrj8n_desktop_sync_state_f39');
			const locked = await transaction.query(
				`SELECT id FROM ${table} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
				[principal.tenantId, id],
			);
			const repo = repoFor(transaction),
				row = await repo.findById(principal.tenantId, id);
			if (locked.rowCount !== 1 || !row)
				throw new StandaloneDesktopError(404, 'DESKTOP_DEVICE_NOT_FOUND', 'Device not found.');
			await authorizeBatch(principal, row, deltas, authorize);
			const docs = qualifyNrj8nTable(transaction, 'nrj8n_desktop_docs_f39');
			const receipts = qualifyNrj8nTable(transaction, 'nrj8n_desktop_receipts_f39');
			let cursor = row.payload.lastSeq,
				accepted = row.payload.acceptedCount,
				conflicted = row.payload.conflictCount;
			const result: DesktopReceipt[] = [];
			// Acquire all document locks in stable order so concurrent devices with
			// different local editing order cannot deadlock each other.
			const touched = [
				...new Set(deltas.filter((delta) => delta.seq > cursor).map((delta) => delta.documentId)),
			].sort();
			for (const documentId of touched) {
				await transaction.query(
					`INSERT INTO ${docs}(tenant_id,document_id,revision,tombstone) VALUES($1,$2,0,TRUE)
				ON CONFLICT(tenant_id,document_id) DO NOTHING`,
					[principal.tenantId, documentId],
				);
				await transaction.query(
					`SELECT document_id FROM ${docs} WHERE tenant_id=$1 AND document_id=$2 FOR UPDATE`,
					[principal.tenantId, documentId],
				);
			}
			for (const delta of deltas) {
				if (delta.seq <= cursor) {
					const stored = await transaction.query<ReceiptRow>(
						`SELECT device_id,seq,op_id,document_id,delta_digest,status,server_revision FROM ${receipts}
					WHERE tenant_id=$1 AND device_row_id=$2 AND seq=$3`,
						[principal.tenantId, id, delta.seq],
					);
					if (!stored.rows[0])
						throw new StandaloneDesktopError(
							409,
							'DESKTOP_RECEIPT_MISSING',
							'Stored device cursor is inconsistent.',
						);
					try {
						result.push(mapReceipt(stored.rows[0], delta));
					} catch {
						throw new StandaloneDesktopError(
							409,
							'DESKTOP_DELTA_CONFLICT',
							'Processed delta is different from durable receipt.',
						);
					}
					continue;
				}
				if (delta.seq !== cursor + 1)
					throw new StandaloneDesktopError(
						409,
						'DESKTOP_SEQUENCE_GAP',
						'Desktop sequence gap; resend missing operations.',
					);
				const duplicate = await transaction.query(
					`SELECT op_id FROM ${receipts} WHERE tenant_id=$1 AND op_id=$2`,
					[principal.tenantId, delta.opId],
				);
				if (duplicate.rowCount !== 0)
					throw new StandaloneDesktopError(
						409,
						'DESKTOP_OPERATION_ID_CONFLICT',
						'Operation identity has already been used.',
					);
				const current = await transaction.query<DesktopDocRow>(
					`SELECT revision FROM ${docs} WHERE tenant_id=$1 AND document_id=$2 FOR UPDATE`,
					[principal.tenantId, delta.documentId],
				);
				const revision = Number(current.rows[0]?.revision);
				if (!Number.isSafeInteger(revision) || revision < 0)
					throw new Error('Invalid desktop document revision.');
				const status = revision === delta.baseRevision ? 'accepted' : 'conflict';
				const nextRevision = status === 'accepted' ? revision + 1 : revision;
				if (status === 'accepted') {
					const updated = await transaction.query(
						`UPDATE ${docs} SET revision=$1,encrypted_body=$2::jsonb,tombstone=$3,last_op_id=$4,last_device_id=$5,updated_at=clock_timestamp()
					WHERE tenant_id=$6 AND document_id=$7 AND revision=$8 RETURNING document_id`,
						[
							nextRevision,
							delta.body === null ? null : JSON.stringify(delta.body),
							delta.kind === 'delete',
							delta.opId,
							delta.deviceId,
							principal.tenantId,
							delta.documentId,
							revision,
						],
					);
					if (updated.rowCount !== 1)
						throw new StandaloneDesktopError(
							409,
							'DESKTOP_DOCUMENT_CHANGED',
							'Concurrent desktop document change.',
						);
					accepted += 1;
				} else {
					conflicted += 1;
				}
				const receipt: DesktopReceipt = {
					deviceId: delta.deviceId,
					seq: delta.seq,
					opId: delta.opId,
					documentId: delta.documentId,
					digest: delta.digest,
					status,
					serverRevision: nextRevision,
				};
				await transaction.query(
					`INSERT INTO ${receipts}
				(tenant_id,device_row_id,device_id,seq,op_id,document_id,delta_digest,status,server_revision,delta_json)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)`,
					[
						principal.tenantId,
						id,
						delta.deviceId,
						delta.seq,
						delta.opId,
						delta.documentId,
						delta.digest,
						status,
						nextRevision,
						JSON.stringify(delta),
					],
				);
				result.push(receipt);
				cursor = delta.seq;
			}
			if (cursor > row.payload.lastSeq) {
				const payload = devicePayload(row.tenantId, {
					deviceId: row.payload.deviceId,
					createdBy: row.payload.createdBy,
					osTarget: row.payload.osTarget,
					protocolVersion: row.payload.protocolVersion,
					requestDigest: row.payload.requestDigest,
					desktopShellContract: DESKTOP_SHELL_CONTRACT,
					ipcNamespace: DESKTOP_IPC_NAMESPACE,
					lastSeq: cursor,
					acceptedCount: accepted,
					conflictCount: conflicted,
					syncStatus: conflicted > 0 ? 'conflicts-recorded' : 'accepted-to-sync-store',
				});
				const updated = await repo.updateWithOptimisticLock({
					tenantId: row.tenantId,
					id,
					expectedVersion: row.version,
					payload,
				});
				if (!updated)
					throw new StandaloneDesktopError(409, 'DESKTOP_DEVICE_CHANGED', 'Device cursor changed.');
				await new PostgresUsageLedgerRepository(transaction).append({
					tenantId: row.tenantId,
					actorId: principal.actorId,
					featureId: 'R03-F39',
					entityId: id,
					action: 'sync_delta_batch',
					latencyMs: 0,
				});
				await new PostgresNrj8nOutbox(transaction).enqueue({
					tenantId: row.tenantId,
					eventKey: `desktop:${id}:seq:${cursor}`,
					topic: 'nrj8n.desktop.sync-store.updated',
					payload: {
						deviceRowId: id,
						lastSeq: cursor,
						acceptedCount: accepted,
						conflictCount: conflicted,
					},
				});
			}
			return {
				deviceId: row.payload.deviceId,
				lastSeq: cursor,
				receipts: result.map((receipt) => ({ ...receipt })),
			};
		},
	);
}

/** Read the actual last accepted encrypted operation, not a caller-supplied
 * cursor. Cross-device decryption requires a shared R08 profile key. */
export async function readDesktopDocumentSnapshot(
	db: SqlQueryExecutor,
	principal: DesktopPrincipal,
	deviceRowId: string,
	documentId: string,
	authorize: DesktopSyncAuthorizer,
) {
	validPrincipal(principal);
	if (!validDesktopId(documentId))
		throw new StandaloneDesktopError(400, 'INVALID_DOCUMENT_ID', 'Invalid document id.');
	const device = await repoFor(db).findById(principal.tenantId, deviceRowId);
	if (
		!device ||
		device.payload.createdBy !== principal.actorId ||
		!(await authorize(principal, device.payload.deviceId, 'sync', documentId))
	) {
		throw new StandaloneDesktopError(
			404,
			'DESKTOP_DOCUMENT_NOT_FOUND',
			'Desktop document not found.',
		);
	}
	const docs = qualifyNrj8nTable(db, 'nrj8n_desktop_docs_f39');
	const receipts = qualifyNrj8nTable(db, 'nrj8n_desktop_receipts_f39');
	const found = await db.query<DesktopDocRow>(
		`SELECT doc.revision,doc.last_op_id,receipt.delta_json FROM ${docs} doc
		JOIN ${receipts} receipt ON receipt.tenant_id=doc.tenant_id AND receipt.op_id=doc.last_op_id AND receipt.status='accepted'
		WHERE doc.tenant_id=$1 AND doc.document_id=$2 AND doc.revision>0`,
		[principal.tenantId, documentId],
	);
	const row = found.rows[0];
	if (!row) return null;
	const delta = parseDesktopDelta(
		typeof row.delta_json === 'string' ? JSON.parse(row.delta_json) : row.delta_json,
	);
	const revision = Number(row.revision);
	if (
		delta.documentId !== documentId ||
		delta.opId !== row.last_op_id ||
		delta.baseRevision + 1 !== revision
	)
		throw new Error('Stored desktop document snapshot integrity mismatch.');
	return { documentId, revision, delta };
}
