import { createHash, randomUUID } from 'node:crypto';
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
	applyDlpRanges,
	deterministicSpans,
	mergeDlpSpans,
	unsafeEncoding,
	sealDlpValue,
	openDlpValue,
	dlpRequestDigest,
	type DlpKey,
	type DlpBinding,
	type DlpSealedValue,
	type EntitySpan,
	type EntityType,
} from './r03-f56-dlp-scanner';

export const DLP_REDACTION_EVENT_TYPE =
	'com.kestrel.r03.pii_secret_dlp_redaction_tokenization_pipe.v1';
const destination = z.enum(['r38_llm', 'saas_webhook', 'r39_health', 'r20_fintech', 'r04_hr']);
const workflow = z
	.string()
	.min(1)
	.max(128)
	.regex(/^[a-zA-Z0-9_.:-]+$/);
export const CreateDlpRedactionSchema = z
	.object({
		workflowId: workflow,
		destinationType: destination,
		rawPayloadText: z.string().min(1).max(65_536),
	})
	.strict();
export const UpdateDlpRedactionSchema = z
	.object({
		version: z.number().int().min(1).max(2_147_483_646),
		auditStatus: z.enum(['reviewed', 'archived']),
	})
	.strict();
export type CreateDlpRedactionInput = z.infer<typeof CreateDlpRedactionSchema>;
export type UpdateDlpRedactionInput = z.infer<typeof UpdateDlpRedactionSchema>;
type Destination = z.infer<typeof destination>;
type Principal = { tenantId: string; actorId: string };
type Action = 'scan' | 'read_metadata' | 'egress' | 'detokenize' | 'review' | 'purge';
export interface DlpPolicy {
	mode: 'redact' | 'tokenize' | 'block';
	ttlSeconds: number;
	maxPayloadBytes: number;
	detectorProfileDigest: string;
	allowDetokenize: boolean;
}
export type DlpAuthorizer = (
	p: Principal,
	workflowId: string,
	destinationType: Destination,
	action: Action,
) => Promise<boolean>;
export type DlpPolicyProvider = (
	p: Principal,
	workflowId: string,
	destinationType: Destination,
) => Promise<DlpPolicy | null>;
export interface DlpKeyProvider {
	activeKey(tenantId: string): Promise<DlpKey>;
	resolveKey(tenantId: string, keyId: string): Promise<DlpKey | null>;
}
export interface SemanticDlpReceipt {
	scanId: string;
	inputDigest: string;
	profileDigest: string;
	complete: true;
	spans: EntitySpan[];
}
/** Native host must bind a verified ON-PREMISES detector. Raw text must
 * never be passed to an external LLM/SaaS to decide whether it is safe. */
export type LocalSemanticDetector = (
	request: {
		tenantId: string;
		workflowId: string;
		destinationType: Destination;
		scanId: string;
		inputDigest: string;
		profileDigest: string;
		text: string;
	},
	signal: AbortSignal,
) => Promise<SemanticDlpReceipt>;
type RunStatus = 'ready' | 'blocked' | 'archived';
type RunReason =
	| 'redacted'
	| 'tokenized'
	| 'no_findings'
	| 'sensitive_blocked'
	| 'unsupported_encoding'
	| 'detector_unavailable'
	| 'detector_invalid'
	| 'vault_key_unavailable'
	| 'payload_limit';
export interface DlpRedactionPayload {
	workflowId: string;
	destinationType: Destination;
	mode: DlpPolicy['mode'];
	policyDigest: string;
	detectorProfileDigest: string;
	reason: RunReason;
	redactedEntityCount: number;
	entityTypes: EntityType[];
	observedScannerMs: number;
	expiresAtMs: number;
	auditStatus: 'logged' | 'reviewed' | 'archived';
}
interface RunRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: RunStatus;
	version: number;
	payload_json: DlpRedactionPayload;
}
interface ValueRow extends Record<string, unknown> {
	item_id: string;
	kind: 'output' | 'token';
	entity_types: EntityType[];
	envelope_json: DlpSealedValue;
	expires_at_ms: string | number;
}
interface PreparedValue {
	itemId: string;
	kind: 'output' | 'token';
	types: EntityType[];
	envelope: DlpSealedValue;
}
export class DlpRedactionError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'DlpRedactionError';
	}
}
const runs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_dlp_redaction_pipes_f56');
const values = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_dlp_values_f56');
const checksum = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
function normalizePolicy(p: DlpPolicy) {
	if (
		!['redact', 'tokenize', 'block'].includes(p.mode) ||
		!Number.isSafeInteger(p.ttlSeconds) ||
		p.ttlSeconds < 60 ||
		p.ttlSeconds > 86400 ||
		!Number.isSafeInteger(p.maxPayloadBytes) ||
		p.maxPayloadBytes < 1 ||
		p.maxPayloadBytes > 65_536 ||
		!/^[a-f0-9]{64}$/.test(p.detectorProfileDigest) ||
		typeof p.allowDetokenize !== 'boolean'
	)
		throw new DlpRedactionError(503, 'DLP_POLICY_INVALID', 'DLP policy is unavailable or invalid.');
	return {
		mode: p.mode,
		ttlSeconds: p.ttlSeconds,
		maxPayloadBytes: p.maxPayloadBytes,
		detectorProfileDigest: p.detectorProfileDigest,
		allowDetokenize: p.allowDetokenize,
	};
}
function binding(
	p: Principal,
	id: string,
	w: string,
	d: Destination,
	itemId: string,
	types: EntityType[],
	expiresAtMs: number,
): DlpBinding {
	return {
		tenantId: p.tenantId,
		workflowId: w,
		destinationType: d,
		runId: id,
		itemId: itemId + ':' + types.join('+'),
		expiresAtMs,
	};
}
function metadata(row: RunRow) {
	return { id: row.id, status: row.status, version: row.version, ...row.payload_json };
}
async function find(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const result = await db.query<RunRow>(
		`SELECT id,tenant_id,status,version,payload_json FROM ${runs(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	return result.rows[0] ?? null;
}
async function audit(db: SqlQueryExecutor, p: Principal, id: string, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F56',
		entityId: id,
		action,
		latencyMs: 0,
	});
}
async function record(db: SqlQueryExecutor, p: Principal, row: RunRow, action: string) {
	await audit(db, p, row.id, action);
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f56:' + row.id + ':' + row.version,
		topic: DLP_REDACTION_EVENT_TYPE,
		payload: {
			runId: row.id,
			version: row.version,
			status: row.status,
			workflowId: row.payload_json.workflowId,
			destinationType: row.payload_json.destinationType,
			redactedEntityCount: row.payload_json.redactedEntityCount,
			entityTypes: row.payload_json.entityTypes,
			reason: row.payload_json.reason,
		},
	});
}

/** Fail-closed DLP policy with encrypted transient outputs and independently
 * scoped vault tokens. Never stores raw input/plaintext output or returns
 * plaintext in public metadata/idempotency records. Host must gate every
 * external dispatch on a currently authorized ready run. */
export class DlpRedactionService {
	private readonly requestKey: Buffer;
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: DlpAuthorizer,
		private readonly policyProvider: DlpPolicyProvider,
		private readonly keys: DlpKeyProvider,
		private readonly detectLocally: LocalSemanticDetector,
		requestKey: Buffer,
	) {
		if (!Buffer.isBuffer(requestKey) || requestKey.length !== 32)
			throw new Error('Separate persistent DLP request HMAC key required.');
		this.requestKey = Buffer.from(requestKey);
	}
	private async requireAccess(p: Principal, w: string, d: Destination, action: Action) {
		if (!p.tenantId || !p.actorId || !(await this.authorize(p, w, d, action)))
			throw new DlpRedactionError(403, 'DLP_ACCESS_DENIED', 'DLP access denied.');
	}
	private async currentPolicy(p: Principal, w: string, d: Destination) {
		const raw = await this.policyProvider(p, w, d);
		if (!raw)
			throw new DlpRedactionError(503, 'DLP_POLICY_UNAVAILABLE', 'DLP policy is unavailable.');
		return normalizePolicy(raw);
	}
	async create(p: Principal, idempotencyKey: string, raw: unknown) {
		const input = CreateDlpRedactionSchema.parse(raw),
			w = input.workflowId,
			d = input.destinationType,
			text = input.rawPayloadText;
		await this.requireAccess(p, w, d, 'scan');
		let policy: DlpPolicy;
		try {
			policy = await this.currentPolicy(p, w, d);
		} catch (error) {
			await audit(this.db, p, w, 'dlp_policy_unavailable');
			throw error;
		}
		const policyDigest = checksum(policy);
		const digest = dlpRequestDigest(text, p.tenantId, p.actorId, w, d, this.requestKey);
		const id = randomUUID(),
			expiresAtMs = Date.now() + policy.ttlSeconds * 1000,
			started = performance.now();
		let status: RunStatus = 'blocked',
			reason: RunReason = 'detector_unavailable',
			entityTypes: EntityType[] = [],
			count = 0,
			prepared: PreparedValue[] = [];
		if (Buffer.byteLength(text, 'utf8') > policy.maxPayloadBytes) reason = 'payload_limit';
		else if (unsafeEncoding(text)) reason = 'unsupported_encoding';
		else {
			let semantic: SemanticDlpReceipt | null = null,
				deterministic: EntitySpan[] = [];
			try {
				deterministic = deterministicSpans(text);
			} catch {
				reason = 'detector_invalid';
			}
			if (reason !== 'detector_invalid') {
				const scanId = randomUUID(),
					inputDigest = createHash('sha256').update(text, 'utf8').digest('hex'),
					controller = new AbortController();
				let timer: ReturnType<typeof setTimeout> | undefined;
				try {
					const timeout = new Promise<never>((_ok, reject) => {
						timer = setTimeout(() => {
							controller.abort();
							reject(new Error('DLP detector deadline'));
						}, 250);
					});
					const receipt = await Promise.race([
						this.detectLocally(
							{
								tenantId: p.tenantId,
								workflowId: w,
								destinationType: d,
								scanId,
								inputDigest,
								profileDigest: policy.detectorProfileDigest,
								text,
							},
							controller.signal,
						),
						timeout,
					]);
					if (
						!receipt ||
						!Object.is(receipt.complete, true) ||
						receipt.scanId !== scanId ||
						receipt.inputDigest !== inputDigest ||
						receipt.profileDigest !== policy.detectorProfileDigest ||
						!Array.isArray(receipt.spans)
					) {
						reason = 'detector_invalid';
					} else semantic = receipt;
				} catch {
					reason = 'detector_unavailable';
				} finally {
					if (timer !== undefined) clearTimeout(timer);
				}
			}
			try {
				const ranges = mergeDlpSpans(text, [...deterministic, ...(semantic?.spans ?? [])]);
				count = ranges.length;
				entityTypes = Array.from(new Set(ranges.flatMap((range) => range.types))).sort();
				if (semantic) {
					if (policy.mode === 'block' && count > 0) reason = 'sensitive_blocked';
					else {
						try {
							const key = await this.keys.activeKey(p.tenantId);
							if (key.key.equals(this.requestKey)) throw new Error('DLP keys must be separated.');
							const seal = (
								itemId: string,
								kind: PreparedValue['kind'],
								types: EntityType[],
								value: string,
							) => {
								const bytes = Buffer.from(value, 'utf8');
								try {
									prepared.push({
										itemId,
										kind,
										types,
										envelope: sealDlpValue(
											bytes,
											key,
											binding(p, id, w, d, itemId, types, expiresAtMs),
										),
									});
								} finally {
									bytes.fill(0);
								}
							};
							const result = applyDlpRanges(
								text,
								ranges,
								policy.mode === 'tokenize'
									? (range, value) => {
											const itemId = randomUUID();
											seal(itemId, 'token', range.types, value);
											return '[[NRJ8N_VAULT:' + itemId + ']]';
										}
									: null,
							);
							seal('output', 'output', [], result.sanitized);
							status = 'ready';
							reason =
								count === 0 ? 'no_findings' : policy.mode === 'tokenize' ? 'tokenized' : 'redacted';
						} catch {
							prepared = [];
							reason = 'vault_key_unavailable';
						}
					}
				}
			} catch {
				prepared = [];
				status = 'blocked';
				reason = 'detector_invalid';
			}
		}
		const payload: DlpRedactionPayload = {
			workflowId: w,
			destinationType: d,
			mode: policy.mode,
			policyDigest,
			detectorProfileDigest: policy.detectorProfileDigest,
			reason,
			redactedEntityCount: count,
			entityTypes,
			observedScannerMs: Math.max(0, Math.round((performance.now() - started) * 1000) / 1000),
			expiresAtMs,
			auditStatus: 'logged',
		};
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f56.scan',
				idempotencyKey,
				request: { workflowId: w, destinationType: d, policyDigest, requestDigest: digest },
			},
			async (db) => {
				const inserted = await db.query<RunRow>(
					`INSERT INTO ${runs(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum)
			 VALUES($1,$2,$3,$4,$5::jsonb,$6) RETURNING id,tenant_id,status,version,payload_json`,
					[
						id,
						p.tenantId,
						id,
						status,
						canonicalNrj8nJson(payload),
						checksum({ id, tenantId: p.tenantId, status, payload }),
					],
				);
				if (!inserted.rows[0]) throw new Error('DLP audit insert failed.');
				for (const item of prepared) {
					await db.query(
						`INSERT INTO ${values(db)}(tenant_id,run_id,item_id,kind,entity_types,envelope_json,expires_at_ms)
				 VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7)`,
						[
							p.tenantId,
							id,
							item.itemId,
							item.kind,
							canonicalNrj8nJson(item.types),
							canonicalNrj8nJson(item.envelope),
							expiresAtMs,
						],
					);
				}
				await record(db, p, inserted.rows[0], status === 'ready' ? 'dlp_ready' : 'dlp_blocked');
				return metadata(inserted.rows[0]);
			},
		);
	}
	async getById(p: Principal, id: string) {
		const row = await find(this.db, p, id);
		if (!row) return null;
		await this.requireAccess(
			p,
			row.payload_json.workflowId,
			row.payload_json.destinationType,
			'read_metadata',
		);
		return metadata(row);
	}
	private async readValue(
		p: Principal,
		id: string,
		itemId: string,
		w: string,
		d: Destination,
		kind: 'output' | 'token',
	) {
		const row = await find(this.db, p, id);
		if (
			!row ||
			row.status !== 'ready' ||
			row.payload_json.workflowId !== w ||
			row.payload_json.destinationType !== d ||
			row.payload_json.expiresAtMs <= Date.now()
		) {
			throw new DlpRedactionError(
				404,
				'DLP_VALUE_UNAVAILABLE',
				'DLP value expired, blocked or unavailable.',
			);
		}
		const action = kind === 'output' ? 'egress' : 'detokenize';
		await this.requireAccess(p, w, d, action);
		const policy = await this.currentPolicy(p, w, d);
		if (
			checksum(policy) !== row.payload_json.policyDigest ||
			(kind === 'token' && !policy.allowDetokenize)
		)
			throw new DlpRedactionError(
				409,
				'DLP_POLICY_CHANGED',
				'DLP policy changed or token access prohibited.',
			);
		const result = await this.db.query<ValueRow>(
			`SELECT item_id,kind,entity_types,envelope_json,expires_at_ms FROM ${values(this.db)}
		 WHERE tenant_id=$1 AND run_id=$2 AND item_id=$3 AND kind=$4 AND expires_at_ms>floor(extract(epoch FROM clock_timestamp())*1000)`,
			[p.tenantId, id, itemId, kind],
		);
		const item = result.rows[0];
		if (!item || Number(item.expires_at_ms) !== row.payload_json.expiresAtMs)
			throw new DlpRedactionError(
				404,
				'DLP_VALUE_UNAVAILABLE',
				'DLP value expired, blocked or unavailable.',
			);
		const key = await this.keys.resolveKey(p.tenantId, item.envelope_json.keyId);
		if (!key) throw new DlpRedactionError(503, 'DLP_KEY_UNAVAILABLE', 'DLP key unavailable.');
		await this.requireAccess(p, w, d, action);
		if (checksum(await this.currentPolicy(p, w, d)) !== row.payload_json.policyDigest)
			throw new DlpRedactionError(409, 'DLP_POLICY_CHANGED', 'DLP policy changed.');
		await audit(
			this.db,
			p,
			id,
			kind === 'output' ? 'dlp_egress_authorized' : 'dlp_token_access_authorized',
		);
		const latest = await find(this.db, p, id);
		if (
			!latest ||
			latest.status !== 'ready' ||
			latest.version !== row.version ||
			latest.payload_json.expiresAtMs <= Date.now()
		)
			throw new DlpRedactionError(409, 'DLP_VALUE_CHANGED', 'DLP run changed or expired.');
		try {
			return openDlpValue(
				item.envelope_json,
				key,
				binding(p, id, w, d, itemId, item.entity_types, Number(item.expires_at_ms)),
				Date.now(),
			);
		} catch {
			throw new DlpRedactionError(
				503,
				'DLP_AUTHENTICATION_FAILED',
				'DLP value could not be authenticated.',
			);
		}
	}
	/** Internal egress-only API. Never mount as public GET. Caller wipes the
	 * returned buffer and sends only to the exact approved destination. */
	async readSanitizedForEgress(p: Principal, id: string, w: string, d: Destination) {
		return await this.readValue(p, id, 'output', w, d, 'output');
	}
	/** Explicit authorized token resolution only, never automatic expansion of an LLM response. */
	async detokenize(p: Principal, id: string, tokenId: string, w: string, d: Destination) {
		const parsed = z.string().uuid().parse(tokenId);
		return await this.readValue(p, id, parsed, w, d, 'token');
	}
	async update(p: Principal, id: string, idempotencyKey: string, raw: unknown) {
		const input = UpdateDlpRedactionSchema.parse(raw),
			visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.requireAccess(
			p,
			visible.payload_json.workflowId,
			visible.payload_json.destinationType,
			'review',
		);
		return await this.coordinator.execute(
			{ ...p, operation: 'f56.review', idempotencyKey, request: { id, ...input } },
			async (db) => {
				const row = await find(db, p, id, true);
				if (!row || row.version !== input.version || row.status === 'archived')
					throw new DlpRedactionError(409, 'VERSION_CONFLICT', 'DLP record changed or archived.');
				const payload = { ...row.payload_json, auditStatus: input.auditStatus },
					status = input.auditStatus === 'archived' ? 'archived' : row.status;
				const result = await db.query<RunRow>(
					`UPDATE ${runs(db)} SET status=$3,payload_json=$4::jsonb,audit_checksum=$5,version=version+1,updated_at=clock_timestamp()
			 WHERE tenant_id=$1 AND id=$2 AND version=$6 RETURNING id,tenant_id,status,version,payload_json`,
					[
						p.tenantId,
						id,
						status,
						canonicalNrj8nJson(payload),
						checksum({ id, tenantId: p.tenantId, status, payload }),
						row.version,
					],
				);
				if (!result.rows[0])
					throw new DlpRedactionError(409, 'VERSION_CONFLICT', 'DLP record changed.');
				await record(db, p, result.rows[0], 'dlp_' + input.auditStatus);
				return metadata(result.rows[0]);
			},
		);
	}
	async remove(p: Principal, id: string, idempotencyKey: string, expectedVersion: number) {
		return await this.update(p, id, idempotencyKey, {
			version: expectedVersion,
			auditStatus: 'archived',
		});
	}
	async purgeExpired(p: Principal, w: string, d: Destination, idempotencyKey: string, limit = 100) {
		if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100)
			throw new DlpRedactionError(400, 'DLP_PURGE_LIMIT', 'DLP purge limit invalid.');
		await this.requireAccess(p, w, d, 'purge');
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f56.purge',
				idempotencyKey,
				request: { workflowId: w, destinationType: d, limit },
			},
			async (db) => {
				const deleted = await db.query(
					`WITH expired AS(SELECT v.run_id,v.item_id FROM ${values(db)} v JOIN ${runs(db)} r ON r.tenant_id=v.tenant_id AND r.id=v.run_id
			 WHERE v.tenant_id=$1 AND r.workflow_id=$2 AND r.destination_type=$3 AND v.expires_at_ms<=floor(extract(epoch FROM clock_timestamp())*1000)
			 ORDER BY v.expires_at_ms LIMIT $4 FOR UPDATE OF v SKIP LOCKED)
			 DELETE FROM ${values(db)} v USING expired e WHERE v.tenant_id=$1 AND v.run_id=e.run_id AND v.item_id=e.item_id RETURNING v.item_id`,
					[p.tenantId, w, d, limit],
				);
				await audit(db, p, w, 'dlp_expired_values_purged');
				return { deleted: deleted.rowCount };
			},
		);
	}
}
export {
	deterministicSpans,
	mergeDlpSpans,
	applyDlpRanges,
	unsafeEncoding,
	sealDlpValue,
	openDlpValue,
	dlpRequestDigest,
};
export { passesLuhn } from './r03-f56-dlp-scanner';
export type { EntitySpan, DlpBinding, DlpKey };
