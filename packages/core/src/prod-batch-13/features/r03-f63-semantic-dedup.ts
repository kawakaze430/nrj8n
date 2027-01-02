import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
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
	dedupFingerprint,
	validateDedupPolicy,
	hitRateBasisPoints,
	type DedupFingerprintPolicy,
} from './r03-f63-dedup-fingerprint';

export const SEMANTIC_DEDUP_EVENT_TYPE =
	'com.kestrel.r03.semantic_event_deduplication_idempotency_window.v1';
const TOPIC = 'nrj8n.trigger.admitted';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,128}$/);
const Hex = z.string().regex(/^[a-f0-9]{64}$/);
const windowMinutes = z.number().int().min(1).max(43200);
export const CreateSemanticDedupSchema = z
	.object({
		triggerId: Ref,
		mode: z.enum(['exact_key', 'semantic_hash']),
		windowMinutes,
		volatilePaths: z.array(z.string().min(2).max(256)).max(32).default([]),
	})
	.strict();
export const UpdateSemanticDedupSchema = z.discriminatedUnion('action', [
	z
		.object({ version: z.number().int().positive(), action: z.literal('window'), windowMinutes })
		.strict(),
	z
		.object({
			version: z.number().int().positive(),
			action: z.enum(['pause', 'resume', 'archive']),
		})
		.strict(),
]);
export const ObserveSemanticDeliverySchema = z
	.object({ triggerId: Ref, observationId: Ref })
	.strict();
export type CreateSemanticDedupInput = z.input<typeof CreateSemanticDedupSchema>;
export type UpdateSemanticDedupInput = z.infer<typeof UpdateSemanticDedupSchema>;
type Principal = { tenantId: string; actorId: string };
type Status = 'active' | 'paused' | 'archived';
type Decision = 'accepted' | 'duplicate' | 'conflict' | 'blocked';
type Action = 'configure' | 'read' | 'admit' | 'purge';
export interface VerifiedDedupDelivery {
	tenantId: string;
	triggerId: string;
	observationId: string;
	payloadRef: string;
	payload: unknown;
	exactKey?: string;
}
export interface DedupFingerprintKey {
	keyId: string;
	key: Buffer;
}
export type SemanticDedupAuthority = {
	authorize(p: Principal, triggerId: string, action: Action): Promise<boolean>;
	/** Must use actual authenticated ingress attempt identity, tenant-scoped
	 * payload capability and verified provider header (not CRUD input). */
	readDelivery(
		p: Principal,
		triggerId: string,
		observationId: string,
	): Promise<VerifiedDedupDelivery | null>;
	activeFingerprintKey(p: Principal, triggerId: string): Promise<DedupFingerprintKey | null>;
	resolveFingerprintKey(
		p: Principal,
		triggerId: string,
		keyId: string,
	): Promise<DedupFingerprintKey | null>;
};
export interface SemanticDedupPayload {
	triggerId: string;
	policy: DedupFingerprintPolicy;
}
type ConfigRow = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	trigger_id: string;
	version: number;
	status: Status;
	policy_json: DedupFingerprintPolicy;
	key_commitment: string;
	total_observed: string | number;
	accepted_count: string | number;
	duplicate_count: string | number;
	conflict_count: string | number;
	blocked_count: string | number;
};
type IdentityRow = Record<string, unknown> & {
	admission_id: string;
	payload_digest: string;
	active: boolean;
};
type ObservationRow = Record<string, unknown> & {
	observation_id: string;
	fingerprint: string;
	payload_digest: string;
	delivery_digest: string;
	decision: Decision;
	admission_id: string | null;
};
export class SemanticDedupError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'SemanticDedupError';
	}
}
const hash = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
const configs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_semantic_event_dedup_f63');
const identities = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_dedup_identities_f63');
const observations = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_dedup_observations_f63');
const denied = () =>
	new SemanticDedupError(403, 'DEDUP_ACCESS_DENIED', 'Dedup trigger access denied.');
function scope(p: Principal) {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
}
function validKey(key: DedupFingerprintKey | null): key is DedupFingerprintKey {
	return (
		!!key && Ref.safeParse(key.keyId).success && Buffer.isBuffer(key.key) && key.key.length === 32
	);
}
function commitment(p: Principal, triggerId: string, key: DedupFingerprintKey) {
	return createHmac('sha256', key.key)
		.update(canonicalNrj8nJson(['f63-key-binding-v1', p.tenantId, triggerId, key.keyId]))
		.digest('hex');
}
function matchesCommitment(expected: string, actual: string) {
	return (
		Hex.safeParse(expected).success &&
		Hex.safeParse(actual).success &&
		timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(actual, 'hex'))
	);
}
async function find(db: SqlQueryExecutor, tenantId: string, triggerId: string, lock = false) {
	return (
		(
			await db.query<ConfigRow>(
				`SELECT * FROM ${configs(db)} WHERE tenant_id=$1 AND trigger_id=$2${lock ? ' FOR UPDATE' : ''}`,
				[tenantId, triggerId],
			)
		).rows[0] ?? null
	);
}
function dto(row: ConfigRow) {
	const total = String(row.total_observed),
		duplicate = String(row.duplicate_count);
	return {
		id: row.id,
		triggerId: row.trigger_id,
		status: row.status,
		version: row.version,
		policy: row.policy_json,
		totalObserved: total,
		accepted: String(row.accepted_count),
		duplicates: duplicate,
		conflicts: String(row.conflict_count),
		blocked: String(row.blocked_count),
		hitRateBasisPoints: hitRateBasisPoints(duplicate, total),
	};
}
function sameFingerprintPolicy(a: DedupFingerprintPolicy, b: DedupFingerprintPolicy) {
	return (
		a.mode === b.mode &&
		a.keyId === b.keyId &&
		JSON.stringify(a.volatilePaths) === JSON.stringify(b.volatilePaths)
	);
}
async function observed(
	db: SqlQueryExecutor,
	tenantId: string,
	triggerId: string,
	observationId: string,
) {
	return (
		(
			await db.query<ObservationRow>(
				`SELECT * FROM ${observations(db)} WHERE tenant_id=$1 AND trigger_id=$2 AND observation_id=$3`,
				[tenantId, triggerId, observationId],
			)
		).rows[0] ?? null
	);
}
async function recordObservation(
	db: SqlQueryExecutor,
	p: Principal,
	triggerId: string,
	observationId: string,
	fingerprint: string,
	payloadDigest: string,
	deliveryDigest: string,
	decision: Decision,
	admissionId: string | null,
) {
	await db.query(
		`INSERT INTO ${observations(db)}(tenant_id,trigger_id,observation_id,fingerprint,payload_digest,delivery_digest,decision,admission_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		[
			p.tenantId,
			triggerId,
			observationId,
			fingerprint,
			payloadDigest,
			deliveryDigest,
			decision,
			admissionId,
		],
	);
	await db.query(
		`UPDATE ${configs(db)} SET total_observed=total_observed+1,accepted_count=accepted_count+$3,duplicate_count=duplicate_count+$4,
		conflict_count=conflict_count+$5,blocked_count=blocked_count+$6,updated_at=clock_timestamp() WHERE tenant_id=$1 AND trigger_id=$2`,
		[
			p.tenantId,
			triggerId,
			decision === 'accepted' ? 1 : 0,
			decision === 'duplicate' ? 1 : 0,
			decision === 'conflict' ? 1 : 0,
			decision === 'blocked' ? 1 : 0,
		],
	);
	return { decision, admissionId, observationDeduplicated: false };
}
type Fingerprint = ReturnType<typeof dedupFingerprint>;
async function admitObservation(
	db: SqlQueryExecutor,
	p: Principal,
	visible: ConfigRow,
	delivery: VerifiedDedupDelivery,
	f: Fingerprint,
	deliveryDigest: string,
) {
	const triggerId = visible.trigger_id,
		config = await find(db, p.tenantId, triggerId, true);
	if (!config || !sameFingerprintPolicy(config.policy_json, visible.policy_json))
		throw new SemanticDedupError(409, 'DEDUP_POLICY_CHANGED', 'Fingerprint policy changed.');
	const previous = await observed(db, p.tenantId, triggerId, delivery.observationId);
	if (previous) {
		if (
			previous.delivery_digest !== deliveryDigest ||
			previous.fingerprint !== f.fingerprint ||
			previous.payload_digest !== f.payloadDigest
		)
			throw new SemanticDedupError(
				409,
				'DEDUP_OBSERVATION_CONFLICT',
				'Verified delivery observation identity changed.',
			);
		return {
			decision: previous.decision,
			admissionId: previous.admission_id,
			observationDeduplicated: true,
		};
	}
	if (config.status !== 'active')
		return await recordObservation(
			db,
			p,
			triggerId,
			delivery.observationId,
			f.fingerprint,
			f.payloadDigest,
			deliveryDigest,
			'blocked',
			null,
		);
	const key = [p.tenantId, triggerId, f.fingerprint];
	const identity = (
		await db.query<IdentityRow>(
			`SELECT admission_id,payload_digest,expires_at>clock_timestamp() AS active FROM ${identities(db)}
		WHERE tenant_id=$1 AND trigger_id=$2 AND fingerprint=$3 FOR UPDATE`,
			key,
		)
	).rows[0];
	if (identity?.active) {
		const decision =
			config.policy_json.mode === 'exact_key' && identity.payload_digest !== f.payloadDigest
				? 'conflict'
				: 'duplicate';
		return await recordObservation(
			db,
			p,
			triggerId,
			delivery.observationId,
			f.fingerprint,
			f.payloadDigest,
			deliveryDigest,
			decision,
			decision === 'duplicate' ? identity.admission_id : null,
		);
	}
	const admissionId = hash({
		tenantId: p.tenantId,
		triggerId,
		observationId: delivery.observationId,
		fingerprint: f.fingerprint,
	});
	const reserved = await db.query(
		`INSERT INTO ${identities(db)} AS current_identity(tenant_id,trigger_id,fingerprint,payload_digest,admission_id,expires_at)
		VALUES($1,$2,$3,$4,$5,clock_timestamp()+$6::integer*interval '1 minute')
		ON CONFLICT(tenant_id,trigger_id,fingerprint) DO UPDATE SET payload_digest=EXCLUDED.payload_digest,admission_id=EXCLUDED.admission_id,expires_at=EXCLUDED.expires_at WHERE current_identity.expires_at<=clock_timestamp() RETURNING admission_id`,
		[...key, f.payloadDigest, admissionId, config.policy_json.windowMinutes],
	);
	if (reserved.rowCount !== 1)
		throw new SemanticDedupError(409, 'DEDUP_WINDOW_CHANGED', 'Active dedup window changed.');
	// Only the admitted identity creates a durable trigger intent. The verified
	// payload reference is an opaque authorized ingress capability, never body.
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'trigger-admit:' + admissionId,
		topic: TOPIC,
		payload: {
			admissionId,
			triggerId,
			observationId: delivery.observationId,
			payloadRef: delivery.payloadRef,
		},
	});
	return await recordObservation(
		db,
		p,
		triggerId,
		delivery.observationId,
		f.fingerprint,
		f.payloadDigest,
		deliveryDigest,
		'accepted',
		admissionId,
	);
}
export class SemanticDedupService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: SemanticDedupAuthority,
	) {}
	async create(p: Principal, key: string, raw: unknown) {
		scope(p);
		const input = CreateSemanticDedupSchema.parse(raw);
		if (!(await this.authority.authorize(p, input.triggerId, 'configure'))) throw denied();
		const k = await this.authority.activeFingerprintKey(p, input.triggerId);
		if (!validKey(k))
			throw new SemanticDedupError(
				503,
				'DEDUP_KEY_UNAVAILABLE',
				'Persistent trigger fingerprint key unavailable.',
			);
		const policy = validateDedupPolicy({
			mode: input.mode,
			windowMinutes: input.windowMinutes,
			volatilePaths: input.volatilePaths,
			keyId: k.keyId,
		});
		const id = hash({ tenantId: p.tenantId, triggerId: input.triggerId }),
			policyDigest = hash(policy),
			keyCommitment = commitment(p, input.triggerId, k);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f63.configure',
				idempotencyKey: key,
				request: { id, policyDigest, keyCommitment },
			},
			async (db) => {
				const added = await db.query(
					`INSERT INTO ${configs(db)}(id,tenant_id,trigger_id,policy_json,key_commitment,status) VALUES($1,$2,$3,$4::jsonb,$5,'active') ON CONFLICT(tenant_id,trigger_id) DO NOTHING RETURNING id`,
					[id, p.tenantId, input.triggerId, canonicalNrj8nJson(policy), keyCommitment],
				);
				const row = await find(db, p.tenantId, input.triggerId, true);
				if (
					!row ||
					hash(row.policy_json) !== policyDigest ||
					!matchesCommitment(row.key_commitment, keyCommitment)
				)
					throw new SemanticDedupError(
						409,
						'DEDUP_TRIGGER_EXISTS',
						'Trigger already has a different durable policy.',
					);
				return {
					id: row.id,
					triggerId: row.trigger_id,
					status: row.status,
					version: row.version,
					eventDeduplicated: added.rowCount === 0,
				};
			},
		);
	}
	async admit(p: Principal, raw: unknown) {
		scope(p);
		const input = ObserveSemanticDeliverySchema.parse(raw);
		if (!(await this.authority.authorize(p, input.triggerId, 'admit'))) throw denied();
		const visible = await find(this.db, p.tenantId, input.triggerId);
		if (!visible) throw denied();
		const delivery = await this.authority.readDelivery(p, input.triggerId, input.observationId);
		if (
			!delivery ||
			delivery.tenantId !== p.tenantId ||
			delivery.triggerId !== input.triggerId ||
			delivery.observationId !== input.observationId ||
			!Ref.safeParse(delivery.payloadRef).success
		)
			throw denied();
		const k = await this.authority.resolveFingerprintKey(
			p,
			input.triggerId,
			visible.policy_json.keyId,
		);
		if (
			!validKey(k) ||
			k.keyId !== visible.policy_json.keyId ||
			!matchesCommitment(visible.key_commitment, commitment(p, input.triggerId, k))
		)
			throw new SemanticDedupError(
				503,
				'DEDUP_KEY_UNAVAILABLE',
				'Original trigger fingerprint key unavailable.',
			);
		const f = dedupFingerprint(
			visible.policy_json,
			{ tenantId: p.tenantId, triggerId: input.triggerId },
			k.key,
			delivery.payload,
			delivery.exactKey,
		);
		const deliveryDigest = hash({
			triggerId: input.triggerId,
			observationId: input.observationId,
			payloadRef: delivery.payloadRef,
			fingerprint: f.fingerprint,
			payloadDigest: f.payloadDigest,
		});
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f63.observe',
				idempotencyKey: hash({ triggerId: input.triggerId, observationId: input.observationId }),
				request: { deliveryDigest },
			},
			async (db) => await admitObservation(db, p, visible, delivery, f, deliveryDigest),
		);
	}
	async getById(p: Principal, triggerId: string) {
		scope(p);
		Ref.parse(triggerId);
		if (!(await this.authority.authorize(p, triggerId, 'read'))) return null;
		const row = await find(this.db, p.tenantId, triggerId);
		return row ? dto(row) : null;
	}
	async update(p: Principal, triggerId: string, key: string, raw: unknown) {
		scope(p);
		Ref.parse(triggerId);
		const input = UpdateSemanticDedupSchema.parse(raw);
		if (!(await this.authority.authorize(p, triggerId, 'configure'))) throw denied();
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f63.policy-update',
				idempotencyKey: key,
				request: { triggerId, ...input },
			},
			async (db) => {
				const row = await find(db, p.tenantId, triggerId, true);
				if (!row || row.version !== input.version || row.status === 'archived')
					throw new SemanticDedupError(
						409,
						'DEDUP_POLICY_CHANGED',
						'Trigger policy version changed or archived.',
					);
				const nextPolicy =
					input.action === 'window'
						? { ...row.policy_json, windowMinutes: input.windowMinutes }
						: row.policy_json;
				const nextStatus: Status =
					input.action === 'pause'
						? 'paused'
						: input.action === 'resume'
							? 'active'
							: input.action === 'archive'
								? 'archived'
								: row.status;
				await db.query(
					`UPDATE ${configs(db)} SET status=$3,policy_json=$4::jsonb,version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND trigger_id=$2`,
					[p.tenantId, triggerId, nextStatus, canonicalNrj8nJson(nextPolicy)],
				);
				// Existing accepted windows are intentionally unchanged, even when
				// an administrator shortens the duration for future admissions.
				return {
					triggerId,
					status: nextStatus,
					version: row.version + 1,
					windowMinutes: nextPolicy.windowMinutes,
				};
			},
		);
	}
	async purgeExpired(p: Principal, triggerId: string, key: string) {
		scope(p);
		Ref.parse(triggerId);
		if (!(await this.authority.authorize(p, triggerId, 'purge'))) throw denied();
		return await this.coordinator.execute(
			{ ...p, operation: 'f63.purge-expired', idempotencyKey: key, request: { triggerId } },
			async (db) => {
				if (!(await find(db, p.tenantId, triggerId, true))) throw denied();
				const removed = await db.query(
					`DELETE FROM ${identities(db)} WHERE tenant_id=$1 AND trigger_id=$2 AND expires_at<=clock_timestamp()`,
					[p.tenantId, triggerId],
				);
				return { triggerId, purged: removed.rowCount };
			},
		);
	}
	async remove(_p: Principal, _id: string): Promise<boolean> {
		throw new SemanticDedupError(
			409,
			'DEDUP_HISTORY_IMMUTABLE',
			'Verified trigger admission evidence cannot be deleted.',
		);
	}
}
export {
	dedupFingerprint,
	validateDedupPolicy,
	hitRateBasisPoints,
} from './r03-f63-dedup-fingerprint';
export type { DedupFingerprintPolicy, DedupMode } from './r03-f63-dedup-fingerprint';
