import { createHash, randomUUID } from 'node:crypto';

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
import { CredentialVaultError, type VaultPrincipal } from './r03-f07-credential-vault';
import {
	admitNativeOAuthCircuit,
	OAuthCircuitHeld,
	type OAuthCircuitTarget,
} from './r03-f07-oauth-circuit';

type Status = 'queued' | 'running' | 'succeeded' | 'denied' | 'unknown';
type JobState = {
	id: string;
	tenantId: string;
	actorId: string;
	credentialId: string;
	status: Status;
	version: number;
	leaseUntil: number | null;
	expiresAt: number | null;
};
type JobRow = {
	id: string;
	tenant_id: string;
	actor_id: string;
	credential_id: string;
	status: Status;
	version: number;
	lease_until: string | number | null;
	expires_at: string | number | null;
	audit_checksum: string;
} & Record<string, unknown>;
type Authority = (p: VaultPrincipal, credentialId: string) => Promise<boolean>;
type Refresh = (
	p: VaultPrincipal,
	credentialId: string,
	jobId: string,
	target?: OAuthCircuitTarget,
) => Promise<{ expiresAt: number | null } | null>;
type ResolveTarget = (
	p: VaultPrincipal,
	credentialId: string,
) => Promise<OAuthCircuitTarget | null>;

const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f07_oauth_jobs');
const sum = (job: JobState) => createHash('sha256').update(canonicalNrj8nJson(job)).digest('hex');
const fields =
	'id,tenant_id,actor_id,credential_id,status,version,lease_until,expires_at,audit_checksum';
function readState(row: JobRow): JobState {
	const job: JobState = {
		id: row.id,
		tenantId: row.tenant_id,
		actorId: row.actor_id,
		credentialId: row.credential_id,
		status: row.status,
		version: row.version,
		leaseUntil: row.lease_until === null ? null : Number(row.lease_until),
		expiresAt: row.expires_at === null ? null : Number(row.expires_at),
	};
	if (!Number.isSafeInteger(job.version) || job.version < 1 || sum(job) !== row.audit_checksum) {
		throw new CredentialVaultError(503, 'OAUTH_JOB_INTEGRITY', 'OAuth job integrity check failed.');
	}
	return job;
}
function metadata(job: JobState) {
	return {
		id: job.id,
		credentialId: job.credentialId,
		status: job.status,
		version: job.version,
		expiresAt: job.expiresAt,
	};
}
function principal(job: JobState): VaultPrincipal {
	return { tenantId: job.tenantId, actorId: job.actorId };
}
async function audit(db: SqlQueryExecutor, job: JobState, started: number) {
	await new PostgresUsageLedgerRepository(db).append({
		...principal(job),
		featureId: 'R03-F07',
		entityId: job.id,
		action: 'oauth_' + job.status,
		latencyMs: Math.max(0, Math.round(performance.now() - started)),
	});
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: job.tenantId,
		eventKey: 'f07-oauth:' + job.id + ':' + job.version,
		topic: 'com.kestrel.r03.credential_vault_oauth_broker.v1',
		payload: {
			jobId: job.id,
			credentialId: job.credentialId,
			status: job.status,
			version: job.version,
			expiresAt: job.expiresAt,
		},
	});
}

type ReceiptMode = 'stored' | 'observed';
type Receipt = {
	jobId: string;
	tenantId: string;
	actorId: string;
	credentialId: string;
	expiresAt: number | null;
	mode: ReceiptMode;
};
interface ReceiptRow extends Record<string, unknown> {
	job_id: string;
	tenant_id: string;
	actor_id: string;
	credential_id: string;
	expires_at: string | number | null;
	mode: ReceiptMode;
	receipt_checksum: string;
}
const receipts = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f07_oauth_receipts');
const receiptSum = (r: Receipt) => createHash('sha256').update(canonicalNrj8nJson(r)).digest('hex');
async function readReceipt(db: SqlQueryExecutor, job: JobState) {
	const result = await db.query<ReceiptRow>(
		`SELECT job_id,tenant_id,actor_id,credential_id,expires_at,mode,receipt_checksum FROM ${receipts(db)} WHERE job_id=$1`,
		[job.id],
	);
	const row = result.rows[0];
	if (!row) return null;
	const receipt: Receipt = {
		jobId: row.job_id,
		tenantId: row.tenant_id,
		actorId: row.actor_id,
		credentialId: row.credential_id,
		expiresAt: row.expires_at === null ? null : Number(row.expires_at),
		mode: row.mode,
	};
	if (
		receipt.tenantId !== job.tenantId ||
		receipt.actorId !== job.actorId ||
		receipt.credentialId !== job.credentialId ||
		!['stored', 'observed'].includes(receipt.mode) ||
		(receipt.expiresAt !== null &&
			(!Number.isSafeInteger(receipt.expiresAt) || receipt.expiresAt <= 0)) ||
		receiptSum(receipt) !== row.receipt_checksum
	)
		throw new CredentialVaultError(
			503,
			'OAUTH_RECEIPT_INTEGRITY',
			'Native OAuth receipt integrity failed.',
		);
	return receipt;
}
/** Called only inside the native credential persistence transaction. The receipt
 * is evidence of a committed native token write or a verified concurrent native
 * refresh; it contains no token, credential ciphertext or provider secret. */
export async function recordNativeOAuthReceipt(
	db: SqlQueryExecutor,
	p: VaultPrincipal,
	credentialId: string,
	jobId: string,
	expiresAt: number | null,
	mode: ReceiptMode,
) {
	if (
		(expiresAt !== null && (!Number.isSafeInteger(expiresAt) || expiresAt <= 0)) ||
		!['stored', 'observed'].includes(mode)
	)
		throw new CredentialVaultError(503, 'OAUTH_RECEIPT_INVALID', 'Invalid native OAuth receipt.');
	const locked = await db.query<JobRow>(
		`SELECT ${fields} FROM ${table(db)} WHERE id=$1 AND tenant_id=$2 AND actor_id=$3 AND credential_id=$4 AND status='running' AND lease_until>EXTRACT(EPOCH FROM clock_timestamp())*1000 FOR UPDATE`,
		[jobId, p.tenantId, p.actorId, credentialId],
	);
	if (!locked.rows[0])
		throw new CredentialVaultError(409, 'OAUTH_LEASE_CHANGED', 'OAuth refresh lease changed.');
	const job = readState(locked.rows[0]),
		receipt: Receipt = { jobId, ...p, credentialId, expiresAt, mode };
	await db.query(
		`INSERT INTO ${receipts(db)}(job_id,tenant_id,actor_id,credential_id,expires_at,mode,receipt_checksum)
		VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(job_id) DO NOTHING`,
		[jobId, p.tenantId, p.actorId, credentialId, expiresAt, mode, receiptSum(receipt)],
	);
	const stored = await readReceipt(db, job);
	if (!stored || receiptSum(stored) !== receiptSum(receipt))
		throw new CredentialVaultError(409, 'OAUTH_RECEIPT_CONFLICT', 'Native OAuth receipt changed.');
}

/** Metadata-only durable refresh jobs. The canonical native credential store owns
 * all token data. Unknown external outcomes are held, never blindly retried. */
export class NativeOAuthRefreshBroker {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: Authority,
		private readonly refresh: Refresh,
		private readonly resolveTarget?: ResolveTarget,
	) {}

	private async allowed(p: VaultPrincipal, credentialId: string): Promise<boolean> {
		return Object.is(await this.authorize(p, credentialId), true);
	}

	async enqueue(p: VaultPrincipal, credentialId: string, key: string) {
		const started = performance.now();
		if (!(await this.allowed(p, credentialId)))
			throw new CredentialVaultError(403, 'OAUTH_ACCESS_DENIED', 'OAuth credential access denied.');
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f07.oauth.refresh',
				idempotencyKey: key,
				request: { credentialId, schemaVersion: 1 },
			},
			async (db) => {
				// Native access is checked before reservation and again immediately before dispatch.
				const job: JobState = {
					id: randomUUID(),
					...p,
					credentialId,
					status: 'queued',
					version: 1,
					leaseUntil: null,
					expiresAt: null,
				};
				const result = await db.query<JobRow>(
					`INSERT INTO ${table(db)}(id,tenant_id,actor_id,credential_id,status,version,audit_checksum)
					SELECT $1,$2,$3,$4,'queued',1,$5 WHERE NOT EXISTS (
						SELECT 1 FROM ${table(db)} WHERE tenant_id=$2 AND credential_id=$4 AND status='succeeded'
						AND updated_at > clock_timestamp()-INTERVAL '60 seconds'
					) ON CONFLICT DO NOTHING RETURNING ${fields}`,
					[job.id, job.tenantId, job.actorId, job.credentialId, sum(job)],
				);
				if (!result.rows[0])
					throw new CredentialVaultError(
						409,
						'OAUTH_TARGET_BUSY',
						'Credential has a pending, unresolved or recent refresh.',
					);
				await audit(db, job, started);
				return metadata(readState(result.rows[0]));
			},
		);
	}

	private async load(p: VaultPrincipal, credentialId: string, id: string) {
		const result = await this.db.query<JobRow>(
			`SELECT ${fields} FROM ${table(this.db)} WHERE id=$1 AND tenant_id=$2 AND actor_id=$3 AND credential_id=$4`,
			[id, p.tenantId, p.actorId, credentialId],
		);
		return result.rows[0] ? readState(result.rows[0]) : null;
	}

	async get(p: VaultPrincipal, credentialId: string, id: string) {
		if (!(await this.allowed(p, credentialId)))
			throw new CredentialVaultError(403, 'OAUTH_ACCESS_DENIED', 'OAuth credential access denied.');
		const job = await this.load(p, credentialId, id);
		return job ? metadata(job) : null;
	}

	private async transition(
		old: JobState,
		status: Status,
		expiresAt: number | null = null,
		target?: OAuthCircuitTarget,
	) {
		const started = performance.now();
		const clock =
			status === 'running'
				? await this.db.query<{ now_ms: string }>(
						'SELECT floor(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS now_ms',
					)
				: null;
		const now = Number(clock?.rows[0]?.now_ms);
		if (status === 'running' && !Number.isSafeInteger(now))
			throw new Error('OAuth job clock unavailable.');
		const next: JobState = {
			...old,
			status,
			expiresAt,
			version: old.version + 1,
			leaseUntil: status === 'running' ? now + 420_000 : null,
		};
		// Each contender gets a distinct reservation. Only the successful state CAS
		// may act; replay of a different contender must not inherit that success.
		const result = await this.coordinator.execute(
			{
				...principal(old),
				operation: 'f07.oauth.transition',
				idempotencyKey: randomUUID(),
				request: {
					id: old.id,
					version: old.version,
					status,
					target: target ? { ...target } : null,
				},
			},
			async (db) => {
				const updated = await db.query<JobRow>(
					`UPDATE ${table(db)} SET status=$2,version=$3,lease_until=$4,expires_at=$5,audit_checksum=$6,updated_at=clock_timestamp()
					WHERE id=$1 AND tenant_id=$7 AND actor_id=$8 AND version=$9 AND audit_checksum=$10
					RETURNING ${fields}`,
					[
						next.id,
						next.status,
						next.version,
						next.leaseUntil,
						next.expiresAt,
						sum(next),
						old.tenantId,
						old.actorId,
						old.version,
						sum(old),
					],
				);
				if (!updated.rows[0]) return null;
				if (status === 'running' && target)
					await admitNativeOAuthCircuit(db, principal(old), old.credentialId, old.id, target);
				await audit(db, next, started);
				return metadata(readState(updated.rows[0]));
			},
		);
		return result.result ? next : null;
	}

	async dispatch(p: VaultPrincipal, credentialId: string, id: string) {
		const current = await this.load(p, credentialId, id);
		if (!current) return null;
		if (current.status !== 'queued') return metadata(current);
		if (!(await this.allowed(p, credentialId))) {
			const denied = await this.transition(current, 'denied');
			return denied ? metadata(denied) : null;
		}
		let target: OAuthCircuitTarget | undefined;
		if (this.resolveTarget) {
			const resolved = await this.resolveTarget(p, credentialId);
			if (!resolved) {
				const denied = await this.transition(current, 'denied');
				return denied ? metadata(denied) : null;
			}
			target = resolved;
		}
		let claimed: JobState | null;
		try {
			claimed = await this.transition(current, 'running', null, target);
		} catch (error) {
			// The entire claim (including CAS and reservation) rolled back. This
			// is the one known pre-network condition that safely stays queued.
			if (!(error instanceof OAuthCircuitHeld)) throw error;
			await this.defer(current);
			return metadata(current);
		}
		if (!claimed) return null;
		let outcome: { expiresAt: number | null } | null = null;
		try {
			// Native adapter rechecks the actor and credential before the network call.
			if (!(await this.allowed(p, credentialId))) {
				const denied = await this.transition(claimed, 'denied');
				return denied ? metadata(denied) : null;
			}
			outcome = await this.refresh(p, credentialId, id, target);
		} catch {
			// A token server may have rotated a refresh token before the reply was lost.
			// Never retry ambiguous results, or claim they are a successful refresh.
		}
		const receipt = await readReceipt(this.db, claimed);
		const expires = receipt ? receipt.expiresAt : (outcome?.expiresAt ?? null);
		// The production native adapter always requires committed token evidence.
		const verified =
			!!receipt ||
			(!this.resolveTarget &&
				outcome !== null &&
				(expires === null || (Number.isSafeInteger(expires) && expires > 0)));
		const finished = await this.transition(
			claimed,
			verified ? 'succeeded' : 'unknown',
			verified ? expires : null,
		);
		return finished ? metadata(finished) : null;
	}

	private async defer(job: JobState) {
		const retry = qualifyNrj8nTable(this.db, 'nrj8n_f07_oauth_backoff');
		// Only a still-queued pre-dispatch job can be deferred. A claimed/unknown
		// token exchange is never rescheduled, even if its response was lost.
		await this.db.query(
			`INSERT INTO ${retry} AS existing(job_id,attempts,available_at)
			SELECT id,1,clock_timestamp()+interval '2 seconds'+random()*interval '1 second' FROM ${table(this.db)}
			WHERE id=$1 AND tenant_id=$2 AND actor_id=$3 AND status='queued'
			ON CONFLICT(job_id) DO UPDATE SET attempts=existing.attempts+1,
			available_at=clock_timestamp()+LEAST(600,power(2,LEAST(existing.attempts+1,9))) * interval '1 second'+random()*interval '2 seconds'`,
			[job.id, job.tenantId, job.actorId],
		);
	}
	async tick(limit = 64, concurrency = 8) {
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(concurrency) ||
			concurrency < 1 ||
			concurrency > 16
		)
			throw new RangeError('Invalid OAuth job batch.');
		const retry = qualifyNrj8nTable(this.db, 'nrj8n_f07_oauth_backoff');
		const pending = await this.db.query<JobRow>(
			`SELECT ${fields} FROM ${table(this.db)} j WHERE
			(status='queued' AND NOT EXISTS(SELECT 1 FROM ${retry} b WHERE b.job_id=j.id AND b.available_at>clock_timestamp())) OR
			(status='running' AND lease_until<EXTRACT(EPOCH FROM clock_timestamp())*1000) OR
			(status='unknown' AND EXISTS(SELECT 1 FROM ${receipts(this.db)} r WHERE r.job_id=j.id))
			ORDER BY created_at,id LIMIT $1`,
			[limit],
		);
		let failures = 0;
		for (let i = 0; i < pending.rows.length; i += concurrency) {
			await Promise.all(
				pending.rows.slice(i, i + concurrency).map(async (row) => {
					let job: JobState | undefined;
					try {
						job = readState(row);
						if (job.status === 'running' || job.status === 'unknown') {
							const receipt = await readReceipt(this.db, job);
							if (receipt) await this.transition(job, 'succeeded', receipt.expiresAt);
							else if (job.status === 'running') await this.transition(job, 'unknown');
						} else await this.dispatch(principal(job), job.credentialId, job.id);
					} catch {
						failures++;
						if (job?.status === 'queued')
							try {
								await this.defer(job);
							} catch {
								/* keep durable job queued */
							}
					}
				}),
			);
		}
		if (failures > 0) throw new Error('Some OAuth jobs were held or deferred.');
	}
}
