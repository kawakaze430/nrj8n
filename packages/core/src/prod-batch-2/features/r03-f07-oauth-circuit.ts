import { createHmac } from 'node:crypto';

import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import type { VaultPrincipal } from './r03-f07-credential-vault';

export type OAuthCircuitOutcome = 'success' | 'target-failure' | 'neutral';
export interface OAuthCircuitTarget {
	targetDigest: string;
	endpointDigest: string;
}
export interface OAuthCircuitState {
	state: 'closed' | 'open' | 'half-open';
	generation: number;
	failures: number;
	openUntil: number | null;
	probeJobId: string | null;
	probeUntil: number | null;
}
const threshold = 3;
const probeLeaseMs = 420_000;
const digestPattern = /^[a-f0-9]{64}$/;
const initialState = (): OAuthCircuitState => ({
	state: 'closed',
	generation: 1,
	failures: 0,
	openUntil: null,
	probeJobId: null,
	probeUntil: null,
});

/** HMAC the actual canonical native endpoint; do not store provider URL, query,
 * client secret, credential data or identity in the shared circuit state. A
 * query parameter cannot split the circuit for one physical token endpoint. */
export function oauthCircuitTarget(
	tenantId: string,
	rawEndpoint: string,
	key: string,
): OAuthCircuitTarget {
	const endpoint = new URL(rawEndpoint);
	if (
		!tenantId ||
		!key ||
		endpoint.protocol !== 'https:' ||
		endpoint.username ||
		endpoint.password ||
		endpoint.hash
	)
		throw new Error('Invalid OAuth circuit endpoint.');
	const digest = (scope: string, uri: string) =>
		createHmac('sha256', key)
			.update(JSON.stringify(['nrj8n:f07:circuit:v1', tenantId, scope, uri]))
			.digest('hex');
	return {
		targetDigest: digest('target', endpoint.origin + endpoint.pathname),
		endpointDigest: digest('endpoint', endpoint.href),
	};
}

export class OAuthCircuitHeld extends Error {
	constructor() {
		super('OAuth token target temporarily held.');
	}
}

function nextGeneration(generation: number): number {
	if (!Number.isSafeInteger(generation) || generation >= Number.MAX_SAFE_INTEGER)
		throw Error('OAuth circuit generation exhausted.');
	return generation + 1;
}

/** This pure state reducer is executed only with a row lock and database time.
 * Expired half-open probes never grant more than one replacement probe. */
export function acquireOAuthCircuitState(
	current: OAuthCircuitState,
	jobId: string,
	now: number,
): OAuthCircuitState | null {
	if (current.state === 'closed') return current;
	if (current.state === 'open' && (current.openUntil ?? 0) > now) return null;
	if (current.state === 'half-open' && (current.probeUntil ?? 0) > now) return null;
	return {
		...current,
		state: 'half-open',
		generation: nextGeneration(current.generation),
		openUntil: null,
		probeJobId: jobId,
		probeUntil: now + probeLeaseMs,
	};
}

export function settleOAuthCircuitState(
	current: OAuthCircuitState,
	generation: number,
	jobId: string,
	outcome: OAuthCircuitOutcome,
	now: number,
): OAuthCircuitState {
	// A delayed result must not close a newer open or half-open generation.
	if (current.generation !== generation || current.state === 'open') return current;
	if (
		current.state === 'half-open' &&
		(current.probeJobId !== jobId || (current.probeUntil ?? 0) <= now)
	)
		return current;
	const close = (): OAuthCircuitState => ({
		...initialState(),
		generation: nextGeneration(current.generation),
	});
	const open = (failures: number, delay: number): OAuthCircuitState => ({
		state: 'open',
		generation: nextGeneration(current.generation),
		failures,
		openUntil: now + delay,
		probeJobId: null,
		probeUntil: null,
	});
	if (outcome === 'success') {
		if (current.state === 'half-open') return close();
		return current.failures ? { ...current, failures: 0 } : current;
	}
	if (outcome === 'neutral') {
		// Credential-specific rejections do not trip a healthy provider circuit,
		// nor do they falsely prove the provider recovered during a half-open probe.
		return current.state === 'half-open' ? open(current.failures, 1000) : current;
	}
	const failures = Math.min(1000, current.failures + 1);
	if (current.state === 'half-open' || failures >= threshold)
		return open(
			failures,
			Math.min(300_000, 30_000 * 2 ** Math.min(4, Math.max(0, failures - threshold))),
		);
	return { ...current, failures };
}

interface CircuitRow extends Record<string, unknown> {
	state: OAuthCircuitState['state'];
	generation: string | number;
	failures: number;
	open_until: string | number | null;
	probe_job_id: string | null;
	probe_until: string | number | null;
}
function rowState(row: CircuitRow): OAuthCircuitState {
	const state: OAuthCircuitState = {
		state: row.state,
		generation: Number(row.generation),
		failures: row.failures,
		openUntil: row.open_until === null ? null : Number(row.open_until),
		probeJobId: row.probe_job_id,
		probeUntil: row.probe_until === null ? null : Number(row.probe_until),
	};
	if (
		!['closed', 'open', 'half-open'].includes(state.state) ||
		!Number.isSafeInteger(state.generation) ||
		state.generation < 1 ||
		!Number.isSafeInteger(state.failures) ||
		state.failures < 0 ||
		state.failures > 1000 ||
		(state.openUntil !== null &&
			(!Number.isSafeInteger(state.openUntil) || state.openUntil <= 0)) ||
		(state.probeUntil !== null &&
			(!Number.isSafeInteger(state.probeUntil) || state.probeUntil <= 0)) ||
		(state.state === 'open') !== (state.openUntil !== null) ||
		(state.state === 'half-open'
			? state.probeUntil === null || state.probeJobId === null
			: state.probeUntil !== null || state.probeJobId !== null)
	)
		throw Error('OAuth circuit state integrity failed.');
	return state;
}
const circuitTable = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f07_oauth_circuits');
const admissionTable = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_f07_oauth_admissions');
const jobsTable = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f07_oauth_jobs');
async function clockMs(db: SqlQueryExecutor) {
	const result = await db.query<{ now_ms: string }>(
		'SELECT floor(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS now_ms',
	);
	const now = Number(result.rows[0]?.now_ms);
	if (!Number.isSafeInteger(now) || now <= 0) throw Error('OAuth circuit clock unavailable.');
	return now;
}
async function lockCircuit(db: SqlQueryExecutor, tenantId: string, digest: string) {
	const result = await db.query<CircuitRow>(
		`SELECT state,generation,failures,open_until,probe_job_id,probe_until FROM ${circuitTable(db)}
		WHERE tenant_id=$1 AND target_digest=$2 FOR UPDATE`,
		[tenantId, digest],
	);
	if (!result.rows[0]) throw Error('OAuth circuit unavailable.');
	return rowState(result.rows[0]);
}
async function writeState(
	db: SqlQueryExecutor,
	tenantId: string,
	targetDigest: string,
	old: OAuthCircuitState,
	next: OAuthCircuitState,
) {
	if (old === next) return;
	const result = await db.query(
		`UPDATE ${circuitTable(db)} SET state=$3,generation=$4,failures=$5,open_until=$6,probe_job_id=$7,probe_until=$8,updated_at=clock_timestamp()
		 WHERE tenant_id=$1 AND target_digest=$2 AND generation=$9 RETURNING target_digest`,
		[
			tenantId,
			targetDigest,
			next.state,
			next.generation,
			next.failures,
			next.openUntil,
			next.probeJobId,
			next.probeUntil,
			old.generation,
		],
	);
	if (result.rowCount !== 1) throw Error('OAuth circuit state conflict.');
}

/** Must run in the exact queued-to-running job transaction, after the job CAS.
 * An open circuit aborts the transaction, leaving the job safely queued. */
export async function admitNativeOAuthCircuit(
	db: SqlQueryExecutor,
	p: VaultPrincipal,
	credentialId: string,
	jobId: string,
	target: OAuthCircuitTarget,
) {
	if (!digestPattern.test(target.targetDigest) || !digestPattern.test(target.endpointDigest))
		throw Error('Invalid OAuth circuit target.');
	await db.query(
		`INSERT INTO ${circuitTable(db)}(tenant_id,target_digest) VALUES($1,$2) ON CONFLICT DO NOTHING`,
		[p.tenantId, target.targetDigest],
	);
	const old = await lockCircuit(db, p.tenantId, target.targetDigest);
	const next = acquireOAuthCircuitState(old, jobId, await clockMs(db));
	if (!next) throw new OAuthCircuitHeld();
	await writeState(db, p.tenantId, target.targetDigest, old, next);
	await db.query(
		`INSERT INTO ${admissionTable(db)}(job_id,tenant_id,actor_id,credential_id,target_digest,endpoint_digest,generation,probe)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		[
			jobId,
			p.tenantId,
			p.actorId,
			credentialId,
			target.targetDigest,
			target.endpointDigest,
			next.generation,
			next.state === 'half-open',
		],
	);
}

/** Recheck the exact endpoint and current circuit generation immediately at the
 * native transport boundary. This never creates a new permit. */
export async function validateNativeOAuthCircuit(
	db: SqlQueryExecutor,
	p: VaultPrincipal,
	credentialId: string,
	jobId: string,
	target: OAuthCircuitTarget,
) {
	if (!digestPattern.test(target.targetDigest) || !digestPattern.test(target.endpointDigest))
		return false;
	const result = await db.query(
		`SELECT a.job_id FROM ${admissionTable(db)} a
		 JOIN ${circuitTable(db)} c ON c.tenant_id=a.tenant_id AND c.target_digest=a.target_digest
		 JOIN ${jobsTable(db)} j ON j.id=a.job_id AND j.tenant_id=a.tenant_id AND j.actor_id=a.actor_id AND j.credential_id=a.credential_id
		 WHERE a.job_id=$1 AND a.tenant_id=$2 AND a.actor_id=$3 AND a.credential_id=$4 AND a.target_digest=$5 AND a.endpoint_digest=$6
		 AND a.outcome IS NULL AND j.status='running' AND j.lease_until>EXTRACT(EPOCH FROM clock_timestamp())*1000
		 AND c.generation=a.generation AND ((c.state='closed' AND NOT a.probe) OR
		 (c.state='half-open' AND a.probe AND c.probe_job_id=a.job_id AND c.probe_until>EXTRACT(EPOCH FROM clock_timestamp())*1000))`,
		[jobId, p.tenantId, p.actorId, credentialId, target.targetDigest, target.endpointDigest],
	);
	return result.rowCount === 1;
}

/** A separate, metadata-only transaction records the observed provider result.
 * Never infer a target success from a completed local token write alone. */
export async function settleNativeOAuthCircuit(
	db: SqlQueryExecutor,
	p: VaultPrincipal,
	credentialId: string,
	jobId: string,
	target: OAuthCircuitTarget,
	outcome: OAuthCircuitOutcome,
) {
	if (!['success', 'target-failure', 'neutral'].includes(outcome))
		throw Error('Invalid circuit settlement.');
	const current = await lockCircuit(db, p.tenantId, target.targetDigest);
	const result = await db.query<{
		generation: string | number;
		outcome: OAuthCircuitOutcome | null;
	}>(
		`SELECT generation,outcome FROM ${admissionTable(db)}
		 WHERE job_id=$1 AND tenant_id=$2 AND actor_id=$3 AND credential_id=$4 AND target_digest=$5 AND endpoint_digest=$6 FOR UPDATE`,
		[jobId, p.tenantId, p.actorId, credentialId, target.targetDigest, target.endpointDigest],
	);
	const row = result.rows[0];
	if (!row) throw Error('OAuth circuit admission unavailable.');
	if (row.outcome !== null) {
		if (row.outcome !== outcome) throw Error('OAuth circuit outcome conflict.');
		return;
	}
	const generation = Number(row.generation);
	if (!Number.isSafeInteger(generation) || generation < 1)
		throw Error('OAuth circuit admission integrity failed.');
	const next = settleOAuthCircuitState(current, generation, jobId, outcome, await clockMs(db));
	await writeState(db, p.tenantId, target.targetDigest, current, next);
	const updated = await db.query(
		`UPDATE ${admissionTable(db)} SET outcome=$7,observed_at=clock_timestamp()
		 WHERE job_id=$1 AND tenant_id=$2 AND actor_id=$3 AND credential_id=$4 AND target_digest=$5 AND endpoint_digest=$6 AND outcome IS NULL RETURNING job_id`,
		[
			jobId,
			p.tenantId,
			p.actorId,
			credentialId,
			target.targetDigest,
			target.endpointDigest,
			outcome,
		],
	);
	if (updated.rowCount !== 1) throw Error('OAuth circuit settlement conflict.');
}
