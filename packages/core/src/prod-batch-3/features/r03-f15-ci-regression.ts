import { z } from 'zod';
import { randomUUID, type KeyObject } from 'node:crypto';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	evaluateCiGate,
	verifyCiEvidence,
	ciDigest,
	type CiRunEvidence,
	type CiGatePolicy,
} from './r03-f15-ci-evidence';

export const CI_REGRESSION_EVENT_TYPE =
	'com.kestrel.r03.automated_contract_load_regression_ci_suite.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Sha = z.string().regex(/^[a-f0-9]{40}$/),
	Id = z.string().uuid();
export const CreateCiSuiteRunSchema = z
	.object({
		repositoryRef: Ref,
		headSha: Sha,
		runId: z.string().regex(/^[1-9][0-9]{0,24}$/),
		policyId: Ref,
	})
	.strict();
export const UpdateCiSuiteRunSchema = z
	.object({ version: z.literal(1), action: z.literal('archive') })
	.strict();
type Principal = { tenantId: string; actorId: string };
type Input = z.infer<typeof CreateCiSuiteRunSchema>;
type Evaluation = ReturnType<typeof evaluateCiGate>;
type Row = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	evidence_json: CiRunEvidence;
	evidence_signature: string;
	repository_ref: string;
	head_sha: string;
	run_id: string;
	attempt: number;
	policy_json: CiGatePolicy;
	eval_json: Evaluation;
	evidence_digest: string;
	archived: boolean;
	version: number;
};
export interface CiRegressionAuthority {
	authorize(p: Principal, repo: string, action: 'capture' | 'read' | 'archive'): Promise<boolean>;
	/** Native GitHub Actions authenticated exact head/run attempt and actual
	 * test artifact parser. No caller supplied counts, status, waiver or SLA. */
	readRun(
		p: Principal,
		input: Input,
	): Promise<{ evidence: CiRunEvidence; signature: string } | null>;
	readPolicy(p: Principal, repo: string, id: string): Promise<CiGatePolicy | null>;
	resolveSigner(p: Principal, keyId: string): Promise<KeyObject | null>;
}
export class CiRegressionError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CiRegressionError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new CiRegressionError(status, code, message);
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_ci_evidence_f15');
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const row = (
		await db.query<Row>(
			`SELECT id,tenant_id,repository_ref,head_sha,run_id,attempt,policy_json,eval_json,evidence_json,evidence_signature,evidence_digest,archived,version FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!row) throw fail('CI_EVIDENCE_NOT_FOUND', 'CI snapshot not found.', 404);
	return row;
}
function dto(r: Row) {
	return {
		id: r.id,
		repositoryRef: r.repository_ref,
		headSha: r.head_sha,
		runId: r.run_id,
		attempt: r.attempt,
		policyId: r.policy_json.policyId,
		evidenceDigest: r.evidence_digest,
		archived: r.archived,
		version: r.version,
		evaluation: { ...r.eval_json },
	};
}
export class CiRegressionService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: CiRegressionAuthority,
	) {}
	private async authorize(p: Principal, repo: string, action: 'capture' | 'read' | 'archive') {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		Ref.parse(repo);
		if (!Object.is(await this.authority.authorize(p, repo, action), true))
			throw fail('CI_ACCESS_DENIED', 'CI repository access denied.', 403);
	}
	private async verifyStored(p: Principal, row: Row) {
		const signer = await this.authority.resolveSigner(p, row.evidence_json.keyId);
		if (!signer || row.tenant_id !== p.tenantId || row.attempt !== row.evidence_json.attempt)
			throw fail('CI_EVIDENCE_INTEGRITY_FAILED', 'Historical CI evidence inconsistent.');
		verifyCiEvidence(
			row.evidence_json,
			{
				tenantId: p.tenantId,
				repositoryRef: row.repository_ref,
				headSha: row.head_sha,
				runId: row.run_id,
			},
			row.evidence_signature,
			signer,
		);
		if (
			(row.evidence_json.policyDigest !== undefined &&
				row.evidence_json.policyDigest !== ciDigest(row.policy_json)) ||
			(row.evidence_json.workflowPinDigest !== undefined &&
				row.evidence_json.workflowPinDigest !== row.policy_json.revision)
		)
			throw fail('CI_EVIDENCE_INTEGRITY_FAILED', 'Historical CI policy evidence inconsistent.');
		const digest = ciDigest({
			evidence: row.evidence_json,
			signature: row.evidence_signature,
			policy: row.policy_json,
		});
		if (
			digest !== row.evidence_digest ||
			ciDigest(evaluateCiGate(row.policy_json, row.evidence_json)) !== ciDigest(row.eval_json)
		)
			throw fail('CI_EVIDENCE_INTEGRITY_FAILED', 'Historical CI evaluation inconsistent.');
	}
	async list(p: Principal, repo: string, limit = 25, offset = 0) {
		await this.authorize(p, repo, 'read');
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(offset) ||
			offset < 0 ||
			offset > 1000000
		)
			throw fail('INVALID_PAGE', 'Invalid CI evidence page.', 400);
		const ids = await this.db.query<{ id: string }>(
			`SELECT id FROM ${table(this.db)} WHERE tenant_id=$1 AND repository_ref=$2
			ORDER BY (evidence_json->>'startedAtMs')::bigint DESC,attempt DESC,id LIMIT $3 OFFSET $4`,
			[p.tenantId, repo, limit, offset],
		);
		const result: Array<ReturnType<typeof dto>> = [];
		for (const { id } of ids.rows) {
			const row = await read(this.db, p, id);
			await this.verifyStored(p, row);
			result.push(dto(row));
		}
		await this.authorize(p, repo, 'read');
		return result;
	}
	async create(p: Principal, key: string, raw: unknown) {
		const i = CreateCiSuiteRunSchema.parse(raw);
		await this.authorize(p, i.repositoryRef, 'capture');
		const [signed, policy] = await Promise.all([
			this.authority.readRun(p, i),
			this.authority.readPolicy(p, i.repositoryRef, i.policyId),
		]);
		if (!signed || !policy || policy.policyId !== i.policyId)
			throw fail('CI_EVIDENCE_UNAVAILABLE', 'Authenticated run or policy unavailable.', 503);
		const signer = await this.authority.resolveSigner(p, signed.evidence.keyId);
		if (!signer) throw fail('CI_SIGNER_UNAVAILABLE', 'Hosted evidence signer unavailable.', 503);
		verifyCiEvidence(
			signed.evidence,
			{ tenantId: p.tenantId, repositoryRef: i.repositoryRef, headSha: i.headSha, runId: i.runId },
			signed.signature,
			signer,
		);
		if (
			(signed.evidence.policyDigest !== undefined &&
				signed.evidence.policyDigest !== ciDigest(policy)) ||
			(signed.evidence.workflowPinDigest !== undefined &&
				signed.evidence.workflowPinDigest !== policy.revision)
		)
			throw fail('CI_POLICY_MISMATCH', 'Exact hosted CI policy changed.');
		const evaluation = evaluateCiGate(policy, signed.evidence),
			evidenceDigest = ciDigest({ evidence: signed.evidence, signature: signed.signature, policy });
		const result = await this.coordinator.execute(
			{ ...p, operation: 'f15.capture', idempotencyKey: key, request: { ...i, evidenceDigest } },
			async (db) => {
				await this.authorize(p, i.repositoryRef, 'capture');
				// Equal immutable snapshots from different keys/actors converge without deleting historical observations.
				await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [
					p.tenantId + ':f15:' + evidenceDigest,
				]);
				const prior = await db.query<{ id: string }>(
					`SELECT id FROM ${table(db)} WHERE tenant_id=$1 AND evidence_digest=$2 ORDER BY id LIMIT 1`,
					[p.tenantId, evidenceDigest],
				);
				if (prior.rows[0]) {
					const row = await read(db, p, prior.rows[0].id);
					await this.verifyStored(p, row);
					return dto(row);
				}
				const id = randomUUID(),
					inserted = await db.query<Row>(
						`INSERT INTO ${table(db)}(id,tenant_id,repository_ref,head_sha,run_id,attempt,policy_json,eval_json,evidence_json,evidence_signature,evidence_digest)
			 VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9::jsonb,$10,$11) RETURNING *`,
						[
							id,
							p.tenantId,
							i.repositoryRef,
							i.headSha,
							i.runId,
							signed.evidence.attempt,
							canonicalNrj8nJson(policy),
							canonicalNrj8nJson(evaluation),
							canonicalNrj8nJson(signed.evidence),
							signed.signature,
							evidenceDigest,
						],
					);
				const r = inserted.rows[0];
				if (!r) throw Error('CI snapshot insert failed.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F15',
					entityId: id,
					action: evaluation.status,
					latencyMs: 0,
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f15:' + id,
					topic: CI_REGRESSION_EVENT_TYPE,
					payload: {
						id,
						headSha: i.headSha,
						runId: i.runId,
						status: evaluation.status,
						gatePassed: evaluation.gatePassed,
						evidenceDigest,
					},
				});
				return dto(r);
			},
		);
		const persisted = await read(this.db, p, result.result.id);
		await this.authorize(p, persisted.repository_ref, 'capture');
		await this.verifyStored(p, persisted);
		return result;
	}
	async getById(p: Principal, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.authorize(p, r.repository_ref, 'read');
		await this.verifyStored(p, r);
		return dto(r);
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const i = UpdateCiSuiteRunSchema.parse(raw),
			visible = await read(this.db, p, id);
		await this.authorize(p, visible.repository_ref, 'archive');
		await this.verifyStored(p, visible);
		return await this.coordinator.execute(
			{ ...p, operation: 'f15.archive', idempotencyKey: key, request: { id, ...i } },
			async (db) => {
				const r = await read(db, p, id, true);
				await this.authorize(p, r.repository_ref, 'archive');
				await this.verifyStored(p, r);
				if (r.archived || r.version !== i.version)
					throw fail('CI_EVIDENCE_IMMUTABLE', 'Snapshot already archived or changed.');
				const saved = (
					await db.query<Row>(
						`UPDATE ${table(db)} SET archived=true,version=version+1 WHERE tenant_id=$1 AND id=$2 RETURNING *`,
						[p.tenantId, id],
					)
				).rows[0];
				if (!saved) throw Error('CI archive failed.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F15',
					entityId: id,
					action: 'archive',
					latencyMs: 0,
				});
				return dto(saved);
			},
		);
	}
}
export { evaluateCiGate };
