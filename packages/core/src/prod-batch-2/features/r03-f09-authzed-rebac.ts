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
	buildScopedRebacRequest,
	denyRebac,
	evaluateRebac,
	type RebacPrincipal,
	type RebacTarget,
	type RemoteRebacCheckFn,
} from './r03-f09-rebac-decision';

const identity = z
	.string()
	.min(1)
	.max(128)
	.refine((value) => !value.includes('\0') && Buffer.byteLength(value, 'utf8') <= 128);
const schemaName = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/);
export const RebacTargetSchema = z
	.object({ resourceType: schemaName, resourceId: identity, relation: schemaName })
	.strict();
export const CreateRebacPolicySchema = RebacTargetSchema.extend({
	subjectId: identity,
	effect: z.enum(['allow', 'deny']),
}).strict();
export const UpdateRebacPolicySchema = z
	.object({
		version: z.number().int().min(1).max(2_147_483_646),
		effect: z.enum(['allow', 'deny']),
	})
	.strict();
export type CreateRebacPolicyInput = z.input<typeof CreateRebacPolicySchema>;
export type UpdateRebacPolicyInput = z.input<typeof UpdateRebacPolicySchema>;
export type RebacPolicyEffect = 'allow' | 'deny';
export type RebacEvaluatedDecision = 'ALLOW' | 'DENY';
export type RebacPolicyPayload = z.infer<typeof CreateRebacPolicySchema>;
export type RebacPolicyAuthorizer = (
	principal: RebacPrincipal,
	target: RebacTarget,
	subjectId: string,
	action: 'create' | 'update' | 'read',
) => Promise<boolean>;

interface PolicyRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: string;
	version: number;
	payload_json: RebacPolicyPayload;
	audit_checksum: string;
}
export class RebacPolicyError extends Error {
	constructor(
		message: string,
		readonly statusCode = 400,
		readonly code = 'REBAC_POLICY_ERROR',
	) {
		super(message);
		this.name = 'RebacPolicyError';
	}
}
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_reliability_incidents_f09');
const checksum = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');

function assertPolicyIntegrity(row: PolicyRow) {
	const policy = CreateRebacPolicySchema.parse(row.payload_json);
	const state = policy.effect === 'deny' ? 'DENIED' : 'REMOTE_REQUIRED';
	const expected = checksum({
		tenantId: row.tenant_id,
		id: row.id,
		version: row.version,
		...(row.version === 1 ? { input: policy } : { payload: policy }),
		state,
	});
	if (row.status !== state || row.audit_checksum !== expected)
		throw new RebacPolicyError('Policy evidence inconsistent.', 409, 'REBAC_INTEGRITY_FAILED');
}
function dto(row: PolicyRow) {
	assertPolicyIntegrity(row);
	return { id: row.id, version: row.version, status: row.status, policy: { ...row.payload_json } };
}
async function byId(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
	const result = await db.query<PolicyRow>(
		`SELECT id,tenant_id,status,version,payload_json,audit_checksum FROM ${table(db)}
		WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[tenantId, id],
	);
	const row = result.rows[0] ?? null;
	if (row) assertPolicyIntegrity(row);
	return row;
}
async function byTarget(db: SqlQueryExecutor, p: RebacPrincipal, target: RebacTarget) {
	const result = await db.query<PolicyRow>(
		`SELECT id,tenant_id,status,version,payload_json,audit_checksum FROM ${table(db)}
		WHERE tenant_id=$1 AND resource_type=$2 AND resource_id=$3 AND relation=$4 AND subject_id=$5`,
		[p.tenantId, target.resourceType, target.resourceId, target.relation, p.actorId],
	);
	const row = result.rows[0] ?? null;
	if (row) assertPolicyIntegrity(row);
	return row;
}
async function recordMutation(
	db: SqlQueryExecutor,
	p: RebacPrincipal,
	row: PolicyRow,
	action: string,
) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F09',
		entityId: row.id,
		action,
		latencyMs: 0,
	});
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f09:' + row.id + ':' + row.version,
		topic: 'com.kestrel.r03.r22_authzed_rebac_tenant_isolation.v1',
		payload: {
			policyId: row.id,
			version: row.version,
			effect: row.payload_json.effect,
			resourceType: row.payload_json.resourceType,
			resourceId: row.payload_json.resourceId,
			relation: row.payload_json.relation,
			subjectId: row.payload_json.subjectId,
		},
	});
}

/** Local restrictions are not grants in SpiceDB. An allow is possible only
 * if both local restriction and fresh authoritative fully-consistent remote
 * decision permit the authenticated actor. No synthetic ZedToken or fallback allow. */
export class AuthzedRebacService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly canManage: RebacPolicyAuthorizer,
		private readonly remote: RemoteRebacCheckFn | null,
		private readonly canCheck?: (
			principal: RebacPrincipal,
			target: RebacTarget,
		) => Promise<boolean>,
	) {}

	private async requireManagement(
		p: RebacPrincipal,
		policy: RebacPolicyPayload,
		action: 'create' | 'update' | 'read',
	) {
		buildScopedRebacRequest(p, policy);
		if (!(await this.canManage(p, policy, policy.subjectId, action)))
			throw new RebacPolicyError('Policy access denied.', 403, 'REBAC_POLICY_DENIED');
	}

	async create(p: RebacPrincipal, idempotencyKey: string, raw: unknown) {
		const input = CreateRebacPolicySchema.parse(raw);
		await this.requireManagement(p, input, 'create');
		return await this.coordinator.execute(
			{ ...p, operation: 'f09.create', idempotencyKey, request: { ...input } },
			async (db) => {
				await this.requireManagement(p, input, 'create');
				const id = randomUUID();
				const state = input.effect === 'deny' ? 'DENIED' : 'REMOTE_REQUIRED';
				const result = await db.query<PolicyRow>(
					`INSERT INTO ${table(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum)
				 VALUES($1,$2,$3,$4,$5::jsonb,$6) ON CONFLICT(tenant_id,resource_type,resource_id,relation,subject_id) DO NOTHING
				 RETURNING id,tenant_id,status,version,payload_json,audit_checksum`,
					[
						id,
						p.tenantId,
						id,
						state,
						canonicalNrj8nJson(input),
						checksum({ tenantId: p.tenantId, id, version: 1, input, state }),
					],
				);
				if (!result.rows[0])
					throw new RebacPolicyError(
						'Policy restriction already exists.',
						409,
						'REBAC_POLICY_EXISTS',
					);
				await recordMutation(db, p, result.rows[0], 'rebac_policy_created');
				return dto(result.rows[0]);
			},
		);
	}

	async list(p: RebacPrincipal, limit = 25, offset = 0) {
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(offset) ||
			offset < 0 ||
			offset > 1000000
		)
			throw new RebacPolicyError('Invalid policy pagination.');
		const rows = await this.db.query<PolicyRow>(
			`SELECT id,tenant_id,status,version,payload_json,audit_checksum FROM ${table(this.db)}
			WHERE tenant_id=$1 ORDER BY updated_at DESC,id DESC LIMIT $2 OFFSET $3`,
			[p.tenantId, limit, offset],
		);
		const result: Array<ReturnType<typeof dto>> = [];
		for (const row of rows.rows) {
			if (await this.canManage(p, row.payload_json, row.payload_json.subjectId, 'read'))
				result.push(dto(row));
		}
		return result;
	}

	async getById(p: RebacPrincipal, id: string) {
		const row = await byId(this.db, p.tenantId, id);
		if (!row) return null;
		await this.requireManagement(p, row.payload_json, 'read');
		return dto(row);
	}

	async update(p: RebacPrincipal, id: string, idempotencyKey: string, raw: unknown) {
		const input = UpdateRebacPolicySchema.parse(raw);
		const visible = await byId(this.db, p.tenantId, id);
		if (!visible) return null;
		await this.requireManagement(p, visible.payload_json, 'update');
		return await this.coordinator.execute(
			{ ...p, operation: 'f09.update', idempotencyKey, request: { id, ...input } },
			async (db) => {
				const row = await byId(db, p.tenantId, id, true);
				if (!row || row.version !== input.version)
					throw new RebacPolicyError('Policy version changed.', 409, 'VERSION_CONFLICT');
				const payload = { ...row.payload_json, effect: input.effect };
				await this.requireManagement(p, payload, 'update');
				const state = input.effect === 'deny' ? 'DENIED' : 'REMOTE_REQUIRED';
				const result = await db.query<PolicyRow>(
					`UPDATE ${table(db)} SET status=$3,payload_json=$4::jsonb,audit_checksum=$5,version=version+1,updated_at=clock_timestamp()
				 WHERE tenant_id=$1 AND id=$2 AND version=$6 RETURNING id,tenant_id,status,version,payload_json,audit_checksum`,
					[
						p.tenantId,
						id,
						state,
						canonicalNrj8nJson(payload),
						checksum({ tenantId: p.tenantId, id, version: row.version + 1, payload, state }),
						row.version,
					],
				);
				if (!result.rows[0])
					throw new RebacPolicyError('Policy version changed.', 409, 'VERSION_CONFLICT');
				await recordMutation(db, p, result.rows[0], 'rebac_policy_updated');
				return dto(result.rows[0]);
			},
		);
	}

	/** Explicit restrictive revoke, retaining policy history and deny-by-default. */
	async remove(p: RebacPrincipal, id: string, idempotencyKey: string, version: number) {
		return await this.update(p, id, idempotencyKey, { version, effect: 'deny' });
	}

	async check(p: RebacPrincipal, raw: unknown) {
		const target = RebacTargetSchema.parse(raw);
		buildScopedRebacRequest(p, target);
		const before = await byTarget(this.db, p, target);
		const nativeAllowed = async () => !this.canCheck || (await this.canCheck(p, target));
		let decision = (await nativeAllowed())
			? await evaluateRebac(p, target, before?.payload_json.effect ?? null, this.remote)
			: denyRebac('local_denied');
		if (decision.decision === 'ALLOW') {
			const after = await byTarget(this.db, p, target);
			if (
				!before ||
				!after ||
				before.id !== after.id ||
				before.version !== after.version ||
				after.payload_json.effect !== 'allow' ||
				!(await nativeAllowed())
			) {
				decision = denyRebac('policy_changed');
			}
		}
		// Audit is required before releasing a decision. A failed audit throws,
		// never returns a permissive result.
		await new PostgresUsageLedgerRepository(this.db).append({
			...p,
			featureId: 'R03-F09',
			entityId: before?.id ?? checksum({ tenantId: p.tenantId, target }),
			action: decision.decision === 'ALLOW' ? 'rebac_allowed' : 'rebac_denied',
			latencyMs: 0,
		});
		if (decision.decision === 'ALLOW') {
			const latest = await byTarget(this.db, p, target);
			if (
				!before ||
				!latest ||
				latest.version !== before.version ||
				latest.id !== before.id ||
				latest.payload_json.effect !== 'allow' ||
				!(await nativeAllowed())
			) {
				await new PostgresUsageLedgerRepository(this.db).append({
					...p,
					featureId: 'R03-F09',
					entityId: before?.id ?? checksum({ tenantId: p.tenantId, target }),
					action: 'rebac_denied_after_recheck',
					latencyMs: 0,
				});
				return denyRebac('policy_changed');
			}
		}
		return decision;
	}
}

export {
	buildScopedRebacRequest,
	evaluateRebac,
	validateRebacReceipt,
} from './r03-f09-rebac-decision';
export type {
	RebacPrincipal,
	RebacTarget,
	RemoteRebacCheckFn,
	RemoteRebacReceipt,
	RemoteRebacCheckInput,
	RebacDecision,
} from './r03-f09-rebac-decision';
