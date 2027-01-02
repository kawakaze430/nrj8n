import { createHash, randomBytes, randomUUID } from 'node:crypto';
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
	evaluateStickyBucket,
	matchesAudiences,
	validateFlagVariants,
	type FlagVariant,
	type FlagBucketAlgorithm,
} from './r03-f25-sticky-bucket';

export const FEATURE_FLAGS_EVENT_TYPE =
	'com.kestrel.r03.r16_feature_flags_controlled_rollout_sdk.v1';
const flagKey = z.string().regex(/^[a-z0-9_.-]{2,128}$/);
const audiences = z
	.array(z.string().regex(/^[a-zA-Z0-9_.:-]{1,128}$/))
	.max(32)
	.refine((a) => new Set(a).size === a.length);
export const FlagVariantSchema = z
	.object({
		key: z.string().regex(/^[a-zA-Z0-9_.-]{1,64}$/),
		weightPercent: z.number().int().min(0).max(100),
	})
	.strict();
export const CreateFeatureFlagSchema = z
	.object({
		flagKey,
		rolloutPercent: z.number().int().min(0).max(100),
		variants: z.array(FlagVariantSchema).min(1).max(8),
		requiredAudiences: audiences.default([]),
	})
	.strict();
export const UpdateFeatureFlagSchema = z.discriminatedUnion('action', [
	z
		.object({
			action: z.literal('configure'),
			version: z.number().int().min(1).max(2_147_483_646),
			rolloutPercent: z.number().int().min(0).max(100),
			requiredAudiences: audiences,
		})
		.strict(),
	z
		.object({
			action: z.enum(['pause', 'kill', 'resume', 'archive']),
			version: z.number().int().min(1).max(2_147_483_646),
		})
		.strict(),
]);
export type CreateFeatureFlagInput = z.input<typeof CreateFeatureFlagSchema>;
export type UpdateFeatureFlagInput = z.input<typeof UpdateFeatureFlagSchema>;
type Principal = { tenantId: string; actorId: string };
type Action =
	| 'create'
	| 'configure'
	| 'pause'
	| 'kill'
	| 'resume'
	| 'archive'
	| 'read'
	| 'evaluate';
export type FeatureFlagAuthorizer = (
	principal: Principal,
	flag: string,
	action: Action,
) => Promise<boolean>;
export type FeatureFlagAudienceProvider = (principal: Principal) => Promise<string[]>;
type FlagStatus = 'active' | 'paused' | 'killed' | 'archived';
export interface FeatureFlagPayload {
	flagKey: string;
	rolloutPercent: number;
	salt: string;
	variants: FlagVariant[];
	requiredAudiences: string[];
	algorithm?: FlagBucketAlgorithm;
}
interface FlagRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: FlagStatus;
	version: number;
	payload_json: FeatureFlagPayload;
	audit_checksum: string;
}
export class FeatureFlagError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'FeatureFlagError';
	}
}
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_experiment_assignments_f25');
const checksum = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
const StoredFlagSchema = CreateFeatureFlagSchema.extend({
	salt: z.string().regex(/^[a-f0-9]{64}$/),
	algorithm: z.enum(['sha256-v1', 'murmur3-x86-32-v1']).optional(),
}).strict();
function assertIntegrity(row: FlagRow) {
	const parsed = StoredFlagSchema.safeParse(row.payload_json);
	if (!parsed.success) throw new FeatureFlagError(503, 'FLAG_CORRUPT', 'Stored flag is invalid.');
	try {
		validateFlagVariants(parsed.data.variants);
	} catch {
		throw new FeatureFlagError(503, 'FLAG_CORRUPT', 'Stored flag weights are invalid.');
	}
	const common = {
		id: row.id,
		tenantId: row.tenant_id,
		payload: row.payload_json,
		version: row.version,
	};
	// Prior unmerged revisions used state on updates; retain existing assignments and verify either exact historical digest.
	if (
		![
			checksum({ ...common, status: row.status }),
			checksum({ ...common, state: row.status }),
		].includes(row.audit_checksum)
	)
		throw new FeatureFlagError(503, 'FLAG_CORRUPT', 'Stored flag digest mismatch.');
}
function dto(row: FlagRow) {
	assertIntegrity(row);
	const { flagKey: key, rolloutPercent, variants, requiredAudiences } = row.payload_json;
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		flagKey: key,
		rolloutPercent,
		variants: variants.map(({ key, weightPercent }) => ({ key, weightPercent })),
		requiredAudiences,
		algorithm: row.payload_json.algorithm ?? 'sha256-v1',
	};
}
async function findId(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
	const result = await db.query<FlagRow>(
		`SELECT id,tenant_id,status,version,payload_json,audit_checksum FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[tenantId, id],
	);
	return result.rows[0] ?? null;
}
async function findKey(db: SqlQueryExecutor, tenantId: string, key: string) {
	const result = await db.query<FlagRow>(
		`SELECT id,tenant_id,status,version,payload_json,audit_checksum FROM ${table(db)} WHERE tenant_id=$1 AND flag_key=$2`,
		[tenantId, key],
	);
	return result.rows[0] ?? null;
}
async function recordMutation(
	db: SqlQueryExecutor,
	p: Principal,
	row: FlagRow,
	action: string,
	started: number,
) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F25',
		entityId: row.id,
		action,
		latencyMs: Math.max(0, Math.round(performance.now() - started)),
	});
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f25:' + row.id + ':' + row.version,
		topic: FEATURE_FLAGS_EVENT_TYPE,
		payload: {
			flagId: row.id,
			flagKey: row.payload_json.flagKey,
			version: row.version,
			status: row.status,
			rolloutPercent: row.payload_json.rolloutPercent,
		},
	});
}
function disabled(reason: string, version: number | null = null) {
	return { enabled: false, variant: null, reason, version };
}

/** The database is the authoritative rollout/kill-switch source. No cached
 * permissive fallback, fabricated provider sync, or caller-selected identity. */
export class FeatureFlagService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: FeatureFlagAuthorizer,
		private readonly resolveAudiences: FeatureFlagAudienceProvider,
	) {}
	private async requireAccess(p: Principal, key: string, action: Action) {
		if (!p.tenantId || !p.actorId || !(await this.authorize(p, key, action)))
			throw new FeatureFlagError(403, 'FLAG_ACCESS_DENIED', 'Flag access denied.');
	}
	async create(p: Principal, idempotencyKey: string, raw: unknown) {
		const started = performance.now();
		const input = CreateFeatureFlagSchema.parse(raw);
		validateFlagVariants(input.variants);
		await this.requireAccess(p, input.flagKey, 'create');
		return await this.coordinator.execute(
			{ ...p, operation: 'f25.create', idempotencyKey, request: { ...input } },
			async (db) => {
				await this.requireAccess(p, input.flagKey, 'create');
				const id = randomUUID(),
					payload = {
						...input,
						salt: randomBytes(32).toString('hex'),
						algorithm: 'murmur3-x86-32-v1' as const,
					};
				// Flags start paused; activation is a distinct authorized operation.
				const created = await db.query<FlagRow>(
					`INSERT INTO ${table(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum)
				 VALUES($1,$2,$3,'paused',$4::jsonb,$5) ON CONFLICT(tenant_id,flag_key) DO NOTHING
				 RETURNING id,tenant_id,status,version,payload_json,audit_checksum`,
					[
						id,
						p.tenantId,
						id,
						canonicalNrj8nJson(payload),
						checksum({ id, tenantId: p.tenantId, payload, status: 'paused', version: 1 }),
					],
				);
				if (!created.rows[0])
					throw new FeatureFlagError(409, 'FLAG_EXISTS', 'Flag key already exists.');
				await recordMutation(db, p, created.rows[0], 'flag_created', started);
				return dto(created.rows[0]);
			},
		);
	}
	async getById(p: Principal, id: string) {
		const row = await findId(this.db, p.tenantId, id);
		if (!row) return null;
		await this.requireAccess(p, row.payload_json.flagKey, 'read');
		return dto(row);
	}
	async list(p: Principal, limit = 50, offset = 0) {
		if (
			!p.tenantId ||
			!p.actorId ||
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 200 ||
			!Number.isSafeInteger(offset) ||
			offset < 0
		)
			throw new FeatureFlagError(400, 'FLAG_PAGE_INVALID', 'Invalid flag page.');
		const { rows } = await this.db.query<FlagRow>(
			`SELECT id,tenant_id,status,version,payload_json,audit_checksum FROM ${table(this.db)}
			WHERE tenant_id=$1 ORDER BY updated_at DESC,id LIMIT $2 OFFSET $3`,
			[p.tenantId, limit, offset],
		);
		const allowed = await Promise.all(
			rows.map(async (row) => ({
				row,
				allowed: await this.authorize(p, row.payload_json.flagKey, 'read'),
			})),
		);
		return allowed.filter((x) => x.allowed).map((x) => dto(x.row));
	}
	async update(p: Principal, id: string, idempotencyKey: string, raw: unknown) {
		const started = performance.now();
		const input = UpdateFeatureFlagSchema.parse(raw);
		const visible = await findId(this.db, p.tenantId, id);
		if (!visible) return null;
		await this.requireAccess(p, visible.payload_json.flagKey, input.action);
		return await this.coordinator.execute(
			{ ...p, operation: 'f25.update', idempotencyKey, request: { id, ...input } },
			async (db) => {
				const row = await findId(db, p.tenantId, id, true);
				if (!row || row.version !== input.version)
					throw new FeatureFlagError(409, 'VERSION_CONFLICT', 'Flag version changed.');
				assertIntegrity(row);
				await this.requireAccess(p, row.payload_json.flagKey, input.action);
				if (row.status === 'archived')
					throw new FeatureFlagError(409, 'FLAG_ARCHIVED', 'Archived flag is terminal.');
				let state: FlagStatus = row.status;
				let payload = row.payload_json;
				switch (input.action) {
					case 'configure':
						payload = {
							...payload,
							rolloutPercent: input.rolloutPercent,
							requiredAudiences: input.requiredAudiences,
						};
						break;
					case 'pause':
						if (state === 'killed')
							throw new FeatureFlagError(
								409,
								'FLAG_KILLED',
								'Killed flag requires explicit resume.',
							);
						state = 'paused';
						break;
					case 'kill':
						state = 'killed';
						break;
					case 'resume':
						state = 'active';
						break;
					case 'archive':
						state = 'archived';
						break;
				}
				const result = await db.query<FlagRow>(
					`UPDATE ${table(db)} SET payload_json=$3::jsonb,status=$4,audit_checksum=$5,version=version+1,updated_at=clock_timestamp()
				WHERE tenant_id=$1 AND id=$2 AND version=$6 RETURNING id,tenant_id,status,version,payload_json,audit_checksum`,
					[
						p.tenantId,
						id,
						canonicalNrj8nJson(payload),
						state,
						checksum({
							id,
							tenantId: p.tenantId,
							payload,
							status: state,
							version: row.version + 1,
						}),
						row.version,
					],
				);
				if (!result.rows[0])
					throw new FeatureFlagError(409, 'VERSION_CONFLICT', 'Flag version changed.');
				await recordMutation(db, p, result.rows[0], 'flag_' + input.action, started);
				return dto(result.rows[0]);
			},
		);
	}
	async delete(p: Principal, id: string, idempotencyKey: string, version: number) {
		return await this.update(p, id, idempotencyKey, { action: 'archive', version });
	}
	/** Short-lived local policy eligibility. Native host must sign it and bind
	 * the browser to the authenticated actor, not any caller-supplied subject. */
	async sdkPolicyForSubject(p: Principal, rawKey: unknown) {
		const key = flagKey.parse(rawKey);
		try {
			await this.requireAccess(p, key, 'evaluate');
			const row = await findKey(this.db, p.tenantId, key);
			if (!row) return null;
			assertIntegrity(row);
			if (row.status !== 'active' || row.payload_json.algorithm !== 'murmur3-x86-32-v1')
				return null;
			const required = row.payload_json.requiredAudiences,
				current = required.length ? await this.resolveAudiences(p) : [];
			if (
				!Array.isArray(current) ||
				current.length > 10000 ||
				current.some((v) => typeof v !== 'string') ||
				!matchesAudiences(required, current)
			)
				return null;
			await this.requireAccess(p, key, 'evaluate');
			const latest = await findKey(this.db, p.tenantId, key);
			if (
				!latest ||
				latest.id !== row.id ||
				latest.version !== row.version ||
				latest.status !== 'active'
			)
				return null;
			assertIntegrity(latest);
			if (required.length) {
				const fresh = await this.resolveAudiences(p);
				if (
					!Array.isArray(fresh) ||
					fresh.length > 10000 ||
					fresh.some((v) => typeof v !== 'string') ||
					!matchesAudiences(required, fresh)
				)
					return null;
			}
			await this.requireAccess(p, key, 'evaluate');
			const final = await findKey(this.db, p.tenantId, key);
			if (
				!final ||
				final.version !== latest.version ||
				final.status !== 'active' ||
				final.id !== latest.id
			)
				return null;
			assertIntegrity(final);
			return {
				tenantId: p.tenantId,
				actorId: p.actorId,
				flagKey: key,
				salt: latest.payload_json.salt,
				rolloutPercent: latest.payload_json.rolloutPercent,
				variants: latest.payload_json.variants.map((v) => ({ ...v })),
				version: latest.version,
				algorithm: 'murmur3-x86-32-v1' as const,
			};
		} catch {
			return null;
		}
	}
	/** Real SDK evaluation for authenticated subject. Audience values come
	 * from a trusted current membership source; never from caller input. */
	async evaluateForSubject(p: Principal, rawKey: unknown) {
		const key = flagKey.parse(rawKey);
		try {
			await this.requireAccess(p, key, 'evaluate');
			const row = await findKey(this.db, p.tenantId, key);
			if (!row) return disabled('not_available');
			assertIntegrity(row);
			if (row.status !== 'active') return disabled(row.status, row.version);
			const required = row.payload_json.requiredAudiences;
			const current = required.length ? await this.resolveAudiences(p) : [];
			if (
				!Array.isArray(current) ||
				current.length > 10_000 ||
				current.some((value) => typeof value !== 'string')
			)
				return disabled('not_available');
			if (!matchesAudiences(required, current)) return disabled('not_targeted', row.version);
			const result = evaluateStickyBucket(
				p.tenantId,
				key,
				p.actorId,
				row.payload_json.salt,
				row.payload_json.rolloutPercent,
				false,
				row.payload_json.variants,
				row.payload_json.algorithm ?? 'sha256-v1',
			);
			await this.requireAccess(p, key, 'evaluate');
			const latest = await findKey(this.db, p.tenantId, key);
			// Concurrent kill or policy change cannot be masked by slow targeting.
			if (
				!latest ||
				latest.id !== row.id ||
				latest.version !== row.version ||
				latest.status !== 'active'
			)
				return disabled('changed');
			assertIntegrity(latest);
			if (required.length) {
				const fresh = await this.resolveAudiences(p);
				if (
					!Array.isArray(fresh) ||
					fresh.length > 10000 ||
					fresh.some((v) => typeof v !== 'string') ||
					!matchesAudiences(required, fresh)
				)
					return disabled('not_targeted', row.version);
			}
			await this.requireAccess(p, key, 'evaluate');
			const final = await findKey(this.db, p.tenantId, key);
			if (
				!final ||
				final.id !== row.id ||
				final.version !== row.version ||
				final.status !== 'active'
			)
				return disabled('changed');
			assertIntegrity(final);
			return {
				enabled: result.inRollout,
				variant: result.assignedVariant,
				reason: result.inRollout ? 'assigned' : 'outside_rollout',
				version: row.version,
			};
		} catch {
			return disabled('not_available');
		}
	}
}
export { evaluateStickyBucket, matchesAudiences, validateFlagVariants };
export type { FlagVariant, StickyBucketEvaluation } from './r03-f25-sticky-bucket';
