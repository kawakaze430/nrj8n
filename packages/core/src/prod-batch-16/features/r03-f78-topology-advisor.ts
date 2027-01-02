import { randomUUID, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	PostgresTenantRateLimiter,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { buildCloudEventEnvelope } from '../../prod-batch-1/shared/resilience-and-crypto';
import {
	TopologyKind,
	TopologyScopeSchema,
	TopologyProfileSchema,
	TopologyShadowResultSchema,
	topologyDigest,
	telemetryCohortDigest,
	validateTopologyTelemetry,
	validateTopologyCandidate,
	validateShadowQueue,
	evaluateTopologyShadow,
	validateTopologyPreview,
	type TopologyScope,
	type TopologyProfile,
	type TopologyTelemetry,
	type TopologyCandidate,
	type TopologyShadowQueue,
	type CompletedTopologyShadow,
	type TopologyPreviewReceipt,
} from './r03-f78-topology-evidence';
export const TOPOLOGY_ADVISOR_EVENT_TYPE =
	'com.kestrel.r03.autonomous_self_optimizing_workflow_topology_advisor.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Key = z.string().min(1).max(255);
const Kinds = z
	.array(TopologyKind)
	.min(1)
	.max(4)
	.refine((x) => new Set(x).size === x.length);
export const CreateTopologyAdvisorSchema = z
	.object({ workspaceId: Ref, workflowId: Ref, profileRef: Ref, kinds: Kinds.optional() })
	.strict();
export const UpdateTopologyAdvisorSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('reject') })
	.strict();
export const CreateTopologyScheduleSchema = CreateTopologyAdvisorSchema.extend({
	cadenceMinutes: z.number().int().min(60).max(10080),
}).strict();
export const UpdateTopologyScheduleSchema = z
	.object({ version: z.number().int().positive(), enabled: z.boolean() })
	.strict();
export type CreateTopologyAdvisorInput = z.infer<typeof CreateTopologyAdvisorSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'configure' | 'read' | 'worker';
type Status =
	| 'queued'
	| 'telemetry_verified'
	| 'candidate_registered'
	| 'shadow_queued'
	| 'shadow_rejected'
	| 'shadow_verified'
	| 'git_preview_queued'
	| 'preview_open'
	| 'rejected';
type ActiveStage =
	| 'queued'
	| 'telemetry_verified'
	| 'candidate_registered'
	| 'shadow_queued'
	| 'shadow_verified'
	| 'git_preview_queued';
type Summary = ReturnType<typeof evaluateTopologyShadow>;
const ActiveStageSchema = z.enum([
	'queued',
	'telemetry_verified',
	'candidate_registered',
	'shadow_queued',
	'shadow_verified',
	'git_preview_queued',
]);
export interface TopologyAdvisorAuthority {
	authorize(p: Principal, scope: TopologyScope, action: Action): Promise<boolean>;
	profile(scope: TopologyScope, profileRef: string): Promise<TopologyProfile | null>;
	/** R07 trusted baseline observations only; no raw input payloads. */
	telemetry(
		scope: TopologyScope,
		profile: TopologyProfile,
		operationRef: string,
	): Promise<TopologyTelemetry>;
	/** Native R38 candidate and registered immutable F05 revision proof. */
	candidate(
		scope: TopologyScope,
		profile: TopologyProfile,
		operationRef: string,
		telemetry: TopologyTelemetry,
		kinds: TopologyKind[],
	): Promise<TopologyCandidate>;
	/** Canonical F46 run, exact captured cohort, stub credentials and deny writes. */
	queueShadow(
		scope: TopologyScope,
		operationRef: string,
		telemetry: TopologyTelemetry,
		candidate: TopologyCandidate,
	): Promise<TopologyShadowQueue>;
	shadow(
		scope: TopologyScope,
		queue: TopologyShadowQueue,
	): Promise<{ status: 'pending'; runId: string } | CompletedTopologyShadow>;
	f46Signer(scope: TopologyScope, keyId: string): Promise<KeyObject | null>;
	/** Canonical F53 preview queue/lookup, never a merge or production activation. */
	preview(
		scope: TopologyScope,
		profile: TopologyProfile,
		operationRef: string,
		queue: TopologyShadowQueue,
		summary: Summary,
	): Promise<TopologyPreviewReceipt>;
}
export class TopologyAdvisorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'TopologyAdvisorError';
	}
}
const denied = () =>
	new TopologyAdvisorError(
		403,
		'TOPOLOGY_SCOPE_DENIED',
		'Native topology workflow or profile access denied.',
	);
const conflict = () =>
	new TopologyAdvisorError(
		409,
		'TOPOLOGY_STATE_CONFLICT',
		'Topology proposal or evidence changed.',
	);
const unavailable = () =>
	new TopologyAdvisorError(
		503,
		'TOPOLOGY_NATIVE_UNAVAILABLE',
		'Native telemetry, optimizer, replay or GitOps authority not available.',
	);
const json = (v: unknown) => JSON.parse(canonicalNrj8nJson(v)) as Nrj8nJson;
const equal = (a: unknown, b: unknown) => topologyDigest(a) === topologyDigest(b);
const Topic = 'nrj8n.f78.advance';
type Row = {
	id: string;
	scope_json: TopologyScope;
	profile_json: TopologyProfile;
	profile_digest: string;
	kinds_json: TopologyKind[];
	status: Status;
	version: number;
	telemetry_json: TopologyTelemetry | null;
	candidate_json: TopologyCandidate | null;
	shadow_queue_json: TopologyShadowQueue | null;
	shadow_json: CompletedTopologyShadow | null;
	summary_json: Summary | null;
	preview_json: TopologyPreviewReceipt | null;
};
type ScheduleRow = {
	id: string;
	scope_json: TopologyScope;
	profile_json: TopologyProfile;
	profile_digest: string;
	kinds_json: TopologyKind[];
	cadence_minutes: number;
	next_due_at: Date;
	enabled: boolean;
	version: number;
};
const safeScope = (p: Principal, i: { workspaceId: string; workflowId: string }) =>
	TopologyScopeSchema.parse({
		tenantId: p.tenantId,
		workspaceId: i.workspaceId,
		workflowId: i.workflowId,
		actorId: p.actorId,
	});
function allowedKinds(profile: TopologyProfile, kinds?: TopologyKind[]) {
	const values = kinds ?? profile.allowedKinds;
	if (!values.every((k) => profile.allowedKinds.includes(k))) throw denied();
	return [...values].sort();
}
const view = (row: Row) => ({
	id: row.id,
	scope: row.scope_json,
	status: row.status,
	version: row.version,
	kinds: row.kinds_json,
	telemetry: row.telemetry_json
		? {
				telemetryRef: row.telemetry_json.telemetryRef,
				revisionDigest: row.telemetry_json.activeRevisionDigest,
				observedExecutions: row.telemetry_json.observedExecutions,
				windowStartMs: row.telemetry_json.windowStartMs,
				windowEndMs: row.telemetry_json.windowEndMs,
				hotspots: row.telemetry_json.hotspots,
			}
		: null,
	candidate: row.candidate_json
		? {
				revisionDigest: row.candidate_json.candidateRevisionDigest,
				changes: row.candidate_json.changes,
				optimizerModelRef: row.candidate_json.optimizerModelRef,
			}
		: null,
	shadowRunId: row.shadow_queue_json?.runId ?? null,
	summary: row.summary_json,
	preview: row.preview_json,
});
export class TopologyAdvisorService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly tx: Nrj8nMutationCoordinator,
		private readonly authority: TopologyAdvisorAuthority,
	) {}
	private table(db: SqlQueryExecutor, name: string) {
		return qualifyNrj8nTable(db, name);
	}
	private async allow(p: Principal, s: TopologyScope, action: Action) {
		if (p.tenantId !== s.tenantId || !(await this.authority.authorize(p, s, action)))
			throw denied();
	}
	private async read(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
		Id.parse(id);
		const r = (
			await db.query<Row>(
				`SELECT * FROM ${this.table(db, 'nrj8n_topology_advisor_f78')} WHERE tenant_id=$1 AND id=$2 ${lock ? 'FOR UPDATE' : ''}`,
				[tenantId, id],
			)
		).rows[0];
		if (
			!r ||
			r.scope_json.tenantId !== tenantId ||
			r.profile_digest !== topologyDigest(r.profile_json)
		)
			throw denied();
		return r;
	}
	private async profile(s: TopologyScope, ref: string) {
		const p = await this.authority.profile(s, ref);
		if (!p) throw denied();
		const parsed = TopologyProfileSchema.parse(p);
		if (parsed.profileRef !== ref) throw denied();
		return parsed;
	}
	private async currentProfile(r: Row) {
		const p = await this.profile(r.scope_json, r.profile_json.profileRef);
		if (!equal(p, r.profile_json)) throw conflict();
		return p;
	}
	private async enqueue(db: SqlQueryExecutor, tenantId: string, id: string, stage: ActiveStage) {
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId,
			eventKey: 'f78:' + id + ':' + stage,
			topic: Topic,
			payload: { id, stage },
		});
	}
	private async event(
		db: SqlQueryExecutor,
		p: Principal,
		id: string,
		kind: string,
		detail: Nrj8nJson,
	) {
		const started = Date.now(),
			event = buildCloudEventEnvelope({
				type: TOPOLOGY_ADVISOR_EVENT_TYPE,
				source: '/nrj8n/topology-advisor',
				subject: id,
				tenantId: p.tenantId,
				data: { kind, detail },
			});
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: 'f78:audit:' + id + ':' + kind + ':' + topologyDigest(detail),
			topic: TOPOLOGY_ADVISOR_EVENT_TYPE,
			payload: json(event),
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F78',
			entityId: id,
			action: kind,
			latencyMs: Math.max(0, Date.now() - started),
		});
	}
	async create(p: Principal, key: string, raw: unknown) {
		Key.parse(key);
		const i = CreateTopologyAdvisorSchema.parse(raw),
			scope = safeScope(p, i);
		await this.allow(p, scope, 'configure');
		const profile = await this.profile(scope, i.profileRef),
			kinds = allowedKinds(profile, i.kinds),
			rate = await new PostgresTenantRateLimiter(this.db, {
				capacity: 60,
				refillPerSecond: 1,
			}).consume(p.tenantId, 'f78:create');
		if (!rate.allowed)
			throw new TopologyAdvisorError(
				429,
				'TOPOLOGY_RATE_LIMIT',
				'Topology proposal capacity exceeded.',
			);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f78.create',
				idempotencyKey: key,
				request: json({ scope, profileRef: i.profileRef, kinds }),
			},
			async (db) => {
				const id = randomUUID(),
					inserted = await db.query(
						`INSERT INTO ${this.table(db, 'nrj8n_topology_advisor_f78')}(tenant_id,id,scope_json,profile_json,profile_digest,kinds_json,status,version) VALUES($1,$2,$3::jsonb,$4::jsonb,$5,$6::jsonb,'queued',1) ON CONFLICT DO NOTHING RETURNING id`,
						[
							p.tenantId,
							id,
							canonicalNrj8nJson(scope),
							canonicalNrj8nJson(profile),
							topologyDigest(profile),
							canonicalNrj8nJson(kinds),
						],
					);
				if (inserted.rowCount !== 1) throw conflict();
				await this.enqueue(db, p.tenantId, id, 'queued');
				await this.event(db, p, id, 'proposal_queued', { workflowId: scope.workflowId, kinds });
				return { id, status: 'queued', version: 1 };
			},
		);
	}
	async getById(p: Principal, id: string) {
		const r = await this.read(this.db, p.tenantId, id);
		await this.allow(p, r.scope_json, 'read');
		return view(r);
	}
	async list(p: Principal, workspaceId: string, workflowId: string, limit = 20) {
		Ref.parse(workspaceId);
		Ref.parse(workflowId);
		if (!Number.isInteger(limit) || limit < 1 || limit > 50) throw denied();
		const scope = safeScope(p, { workspaceId, workflowId });
		await this.allow(p, scope, 'read');
		const rows = (
			await this.db.query<Row>(
				`SELECT * FROM ${this.table(this.db, 'nrj8n_topology_advisor_f78')} WHERE tenant_id=$1 AND scope_json->>'workspaceId'=$2 AND scope_json->>'workflowId'=$3 ORDER BY created_at DESC,id LIMIT $4`,
				[p.tenantId, workspaceId, workflowId, limit],
			)
		).rows;
		return rows.map(view);
	}
	async update(p: Principal, key: string, id: string, raw: unknown) {
		Key.parse(key);
		const i = UpdateTopologyAdvisorSchema.parse(raw),
			r = await this.read(this.db, p.tenantId, id);
		await this.allow(p, r.scope_json, 'configure');
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f78.reject',
				idempotencyKey: key,
				request: json({ id, i }),
			},
			async (db) => {
				const current = await this.read(db, p.tenantId, id, true);
				if (
					current.version !== i.version ||
					current.status === 'rejected' ||
					current.status === 'shadow_rejected'
				)
					throw conflict();
				await db.query(
					`UPDATE ${this.table(db, 'nrj8n_topology_advisor_f78')} SET status='rejected',version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id],
				);
				await this.event(db, p, id, 'proposal_rejected_locally', {
					version: i.version + 1,
					externalPreviewMayExist:
						current.preview_json !== null || current.status === 'shadow_verified',
				});
				return { id, status: 'rejected', version: i.version + 1 };
			},
		);
	}
	private op(r: Row, stage: string) {
		return topologyDigest(['f78', r.scope_json, r.id, stage]);
	}
	private async readCompletedShadow(r: Row) {
		if (!r.telemetry_json || !r.shadow_queue_json) throw conflict();
		const raw = TopologyShadowResultSchema.parse(
			await this.authority.shadow(r.scope_json, r.shadow_queue_json),
		);
		if (raw.runId !== r.shadow_queue_json.runId) throw conflict();
		if (raw.status === 'pending') return null;
		const keys = new Map<string, KeyObject>();
		for (const id of new Set(raw.cases.map((c) => c.receipt.signerKeyId))) {
			const key = await this.authority.f46Signer(r.scope_json, id);
			if (!key) throw unavailable();
			keys.set(id, key);
		}
		const summary = evaluateTopologyShadow(raw, r.telemetry_json, r.shadow_queue_json, (id) =>
			keys.get(id),
		);
		return { raw, summary };
	}
	private async prepare(r: Row, stage: ActiveStage) {
		const profile = await this.currentProfile(r);
		switch (stage) {
			case 'queued': {
				const raw = await this.authority.telemetry(r.scope_json, profile, this.op(r, stage)),
					telemetry = validateTopologyTelemetry(raw, r.scope_json);
				return { kind: 'telemetry' as const, telemetry };
			}
			case 'telemetry_verified': {
				if (!r.telemetry_json) throw conflict();
				const op = this.op(r, stage),
					raw = await this.authority.candidate(
						r.scope_json,
						profile,
						op,
						r.telemetry_json,
						r.kinds_json,
					);
				const candidate = validateTopologyCandidate(raw, r.telemetry_json, op, r.kinds_json);
				if (candidate.optimizerModelRef !== profile.optimizerModelRef) throw conflict();
				return { kind: 'candidate' as const, candidate };
			}
			case 'candidate_registered': {
				if (!r.telemetry_json || !r.candidate_json) throw conflict();
				const op = this.op(r, stage),
					raw = await this.authority.queueShadow(
						r.scope_json,
						op,
						r.telemetry_json,
						r.candidate_json,
					);
				return {
					kind: 'shadow-queue' as const,
					queue: validateShadowQueue(raw, r.telemetry_json, r.candidate_json, op),
				};
			}
			case 'shadow_queued': {
				const measured = await this.readCompletedShadow(r);
				return measured ? { kind: 'shadow' as const, ...measured } : null;
			}
			case 'shadow_verified':
			case 'git_preview_queued': {
				if (!r.shadow_queue_json || !r.summary_json || !r.summary_json.passes) throw conflict();
				const op = this.op(r, 'preview'),
					raw = await this.authority.preview(
						r.scope_json,
						profile,
						op,
						r.shadow_queue_json,
						r.summary_json,
					),
					receipt = validateTopologyPreview(raw, r.shadow_queue_json, r.summary_json, op);
				if (receipt.status === 'preview_open' && receipt.repository !== profile.gitRepository)
					throw conflict();
				if (r.preview_json && r.preview_json.previewId !== receipt.previewId) throw conflict();
				if (stage === 'git_preview_queued' && receipt.status === 'queued') return null;
				return { kind: 'preview' as const, receipt };
			}
		}
	}
	private async settle(
		db: SqlQueryExecutor,
		worker: Principal,
		r: Row,
		prepared: NonNullable<Awaited<ReturnType<TopologyAdvisorService['prepare']>>>,
	) {
		const table = this.table(db, 'nrj8n_topology_advisor_f78'),
			keys = [worker.tenantId, r.id];
		let next: Status, detail: Nrj8nJson;
		switch (prepared.kind) {
			case 'telemetry':
				next = 'telemetry_verified';
				await db.query(
					`UPDATE ${table} SET telemetry_json=$3::jsonb,status=$4,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[...keys, canonicalNrj8nJson(prepared.telemetry), next],
				);
				detail = {
					telemetryDigest: topologyDigest(prepared.telemetry),
					cohortDigest: telemetryCohortDigest(prepared.telemetry),
					observedExecutions: prepared.telemetry.observedExecutions,
				};
				break;
			case 'candidate':
				next = 'candidate_registered';
				await db.query(
					`UPDATE ${table} SET candidate_json=$3::jsonb,status=$4,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[...keys, canonicalNrj8nJson(prepared.candidate), next],
				);
				detail = {
					revisionDigest: prepared.candidate.candidateRevisionDigest,
					proofDigest: topologyDigest(prepared.candidate),
				};
				break;
			case 'shadow-queue':
				next = 'shadow_queued';
				await db.query(
					`UPDATE ${table} SET shadow_queue_json=$3::jsonb,status=$4,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[...keys, canonicalNrj8nJson(prepared.queue), next],
				);
				detail = { runId: prepared.queue.runId, cohortDigest: prepared.queue.cohortDigest };
				break;
			case 'shadow':
				next = prepared.summary.passes ? 'shadow_verified' : 'shadow_rejected';
				await db.query(
					`UPDATE ${table} SET shadow_json=$3::jsonb,summary_json=$4::jsonb,status=$5,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[...keys, canonicalNrj8nJson(prepared.raw), canonicalNrj8nJson(prepared.summary), next],
				);
				detail = json(prepared.summary);
				break;
			case 'preview':
				next = prepared.receipt.status === 'queued' ? 'git_preview_queued' : 'preview_open';
				await db.query(
					`UPDATE ${table} SET preview_json=$3::jsonb,status=$4,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[...keys, canonicalNrj8nJson(prepared.receipt), next],
				);
				detail = { previewId: prepared.receipt.previewId, status: prepared.receipt.status };
				break;
		}
		if (ActiveStageSchema.safeParse(next).success)
			await this.enqueue(db, worker.tenantId, r.id, next as ActiveStage);
		await this.event(db, worker, r.id, next, detail);
		return { id: r.id, status: next, version: r.version + 1 };
	}
	async advanceNext(worker: Principal) {
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(worker.tenantId, 1, 240, Topic);
		if (!claim) return null;
		try {
			const { id, stage } = z
					.object({ id: Id, stage: ActiveStageSchema })
					.strict()
					.parse(claim.payload),
				r = await this.read(this.db, worker.tenantId, id);
			await this.allow(worker, r.scope_json, 'worker');
			if (r.status !== stage) {
				await box.complete(worker.tenantId, claim.id, claim.leaseId);
				return { id, status: r.status, version: r.version };
			}
			// Current owner policy must still permit autonomous analysis. No
			// scheduled proposal can resurrect a revoked grant or publish a merge.
			await this.allow(
				{ tenantId: r.scope_json.tenantId, actorId: r.scope_json.actorId },
				r.scope_json,
				'configure',
			);
			const prepared = await this.prepare(r, stage);
			if (!prepared) {
				await box.retry(worker.tenantId, claim.id, claim.leaseId, 60);
				return { id, status: r.status, version: r.version };
			}
			const proofDigest = topologyDigest(prepared);
			return (
				await this.tx.execute(
					{
						tenantId: worker.tenantId,
						actorId: worker.actorId,
						operation: 'f78.advance',
						idempotencyKey: topologyDigest([claim.id, claim.leaseId]),
						request: json({ id, stage, proofDigest }),
					},
					async (db) => {
						const current = await this.read(db, worker.tenantId, id, true);
						if (
							current.status !== r.status ||
							current.version !== r.version ||
							!(await new PostgresNrj8nOutbox(db).complete(
								worker.tenantId,
								claim.id,
								claim.leaseId,
							))
						)
							throw conflict();
						return await this.settle(db, worker, current, prepared);
					},
				)
			).result;
		} catch (error) {
			await box.retry(
				worker.tenantId,
				claim.id,
				claim.leaseId,
				Math.min(300, 2 ** Math.min(claim.attempts, 8)),
			);
			throw error;
		}
	}
	async createSchedule(p: Principal, key: string, raw: unknown) {
		Key.parse(key);
		const i = CreateTopologyScheduleSchema.parse(raw),
			scope = safeScope(p, i);
		await this.allow(p, scope, 'configure');
		const profile = await this.profile(scope, i.profileRef),
			kinds = allowedKinds(profile, i.kinds);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f78.schedule',
				idempotencyKey: key,
				request: json({ scope, profileRef: i.profileRef, kinds, cadenceMinutes: i.cadenceMinutes }),
			},
			async (db) => {
				const id = randomUUID(),
					rows = await db.query<{ next_due_at: Date }>(
						`INSERT INTO ${this.table(db, 'nrj8n_f78_schedules')}(tenant_id,id,scope_json,profile_json,profile_digest,kinds_json,cadence_minutes,next_due_at,enabled,version) VALUES($1,$2,$3::jsonb,$4::jsonb,$5,$6::jsonb,$7,clock_timestamp()+make_interval(mins=>$7),true,1) ON CONFLICT DO NOTHING RETURNING next_due_at`,
						[
							p.tenantId,
							id,
							canonicalNrj8nJson(scope),
							canonicalNrj8nJson(profile),
							topologyDigest(profile),
							canonicalNrj8nJson(kinds),
							i.cadenceMinutes,
						],
					);
				const next = rows.rows[0]?.next_due_at;
				if (!next) throw conflict();
				await this.event(db, p, id, 'schedule_created', {
					cadenceMinutes: i.cadenceMinutes,
					workflowId: scope.workflowId,
				});
				return { id, enabled: true, version: 1, nextDueAt: next.toISOString() };
			},
		);
	}
	private async readSchedule(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
		Id.parse(id);
		const r = (
			await db.query<ScheduleRow>(
				`SELECT * FROM ${this.table(db, 'nrj8n_f78_schedules')} WHERE tenant_id=$1 AND id=$2 ${lock ? 'FOR UPDATE' : ''}`,
				[tenantId, id],
			)
		).rows[0];
		if (
			!r ||
			r.scope_json.tenantId !== tenantId ||
			r.profile_digest !== topologyDigest(r.profile_json)
		)
			throw denied();
		return r;
	}
	async updateSchedule(p: Principal, key: string, id: string, raw: unknown) {
		Key.parse(key);
		const i = UpdateTopologyScheduleSchema.parse(raw),
			r = await this.readSchedule(this.db, p.tenantId, id);
		await this.allow(p, r.scope_json, 'configure');
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f78.schedule-state',
				idempotencyKey: key,
				request: json({ id, i }),
			},
			async (db) => {
				const current = await this.readSchedule(db, p.tenantId, id, true);
				if (current.version !== i.version) throw conflict();
				const rows = await db.query<{ next_due_at: Date }>(
					`UPDATE ${this.table(db, 'nrj8n_f78_schedules')} SET enabled=$3,version=version+1,next_due_at=CASE WHEN $3 THEN clock_timestamp()+make_interval(mins=>cadence_minutes) ELSE next_due_at END WHERE tenant_id=$1 AND id=$2 RETURNING next_due_at`,
					[p.tenantId, id, i.enabled],
				);
				await this.event(db, p, id, 'schedule_state', {
					enabled: i.enabled,
					version: i.version + 1,
				});
				return {
					id,
					enabled: i.enabled,
					version: i.version + 1,
					nextDueAt: rows.rows[0].next_due_at.toISOString(),
				};
			},
		);
	}
	async listSchedules(p: Principal, workspaceId: string, workflowId: string) {
		const scope = safeScope(p, { workspaceId, workflowId });
		await this.allow(p, scope, 'read');
		const rows = (
			await this.db.query<ScheduleRow>(
				`SELECT * FROM ${this.table(this.db, 'nrj8n_f78_schedules')} WHERE tenant_id=$1 AND scope_json->>'workspaceId'=$2 AND scope_json->>'workflowId'=$3 ORDER BY id LIMIT 20`,
				[p.tenantId, workspaceId, workflowId],
			)
		).rows;
		return rows.map((r) => ({
			id: r.id,
			cadenceMinutes: r.cadence_minutes,
			enabled: r.enabled,
			version: r.version,
			nextDueAt: r.next_due_at.toISOString(),
		}));
	}
	async runDue(worker: Principal) {
		const due = (
			await this.db.query<{ id: string }>(
				`SELECT id FROM ${this.table(this.db, 'nrj8n_f78_schedules')} WHERE tenant_id=$1 AND enabled AND next_due_at<=clock_timestamp() ORDER BY next_due_at,id LIMIT 1`,
				[worker.tenantId],
			)
		).rows[0];
		if (!due) return null;
		const r = await this.readSchedule(this.db, worker.tenantId, due.id);
		await this.allow(worker, r.scope_json, 'worker');
		const p = { tenantId: r.scope_json.tenantId, actorId: r.scope_json.actorId };
		await this.allow(p, r.scope_json, 'configure');
		if (
			!r.enabled ||
			r.next_due_at.getTime() > Date.now() ||
			!equal(await this.profile(r.scope_json, r.profile_json.profileRef), r.profile_json)
		)
			throw conflict();
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f78.schedule-tick',
				idempotencyKey: topologyDigest([r.id, r.next_due_at.toISOString()]),
				request: json({ id: r.id, dueAt: r.next_due_at.toISOString() }),
			},
			async (db) => {
				const current = await this.readSchedule(db, p.tenantId, r.id, true);
				if (
					!current.enabled ||
					!equal(current.scope_json, r.scope_json) ||
					current.version !== r.version ||
					current.next_due_at.getTime() !== r.next_due_at.getTime()
				)
					throw conflict();
				const active = (
					await db.query<{ id: string }>(
						`SELECT id FROM ${this.table(db, 'nrj8n_topology_advisor_f78')} WHERE tenant_id=$1 AND scope_json->>'workspaceId'=$2 AND scope_json->>'workflowId'=$3 AND status IN('queued','telemetry_verified','candidate_registered','shadow_queued','shadow_verified','git_preview_queued','preview_open') LIMIT 1`,
						[p.tenantId, r.scope_json.workspaceId, r.scope_json.workflowId],
					)
				).rows[0];
				let id: string | null = null;
				if (!active) {
					id = randomUUID();
					const inserted = await db.query(
						`INSERT INTO ${this.table(db, 'nrj8n_topology_advisor_f78')}(tenant_id,id,scope_json,profile_json,profile_digest,kinds_json,status,version) VALUES($1,$2,$3::jsonb,$4::jsonb,$5,$6::jsonb,'queued',1) ON CONFLICT DO NOTHING RETURNING id`,
						[
							p.tenantId,
							id,
							canonicalNrj8nJson(r.scope_json),
							canonicalNrj8nJson(r.profile_json),
							r.profile_digest,
							canonicalNrj8nJson(r.kinds_json),
						],
					);
					if (inserted.rowCount === 1) {
						await this.enqueue(db, p.tenantId, id, 'queued');
						await this.event(db, p, id, 'scheduled_proposal_queued', { scheduleId: r.id });
					} else id = null;
				}
				await db.query(
					`UPDATE ${this.table(db, 'nrj8n_f78_schedules')} SET next_due_at=clock_timestamp()+make_interval(mins=>cadence_minutes),version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, r.id],
				);
				return { scheduleId: r.id, proposalId: id, skippedExisting: id === null };
			},
		);
	}
}
