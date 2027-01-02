import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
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
	REGIONS,
	regionalQueueName,
	regionDigest,
	verifyRegionalPlacement,
	verifyRegionalAccess,
	verifyResidencyAudit,
	type Region,
	type RegionalPlacement,
	type RegionalWorker,
	type RegionalResource,
	type RegionalResourceKind,
	type ResidencyAuditBinding,
	type ResidencyAuditReceipt,
} from './r03-f61-residency-guard';

export const REGION_PINNING_EVENT_TYPE =
	'com.kestrel.r03.multi_region_data_residency_execution_pinning.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	RegionSchema = z.enum(REGIONS),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Version = z.number().int().min(1).max(2147483646);
const ResourceKind = z.enum(['worker', 'journal', 'temporary', 'kms', 'queue', 'input', 'egress']);
const Policy = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		region: RegionSchema,
		generation: Version,
		policyRevision: Ref,
		active: z.literal(true),
	})
	.strict();
const Placement = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		region: RegionSchema,
		inventoryRevision: Ref,
		workerPoolRef: Ref,
		workerRegion: RegionSchema,
		journalRef: Ref,
		journalRegion: RegionSchema,
		temporaryStoreRef: Ref,
		temporaryRegion: RegionSchema,
		kmsKeyRef: Ref,
		kmsRegion: RegionSchema,
		queueRef: Ref,
		queueRegion: RegionSchema,
		networkPolicy: z.literal('deny-cross-region'),
	})
	.strict();
const Execution = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		executionId: Ref,
		workflowId: Ref,
		inputRef: Ref,
		inputDigest: Hex,
		inputRegion: RegionSchema,
	})
	.strict();
export const CreateRegionPinSchema = z
	.object({ workspaceId: Ref, pinnedRegion: RegionSchema })
	.strict();
export const UpdateRegionPinSchema = z
	.object({ version: Version, action: z.enum(['refresh', 'archive']) })
	.strict();
export const ReserveRegionalExecutionSchema = z
	.object({ workspaceId: Ref, executionId: Ref })
	.strict();
export type CreateRegionPinInput = z.infer<typeof CreateRegionPinSchema>;
export type UpdateRegionPinInput = z.infer<typeof UpdateRegionPinSchema>;
export type NativeResidencyPolicy = z.infer<typeof Policy>;
export type NativeRegionalExecution = z.infer<typeof Execution>;
type Principal = { tenantId: string; actorId: string };
type Action = 'create' | 'refresh' | 'archive' | 'reserve' | 'read' | 'execute' | 'audit';
type PinRow = Record<string, unknown> & {
	workspace_id: string;
	region: Region;
	policy_generation: number;
	policy_revision: string;
	version: number;
	status: 'active' | 'archived';
};
type RunRow = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	execution_id: string;
	workflow_id: string;
	region: Region;
	policy_generation: number;
	placement_json: RegionalPlacement;
	placement_digest: string;
	input_ref: string;
	input_digest: string;
	queue_name: string;
	status: 'reserved' | 'running' | 'audited' | 'breach' | 'unverified';
	worker_id: string | null;
	audit_json: ResidencyAuditReceipt | null;
	audit_signature: string | null;
	observed_bytes: string | number | null;
	cross_border_bytes: string | number | null;
	unknown_bytes: string | number | null;
};
export interface ResidencyAuthority {
	authorize(p: Principal, workspaceId: string, action: Action): Promise<boolean>;
	/** Real R22 workspace policy and live regional topology, not user region
	 * labels. Do not expose arbitrary hostnames or storage credentials. */
	readPolicy(p: Principal, workspaceId: string): Promise<NativeResidencyPolicy | null>;
	readPlacement(
		p: Principal,
		workspaceId: string,
		region: Region,
	): Promise<RegionalPlacement | null>;
	readExecution(
		p: Principal,
		workspaceId: string,
		executionId: string,
	): Promise<NativeRegionalExecution | null>;
	/** Authenticated worker pool and resource inventory attestation. Native
	 * runtime must enforce this access gate for every data-plane operation. */
	readWorker(p: Principal): Promise<RegionalWorker | null>;
	resolveResource(
		p: Principal,
		executionId: string,
		kind: RegionalResourceKind,
		resourceRef: string,
	): Promise<RegionalResource | null>;
	readAudit(
		p: Principal,
		binding: ResidencyAuditBinding,
	): Promise<{ receipt: ResidencyAuditReceipt; signature: string } | null>;
	resolveSigner(p: Principal, keyId: string): Promise<KeyObject | null>;
}
export class RegionPinningError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'RegionPinningError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new RegionPinningError(status, code, message);
const pins = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_residency_policies_f61');
const runs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_residency_executions_f61');
const topic = (region: Region) => 'nrj8n.regional.dispatch.' + region;
const scope = (p: Principal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
async function readPin(db: SqlQueryExecutor, p: Principal, w: string, lock = false) {
	return (
		(
			await db.query<PinRow>(
				`SELECT * FROM ${pins(db)} WHERE tenant_id=$1 AND workspace_id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, w],
			)
		).rows[0] ?? null
	);
}
async function readRun(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const row = (
		await db.query<RunRow>(
			`SELECT * FROM ${runs(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!row) throw fail('RESIDENCY_RUN_NOT_FOUND', 'Regional run unavailable.', 404);
	return row;
}
function dto(row: RunRow) {
	return {
		id: row.id,
		workspaceId: row.workspace_id,
		executionId: row.execution_id,
		region: row.region,
		policyGeneration: row.policy_generation,
		queueName: row.queue_name,
		status: row.status,
		observedBytes: row.observed_bytes === null ? null : Number(row.observed_bytes),
		crossBorderBytes: row.cross_border_bytes === null ? null : Number(row.cross_border_bytes),
		unknownBytes: row.unknown_bytes === null ? null : Number(row.unknown_bytes),
		completeCoverage: row.audit_json?.completeCoverage ?? null,
	};
}
function binding(p: Principal, r: RunRow): ResidencyAuditBinding {
	return {
		tenantId: p.tenantId,
		workspaceId: r.workspace_id,
		executionId: r.execution_id,
		policyGeneration: r.policy_generation,
		placementDigest: r.placement_digest,
		region: r.region,
	};
}
export class RegionPinningService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: ResidencyAuthority,
	) {}
	private async authorize(p: Principal, w: string, action: Action) {
		scope(p);
		Ref.parse(w);
		if (!Object.is(await this.authority.authorize(p, w, action), true))
			throw fail('RESIDENCY_ACCESS_DENIED', 'Workspace residency access denied.', 403);
	}
	private async policy(p: Principal, w: string) {
		const policy = Policy.parse(await this.authority.readPolicy(p, w));
		if (policy.tenantId !== p.tenantId || policy.workspaceId !== w)
			throw fail('RESIDENCY_POLICY_SCOPE', 'R22 workspace policy mismatch.', 403);
		return policy;
	}
	private async currentPolicy(p: Principal, c: PinRow) {
		const live = await this.policy(p, c.workspace_id);
		if (
			c.status !== 'active' ||
			live.region !== c.region ||
			live.generation !== c.policy_generation ||
			live.policyRevision !== c.policy_revision
		)
			throw fail(
				'RESIDENCY_POLICY_CHANGED',
				'Workspace policy changed or unavailable; no region fallback.',
				403,
			);
		return live;
	}
	private async placement(p: Principal, w: string, r: Region) {
		const source = Placement.parse(await this.authority.readPlacement(p, w, r));
		try {
			return verifyRegionalPlacement(source, p.tenantId, w, r);
		} catch {
			throw fail(
				'RESIDENCY_PLACEMENT_DENIED',
				'Regional resource inventory is not entirely inside pinned region.',
				403,
			);
		}
	}
	async create(p: Principal, key: string, raw: unknown) {
		const i = CreateRegionPinSchema.parse(raw);
		await this.authorize(p, i.workspaceId, 'create');
		const live = await this.policy(p, i.workspaceId);
		if (live.region !== i.pinnedRegion)
			throw fail(
				'RESIDENCY_POLICY_SCOPE',
				'Requested region conflicts with authoritative policy.',
				403,
			);
		const placement = await this.placement(p, i.workspaceId, live.region);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f61.pin',
				idempotencyKey: key,
				request: {
					...i,
					policyGeneration: live.generation,
					policyRevision: live.policyRevision,
					placementDigest: regionDigest(placement),
				},
			},
			async (db) => {
				const inserted = await db.query(
					`INSERT INTO ${pins(db)}(tenant_id,workspace_id,region,policy_generation,policy_revision,status) VALUES($1,$2,$3,$4,$5,'active') ON CONFLICT DO NOTHING RETURNING workspace_id`,
					[p.tenantId, i.workspaceId, live.region, live.generation, live.policyRevision],
				);
				if (inserted.rowCount !== 1)
					throw fail('RESIDENCY_PIN_EXISTS', 'Workspace region already pinned.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F61',
					entityId: i.workspaceId,
					action: 'pin',
					latencyMs: 0,
				});
				return { workspaceId: i.workspaceId, region: live.region, version: 1 };
			},
		);
	}
	async update(p: Principal, w: string, key: string, raw: unknown) {
		const i = UpdateRegionPinSchema.parse(raw);
		await this.authorize(p, w, i.action);
		const policy = i.action === 'refresh' ? await this.policy(p, w) : null;
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f61.policy',
				idempotencyKey: key,
				request: {
					w,
					...i,
					policyGeneration: policy?.generation ?? null,
					policyRevision: policy?.policyRevision ?? null,
				},
			},
			async (db) => {
				const c = await readPin(db, p, w, true);
				if (!c || c.status !== 'active' || c.version !== i.version)
					throw fail('RESIDENCY_VERSION_CONFLICT', 'Workspace pin version changed.');
				const inFlight = await db.query(
					`SELECT id FROM ${runs(db)} WHERE tenant_id=$1 AND workspace_id=$2 AND status IN('reserved','running') LIMIT 1`,
					[p.tenantId, w],
				);
				if (inFlight.rowCount !== 0)
					throw fail('RESIDENCY_ACTIVE_EXECUTIONS', 'Cannot modify pin during active execution.');
				if (policy && (policy.region !== c.region || policy.generation <= c.policy_generation))
					throw fail(
						'RESIDENCY_REGION_IMMUTABLE',
						'No cross-region policy migration or stale refresh.',
					);
				await db.query(
					`UPDATE ${pins(db)} SET version=version+1,status=$3,policy_generation=$4,policy_revision=$5 WHERE tenant_id=$1 AND workspace_id=$2`,
					[
						p.tenantId,
						w,
						policy ? 'active' : 'archived',
						policy?.generation ?? c.policy_generation,
						policy?.policyRevision ?? c.policy_revision,
					],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F61',
					entityId: w,
					action: i.action,
					latencyMs: 0,
				});
				return { workspaceId: w, version: c.version + 1, status: policy ? 'active' : 'archived' };
			},
		);
	}
	async reserveExecution(p: Principal, key: string, raw: unknown) {
		const i = ReserveRegionalExecutionSchema.parse(raw);
		await this.authorize(p, i.workspaceId, 'reserve');
		const c = await readPin(this.db, p, i.workspaceId);
		if (!c) throw fail('RESIDENCY_PIN_MISSING', 'Workspace pin missing.', 404);
		await this.currentPolicy(p, c);
		const execution = Execution.parse(
			await this.authority.readExecution(p, i.workspaceId, i.executionId),
		);
		if (
			execution.tenantId !== p.tenantId ||
			execution.workspaceId !== i.workspaceId ||
			execution.executionId !== i.executionId ||
			execution.inputRegion !== c.region
		)
			throw fail(
				'RESIDENCY_INPUT_DENIED',
				'Execution or input reference belongs outside pinned region.',
				403,
			);
		const placement = await this.placement(p, i.workspaceId, c.region),
			placementDigest = regionDigest(placement);
		const id = regionDigest(['f61-execution', p.tenantId, i.workspaceId, i.executionId]),
			queueName = regionalQueueName(p.tenantId, i.workspaceId, c.region);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f61.reserve',
				idempotencyKey: key,
				request: {
					...i,
					policyGeneration: c.policy_generation,
					placementDigest,
					inputDigest: execution.inputDigest,
				},
			},
			async (db) => {
				const current = await readPin(db, p, i.workspaceId, true);
				if (
					!current ||
					current.status !== 'active' ||
					current.version !== c.version ||
					current.policy_generation !== c.policy_generation
				)
					throw fail('RESIDENCY_POLICY_CHANGED', 'Workspace pin changed.');
				const inserted = await db.query(
					`INSERT INTO ${runs(db)}(id,tenant_id,workspace_id,execution_id,workflow_id,region,policy_generation,placement_json,placement_digest,input_ref,input_digest,queue_name,status)
			 VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,'reserved') ON CONFLICT DO NOTHING RETURNING id`,
					[
						id,
						p.tenantId,
						i.workspaceId,
						i.executionId,
						execution.workflowId,
						c.region,
						c.policy_generation,
						canonicalNrj8nJson(placement),
						placementDigest,
						execution.inputRef,
						execution.inputDigest,
						queueName,
					],
				);
				if (inserted.rowCount !== 1)
					throw fail('RESIDENCY_RUN_EXISTS', 'Execution already pinned.');
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: id,
					topic: topic(c.region),
					payload: { runId: id, region: c.region },
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F61',
					entityId: id,
					action: 'reserve',
					latencyMs: 0,
				});
				return { id, region: c.region, queueName };
			},
		);
	}
	private async worker(p: Principal, r: Region) {
		scope(p);
		const w = await this.authority.readWorker(p);
		if (
			!w ||
			!Object.is(w.attested, true) ||
			w.tenantId !== p.tenantId ||
			w.region !== r ||
			!Ref.safeParse(w.workerId).success ||
			!Ref.safeParse(w.poolRef).success
		)
			throw fail(
				'RESIDENCY_WORKER_DENIED',
				'Worker region attestation unavailable or mismatched.',
				403,
			);
		return w;
	}
	async claimRegional(p: Principal, r: Region) {
		RegionSchema.parse(r);
		const w = await this.worker(p, r),
			box = new PostgresNrj8nOutbox(this.db),
			[event] = await box.claim(p.tenantId, 1, 60, topic(r));
		if (!event) return null;
		try {
			const payload = z.object({ runId: Hex, region: RegionSchema }).strict().parse(event.payload),
				row = await readRun(this.db, p, payload.runId);
			await this.authorize(p, row.workspace_id, 'execute');
			const pin = await readPin(this.db, p, row.workspace_id);
			if (!pin) throw fail('RESIDENCY_PIN_MISSING', 'Pin missing.');
			await this.currentPolicy(p, pin);
			if (
				payload.region !== r ||
				row.region !== r ||
				row.status !== 'reserved' ||
				row.policy_generation !== pin.policy_generation ||
				row.placement_json.workerPoolRef !== w.poolRef
			)
				throw fail('RESIDENCY_WORKER_DENIED', 'Regional queue or worker pool mismatch.', 403);
			return { runId: row.id, outboxId: event.id, leaseId: event.leaseId, region: r };
		} catch (e) {
			await box.retry(p.tenantId, event.id, event.leaseId, 5);
			throw e;
		}
	}
	async acceptRegional(p: Principal, id: string, outboxId: string, leaseId: string) {
		Hex.parse(id);
		const row = await readRun(this.db, p, id);
		await this.authorize(p, row.workspace_id, 'execute');
		const w = await this.worker(p, row.region),
			pin = await readPin(this.db, p, row.workspace_id);
		if (!pin) throw fail('RESIDENCY_PIN_MISSING', 'Pin missing.');
		await this.currentPolicy(p, pin);
		if (
			w.poolRef !== row.placement_json.workerPoolRef ||
			row.policy_generation !== pin.policy_generation
		)
			throw fail('RESIDENCY_WORKER_DENIED', 'Worker pool or policy mismatch.', 403);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f61.accept',
				idempotencyKey: regionDigest([outboxId, leaseId]),
				request: { id, outboxId, leaseId, workerId: w.workerId },
			},
			async (db) => {
				const current = await readRun(db, p, id, true);
				const owned = await db.query(
					`SELECT id FROM ${qualifyNrj8nTable(db, 'nrj8n_mutation_outbox')} WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic=$4 AND payload_json->>'runId'=$5 AND lease_until>clock_timestamp() AND delivered_at IS NULL FOR UPDATE`,
					[p.tenantId, outboxId, leaseId, topic(row.region), id],
				);
				if (current.status !== 'reserved' || owned.rowCount !== 1)
					throw fail('RESIDENCY_LEASE_LOST', 'Regional dispatch lease lost.');
				if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, outboxId, leaseId)))
					throw fail('RESIDENCY_LEASE_LOST', 'Regional dispatch lease expired.');
				await db.query(
					`UPDATE ${runs(db)} SET status='running',worker_id=$3 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, w.workerId],
				);
				return { id, region: row.region, workerId: w.workerId };
			},
		);
	}
	async guardAccess(p: Principal, id: string, kind: RegionalResourceKind, resourceRef: string) {
		Hex.parse(id);
		ResourceKind.parse(kind);
		Ref.parse(resourceRef);
		const row = await readRun(this.db, p, id);
		await this.authorize(p, row.workspace_id, 'execute');
		const pin = await readPin(this.db, p, row.workspace_id);
		if (!pin) throw fail('RESIDENCY_PIN_MISSING', 'Pin missing.');
		await this.currentPolicy(p, pin);
		const w = await this.worker(p, row.region);
		if (
			row.status !== 'running' ||
			w.workerId !== row.worker_id ||
			row.policy_generation !== pin.policy_generation
		)
			throw fail(
				'RESIDENCY_WORKER_DENIED',
				'Execution no longer assigned to this regional worker.',
				403,
			);
		const inventory = await this.placement(p, row.workspace_id, row.region);
		if (regionDigest(inventory) !== row.placement_digest)
			throw fail(
				'RESIDENCY_PLACEMENT_CHANGED',
				'Pinned component inventory changed; stop execution.',
				403,
			);
		const resource = await this.authority.resolveResource(p, row.execution_id, kind, resourceRef);
		try {
			if (!resource) throw Error('No verified resource.');
			return verifyRegionalAccess(inventory, w, resource, kind, resourceRef, row.input_ref);
		} catch {
			await new PostgresUsageLedgerRepository(this.db).append({
				tenantId: p.tenantId,
				actorId: p.actorId,
				featureId: 'R03-F61',
				entityId: id,
				action: 'access_denied',
				latencyMs: 0,
			});
			throw fail('RESIDENCY_EGRESS_DENIED', 'Unverified or cross-border resource denied.', 403);
		}
	}
	async recordAudit(p: Principal, id: string, key: string) {
		Hex.parse(id);
		const row = await readRun(this.db, p, id);
		await this.authorize(p, row.workspace_id, 'audit');
		const b = binding(p, row),
			signed = await this.authority.readAudit(p, b);
		if (!signed)
			throw fail('RESIDENCY_AUDIT_UNAVAILABLE', 'Egress monitor evidence unavailable.', 503);
		const signer = await this.authority.resolveSigner(p, signed.receipt.keyId);
		if (!signer)
			throw fail('RESIDENCY_SIGNER_UNAVAILABLE', 'Egress evidence signer unavailable.', 503);
		const evidence = verifyResidencyAudit(signed.receipt, b, signed.signature, signer);
		if (!evidence.finished)
			throw fail('RESIDENCY_AUDIT_INCOMPLETE', 'Execution monitoring not finished.');
		const status =
				evidence.crossBorderBytes > 0
					? 'breach'
					: evidence.verifiedPinned
						? 'audited'
						: 'unverified',
			digest = regionDigest({ receipt: signed.receipt, signature: signed.signature });
		return await this.coordinator.execute(
			{ ...p, operation: 'f61.audit', idempotencyKey: key, request: { id, digest } },
			async (db) => {
				const current = await readRun(db, p, id, true);
				if (current.status !== 'running')
					throw fail('RESIDENCY_AUDIT_IMMUTABLE', 'Execution already completed or not running.');
				await db.query(
					`UPDATE ${runs(db)} SET status=$3,audit_json=$4::jsonb,audit_signature=$5,observed_bytes=$6,cross_border_bytes=$7,unknown_bytes=$8 WHERE tenant_id=$1 AND id=$2`,
					[
						p.tenantId,
						id,
						status,
						canonicalNrj8nJson(signed.receipt),
						signed.signature,
						evidence.observedBytes,
						evidence.crossBorderBytes,
						evidence.unknownBytes,
					],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F61',
					entityId: id,
					action: status,
					latencyMs: 0,
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f61:' + id + ':audit',
					topic: REGION_PINNING_EVENT_TYPE,
					payload: { id, status, region: row.region, evidenceDigest: digest, ...evidence },
				});
				return { id, status, ...evidence };
			},
		);
	}
	async getById(p: Principal, id: string) {
		Hex.parse(id);
		const row = await readRun(this.db, p, id);
		await this.authorize(p, row.workspace_id, 'read');
		return dto(row);
	}
}
