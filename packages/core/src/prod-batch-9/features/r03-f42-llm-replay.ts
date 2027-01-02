import { randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	type Nrj8nJson,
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
	CachedReplayCursor,
	openReplayValue,
	sealReplayValue,
	replayKeyedDigest,
	type ReplayFrame,
	type ReplayEnvelope,
	type ReplayPatch,
} from './r03-f42-cached-replay';
export const LLM_REPLAY_EVENT_TYPE =
	'com.kestrel.r03.cached_llm_deterministic_replay_time_travel_debugger.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Id = z.string().uuid();
const Json = z.custom<Nrj8nJson>((v) => {
	try {
		return Buffer.byteLength(canonicalNrj8nJson(v), 'utf8') <= 65536;
	} catch {
		return false;
	}
});
const Frame = z
	.object({
		stepIndex: z.number().int().min(0).max(99),
		nodeId: Ref,
		kind: z.enum(['llm', 'tool', 'state']),
		providerId: Ref,
		request: Json,
		response: Json,
	})
	.strict();
export const ReplayTraceSchema = z
	.object({
		tenantId: Ref,
		executionId: Ref,
		workflowRevision: Ref,
		journalDigest: Hex,
		frames: z.array(Frame).min(1).max(100),
	})
	.strict();
export const CreateLlmReplaySchema = z
	.object({ executionId: Ref, replayFromStep: z.number().int().min(0).max(99).default(0) })
	.strict();
export const UpdateLlmReplaySchema = z
	.object({
		version: z.number().int().positive(),
		replayFromStep: z.number().int().min(0).max(99),
		patchedNodeState: Json.optional(),
	})
	.strict();
export type CreateLlmReplayInput = z.input<typeof CreateLlmReplaySchema>;
export type UpdateLlmReplayInput = z.infer<typeof UpdateLlmReplaySchema>;
export type ReplayTrace = z.infer<typeof ReplayTraceSchema>;
type Principal = { tenantId: string; actorId: string };
type Key = { keyId: string; key: Buffer };
type SnapshotRow = Record<string, unknown> & {
	id: string;
	execution_id: string;
	workflow_revision: string;
	journal_digest: string;
	key_id: string;
	trace_digest: string;
	frame_count: number;
	version: number;
};
type FrameRow = Record<string, unknown> & {
	step_index: number;
	envelope_json: ReplayEnvelope;
	frame_digest: string;
};
type ForkRow = Record<string, unknown> & {
	version: number;
	from_step: number;
	patch_json: ReplayEnvelope | null;
	patch_digest: string | null;
};
export interface ReplayAuthority {
	authorize(
		p: Principal,
		executionId: string,
		action: 'capture' | 'read' | 'fork',
	): Promise<boolean>;
	/** F41/R38 authenticated immutable execution journal. Never accept raw
	 * frames, prompt data or completed/price claims from a replay request. */
	readTrace(p: Principal, executionId: string): Promise<ReplayTrace | null>;
	activeKey(p: Principal): Promise<Key | null>;
	resolveKey(p: Principal, keyId: string): Promise<Key | null>;
}
export class LlmReplayError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'LlmReplayError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new LlmReplayError(status, code, message);
const snapshots = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_cached_replay_f42');
const frames = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_cached_replay_frames_f42');
const forks = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_cached_replay_forks_f42');
const validKey = (key: Key | null): key is Key =>
	!!key && Ref.safeParse(key.keyId).success && Buffer.isBuffer(key.key) && key.key.length === 32;
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const row = (
		await db.query<SnapshotRow>(
			`SELECT * FROM ${snapshots(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!row) throw fail('REPLAY_NOT_FOUND', 'Replay snapshot not found.', 404);
	return row;
}
function frameScope(p: Principal, id: string, executionId: string, step: number) {
	return ['frame', p.tenantId, id, executionId, step];
}
function patchScope(p: Principal, id: string, executionId: string, revision: number, step: number) {
	return ['fork', p.tenantId, id, executionId, revision, step];
}
export class LlmReplayService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: ReplayAuthority,
	) {}
	private async authorize(p: Principal, id: string, action: 'capture' | 'read' | 'fork') {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, id, action), true))
			throw fail('REPLAY_ACCESS_DENIED', 'Execution replay access denied.', 403);
	}
	private async key(p: Principal, keyId: string) {
		const key = await this.authority.resolveKey(p, keyId);
		if (!validKey(key) || key.keyId !== keyId)
			throw fail('REPLAY_KEY_UNAVAILABLE', 'Snapshot key unavailable.', 503);
		return key.key;
	}
	async create(p: Principal, key: string, raw: unknown) {
		const input = CreateLlmReplaySchema.parse(raw);
		await this.authorize(p, input.executionId, 'capture');
		const trace = ReplayTraceSchema.parse(await this.authority.readTrace(p, input.executionId));
		if (
			trace.tenantId !== p.tenantId ||
			trace.executionId !== input.executionId ||
			trace.frames.some((f, i) => f.stepIndex !== i) ||
			input.replayFromStep >= trace.frames.length
		)
			throw fail('REPLAY_TRACE_INVALID', 'Trace scope, step sequence or offset invalid.');
		if (Buffer.byteLength(canonicalNrj8nJson(trace), 'utf8') > 4194304)
			throw fail('REPLAY_TRACE_TOO_LARGE', 'Replay snapshot exceeds 4 MiB.', 400);
		const selected = await this.authority.activeKey(p);
		if (!validKey(selected))
			throw fail('REPLAY_KEY_UNAVAILABLE', 'Tenant replay key unavailable.', 503);
		const traceDigest = replayKeyedDigest(trace, selected.key);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f42.capture',
				idempotencyKey: key,
				request: { ...input, traceDigest, keyId: selected.keyId },
			},
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${snapshots(db)}(id,tenant_id,execution_id,workflow_revision,journal_digest,key_id,trace_digest,frame_count)
			 VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
					[
						id,
						p.tenantId,
						input.executionId,
						trace.workflowRevision,
						trace.journalDigest,
						selected.keyId,
						traceDigest,
						trace.frames.length,
					],
				);
				const sealed = trace.frames.map((f) => ({
					step: f.stepIndex,
					envelope: sealReplayValue(
						f,
						selected.key,
						frameScope(p, id, input.executionId, f.stepIndex),
					),
					digest: replayKeyedDigest(f, selected.key),
				}));
				const inserted = await db.query(
					`INSERT INTO ${frames(db)}(tenant_id,snapshot_id,step_index,envelope_json,frame_digest)
			 SELECT $1,$2,(entry->>'step')::int,entry->'envelope',entry->>'digest' FROM jsonb_array_elements($3::jsonb) AS entry RETURNING step_index`,
					[p.tenantId, id, canonicalNrj8nJson(sealed)],
				);
				if (inserted.rowCount !== trace.frames.length)
					throw fail('REPLAY_TRACE_INVALID', 'Incomplete encrypted replay frame inventory.');
				await db.query(
					`INSERT INTO ${forks(db)}(tenant_id,snapshot_id,version,from_step) VALUES($1,$2,1,$3)`,
					[p.tenantId, id, input.replayFromStep],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F42',
					entityId: id,
					action: 'capture',
					latencyMs: 0,
				});
				return { id, version: 1, frameCount: trace.frames.length, traceDigest };
			},
		);
	}
	async getById(p: Principal, id: string) {
		Id.parse(id);
		const row = await read(this.db, p, id);
		await this.authorize(p, row.execution_id, 'read');
		return {
			id,
			executionId: row.execution_id,
			workflowRevision: row.workflow_revision,
			journalDigest: row.journal_digest,
			traceDigest: row.trace_digest,
			frameCount: row.frame_count,
			version: row.version,
		};
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const input = UpdateLlmReplaySchema.parse(raw),
			row = await read(this.db, p, id);
		await this.authorize(p, row.execution_id, 'fork');
		if (input.replayFromStep >= row.frame_count)
			throw fail('REPLAY_STEP_OUT_OF_BOUNDS', 'Replay step out of bounds.', 400);
		const secret = await this.key(p, row.key_id),
			patch: ReplayPatch | null =
				input.patchedNodeState === undefined
					? null
					: { stepIndex: input.replayFromStep, state: input.patchedNodeState };
		const patchDigest = patch ? replayKeyedDigest(patch, secret) : null;
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f42.fork',
				idempotencyKey: key,
				request: { id, version: input.version, replayFromStep: input.replayFromStep, patchDigest },
			},
			async (db) => {
				const current = await read(db, p, id, true);
				if (current.version !== input.version)
					throw fail('REPLAY_VERSION_CONFLICT', 'Replay fork revision changed.');
				const version = current.version + 1,
					envelope = patch
						? sealReplayValue(
								patch,
								secret,
								patchScope(p, id, row.execution_id, version, input.replayFromStep),
							)
						: null;
				await db.query(
					`INSERT INTO ${forks(db)}(tenant_id,snapshot_id,version,from_step,patch_json,patch_digest)
			 VALUES($1,$2,$3,$4,$5::jsonb,$6)`,
					[
						p.tenantId,
						id,
						version,
						input.replayFromStep,
						envelope ? canonicalNrj8nJson(envelope) : null,
						patchDigest,
					],
				);
				await db.query(
					`UPDATE ${snapshots(db)} SET version=$3 WHERE tenant_id=$1 AND id=$2 AND version=$4`,
					[p.tenantId, id, version, input.version],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F42',
					entityId: id,
					action: 'fork',
					latencyMs: 0,
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f42:' + id + ':' + version,
					topic: LLM_REPLAY_EVENT_TYPE,
					payload: { id, version, fromStep: input.replayFromStep, patchDigest },
				});
				return { id, version, fromStep: input.replayFromStep, patchDigest };
			},
		);
	}
	async timeline(p: Principal, id: string, version?: number) {
		const meta = await this.getById(p, id);
		const revision = version ?? meta.version;
		const cursor = await this.open(p, id, revision);
		return {
			id,
			version: revision,
			executionId: meta.executionId,
			workflowRevision: meta.workflowRevision,
			journalDigest: meta.journalDigest,
			fromStep: cursor.metrics().fromStep,
			patched: cursor.hasPatch(),
			frames: cursor.timeline(),
		};
	}
	/** Replay the immutable original request sequence only. A patched branch
	 * requires downstream requests from the deterministic execution adapter. */
	async verifyRecorded(p: Principal, id: string, version: number) {
		const cursor = await this.open(p, id, version);
		if (cursor.hasPatch())
			throw fail(
				'REPLAY_PATCH_REQUIRES_RUNNER',
				'Patched state requires a deterministic execution adapter; original requests cannot prove patched execution.',
			);
		const before = performance.now();
		for (const entry of cursor.timeline().slice(cursor.metrics().fromStep))
			cursor.consume(cursor.inspect(entry.stepIndex));
		return { id, version, ...cursor.metrics(), replayMs: performance.now() - before, liveCalls: 0 };
	}
	/** Host runner routes ALL LLM/tool nodes through the returned cache-only
	 * cursor. Authorize each open; do not expose raw frames in logs or metadata. */
	async open(p: Principal, id: string, version?: number) {
		Id.parse(id);
		const row = await read(this.db, p, id);
		await this.authorize(p, row.execution_id, 'read');
		const revision = version ?? row.version;
		if (!Number.isInteger(revision) || revision < 1 || revision > row.version)
			throw fail('REPLAY_VERSION_CONFLICT', 'Replay fork unavailable.');
		const branch = (
			await this.db.query<ForkRow>(
				`SELECT * FROM ${forks(this.db)} WHERE tenant_id=$1 AND snapshot_id=$2 AND version=$3`,
				[p.tenantId, id, revision],
			)
		).rows[0];
		if (!branch) throw fail('REPLAY_VERSION_CONFLICT', 'Replay fork unavailable.');
		const secret = await this.key(p, row.key_id),
			stored = await this.db.query<FrameRow>(
				`SELECT * FROM ${frames(this.db)} WHERE tenant_id=$1 AND snapshot_id=$2 ORDER BY step_index`,
				[p.tenantId, id],
			);
		if (stored.rows.length !== row.frame_count)
			throw fail('REPLAY_TRACE_INVALID', 'Missing replay frames.');
		const decoded: ReplayFrame[] = stored.rows.map((f) => {
			const value = Frame.parse(
				openReplayValue(f.envelope_json, secret, frameScope(p, id, row.execution_id, f.step_index)),
			);
			if (value.stepIndex !== f.step_index || replayKeyedDigest(value, secret) !== f.frame_digest)
				throw fail('REPLAY_TRACE_INVALID', 'Frame scope or digest mismatch.');
			return value;
		});
		const trace = {
			tenantId: p.tenantId,
			executionId: row.execution_id,
			workflowRevision: row.workflow_revision,
			journalDigest: row.journal_digest,
			frames: decoded,
		};
		if (replayKeyedDigest(trace, secret) !== row.trace_digest)
			throw fail('REPLAY_TRACE_INVALID', 'Trace integrity verification failed.');
		const patch = branch.patch_json
			? openReplayValue<ReplayPatch>(
					branch.patch_json,
					secret,
					patchScope(p, id, row.execution_id, revision, branch.from_step),
				)
			: null;
		if (
			patch &&
			(patch.stepIndex !== branch.from_step ||
				replayKeyedDigest(patch, secret) !== branch.patch_digest)
		)
			throw fail('REPLAY_TRACE_INVALID', 'Patch integrity verification failed.');
		await new PostgresUsageLedgerRepository(this.db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F42',
			entityId: id,
			action: 'open',
			latencyMs: 0,
		});
		return new CachedReplayCursor(decoded, branch.from_step, patch);
	}
}
