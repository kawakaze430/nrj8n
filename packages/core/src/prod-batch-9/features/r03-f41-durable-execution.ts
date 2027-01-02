import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildJournalEvent,
	verifyDurableJournal,
	verifyStepReceipt,
	journalHash,
	JOURNAL_GENESIS,
	validateStepDagOrder,
	normalizeDurablePlan,
	type DurablePlan,
	type DurableStep,
	type JournalEvent,
	type JournalKind,
	type StepReceipt,
} from './r03-f41-journal';

export const DURABLE_EXECUTION_EVENT_TYPE =
	'com.kestrel.r03.event_sourced_durable_execution_step_checkpointing.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
export const CreateDurableExecutionSchema = z
	.object({
		workflowId: Ref,
		executionId: Ref,
		revision: Hex.optional(),
		expectedPlanDigest: Hex.optional(),
	})
	.strict();
export const UpdateDurableExecutionSchema = z.object({ runId: Hex }).strict();
export type CreateDurableExecutionInput = z.infer<typeof CreateDurableExecutionSchema>;
export type UpdateDurableExecutionInput = z.infer<typeof UpdateDurableExecutionSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'start' | 'execute' | 'read';
type InputCheckpoint = { inputRef: string; inputDigest: string };
type DependencyCheckpoint = { stepId: string; outputRef: string; outputDigest: string };
type StepRequest = Pick<
	StepReceipt,
	| 'tenantId'
	| 'workflowId'
	| 'executionId'
	| 'revision'
	| 'runId'
	| 'stepId'
	| 'kind'
	| 'operationId'
	| 'inputDigest'
> & { inputRef: string; adapterRef: string };
type Lookup = { state: 'found'; receipt: StepReceipt } | { state: 'absent' } | { state: 'unknown' };
export type DurableAuthority = {
	authorize(p: Principal, workflowId: string, action: Action): Promise<boolean>;
	/** F01/native workflow runner must resolve the actual immutable revision
	 * and execution, not a client-supplied step list or completed status. */
	readPlan(p: Principal, input: CreateDurableExecutionInput): Promise<DurablePlan | null>;
	resolveInput(
		p: Principal,
		plan: DurablePlan,
		step: DurableStep,
		dependencies: DependencyCheckpoint[],
	): Promise<InputCheckpoint | null>;
	/** External providers must support a durable idempotency namespace for this
	 * operation. A negative capability or unknown receipt blocks invocation. */
	canExecuteIdempotently(p: Principal, request: StepRequest): Promise<boolean>;
	lookupStep(p: Principal, request: StepRequest): Promise<Lookup>;
	executeStep(p: Principal, request: StepRequest): Promise<StepReceipt | null>;
	resolveSigner(p: Principal, request: StepRequest, keyId: string): Promise<KeyObject | null>;
};
type Run = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	workflow_id: string;
	execution_id: string;
	plan_json: DurablePlan;
	plan_digest: string;
	sequence: number;
	tail_hash: string;
	status: 'running' | 'paused_hitl' | 'completed' | 'failed';
};
type StepRow = Record<string, unknown> & {
	tenant_id: string;
	run_id: string;
	step_id: string;
	operation_id: string;
	input_ref: string;
	input_digest: string;
	state: 'reserved' | 'completed' | 'failed';
	output_ref: string | null;
	output_digest: string | null;
	receipt_json: StepReceipt | null;
};
type EventRow = Record<string, unknown> & {
	tenant_id: string;
	run_id: string;
	sequence: number;
	prev_hash: string;
	event_hash: string;
	kind: JournalKind;
	step_id: string | null;
	data_json: Nrj8nJson;
};
export type DurableExecutionPayload = { workflowId: string; executionId: string; revision: string };
export class DurableExecutionError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'DurableExecutionError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new DurableExecutionError(status, code, message);
const runs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_execution_journal_f41');
const steps = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_execution_steps_f41');
const events = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_execution_journal_events_f41');
const scope = (p: Principal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
async function authorize(a: DurableAuthority, p: Principal, workflowId: string, action: Action) {
	scope(p);
	if (!(await a.authorize(p, workflowId, action)))
		throw fail('DURABLE_FORBIDDEN', 'Execution access denied.', 403);
}
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	return (
		(
			await db.query<Run>(
				`SELECT * FROM ${runs(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
}
async function readSteps(db: SqlQueryExecutor, p: Principal, id: string) {
	return (
		await db.query<StepRow>(`SELECT * FROM ${steps(db)} WHERE tenant_id=$1 AND run_id=$2`, [
			p.tenantId,
			id,
		])
	).rows;
}
function dto(row: Run, stepRows: readonly StepRow[]) {
	const order = validateStepDagOrder(row.plan_json.steps).topologicalOrder;
	return {
		id: row.id,
		workflowId: row.workflow_id,
		executionId: row.execution_id,
		revision: row.plan_json.revision,
		planDigest: row.plan_digest,
		completedStepIds: order.filter((id) =>
			stepRows.some((s) => s.step_id === id && s.state === 'completed'),
		),
		status: row.status,
		sequence: row.sequence,
		tailHash: row.tail_hash,
		completedSteps: stepRows.filter((s) => s.state === 'completed').length,
		stepCount: order.length,
		resumeFromStepId:
			row.status === 'completed'
				? null
				: (order.find((id) => !stepRows.some((s) => s.step_id === id && s.state === 'completed')) ??
					null),
	};
}
async function append(
	db: SqlQueryExecutor,
	row: Run,
	kind: JournalKind,
	stepId: string | null,
	data: Nrj8nJson,
	status: Run['status'],
) {
	const event = buildJournalEvent({
		tenantId: row.tenant_id,
		runId: row.id,
		sequence: row.sequence + 1,
		prevHash: row.tail_hash,
		kind,
		stepId,
		data,
	});
	await db.query(
		`INSERT INTO ${events(db)}(tenant_id,run_id,sequence,prev_hash,event_hash,kind,step_id,data_json) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb)`,
		[
			row.tenant_id,
			row.id,
			event.sequence,
			event.prevHash,
			event.eventHash,
			kind,
			stepId,
			JSON.stringify(data),
		],
	);
	const result = await db.query<Run>(
		`UPDATE ${runs(db)} SET sequence=$3,tail_hash=$4,status=$5 WHERE tenant_id=$1 AND id=$2 AND sequence=$6 RETURNING *`,
		[row.tenant_id, row.id, event.sequence, event.eventHash, status, row.sequence],
	);
	if (!result.rows[0]) throw fail('DURABLE_JOURNAL_CONFLICT', 'Execution journal advanced.');
	return result.rows[0];
}
function dependencyCheckpoints(
	step: DurableStep,
	rows: readonly StepRow[],
): DependencyCheckpoint[] {
	return step.dependsOn.map((id) => {
		const dep = rows.find((r) => r.step_id === id && r.state === 'completed');
		if (!dep?.output_ref || !dep.output_digest)
			throw fail('DURABLE_DEPENDENCY_PENDING', 'Dependency has no completed checkpoint.');
		return { stepId: id, outputRef: dep.output_ref, outputDigest: dep.output_digest };
	});
}
function requestFor(r: Run, step: DurableStep, state: StepRow): StepRequest {
	return {
		tenantId: r.tenant_id,
		workflowId: r.workflow_id,
		executionId: r.execution_id,
		revision: r.plan_json.revision,
		runId: r.id,
		stepId: step.stepId,
		kind: step.kind,
		operationId: state.operation_id,
		inputDigest: state.input_digest,
		inputRef: state.input_ref,
		adapterRef: step.adapterRef,
	};
}
async function obtainReceipt(a: DurableAuthority, p: Principal, request: StepRequest) {
	const lookup = await a.lookupStep(p, request);
	let receipt: StepReceipt | null;
	if (lookup.state === 'found') receipt = lookup.receipt;
	else if (lookup.state === 'unknown') return null;
	else {
		if (request.kind !== 'pure' && !(await a.canExecuteIdempotently(p, request)))
			throw fail(
				'DURABLE_PROVIDER_UNSAFE',
				'External adapter cannot guarantee durable idempotency.',
				503,
			);
		receipt = await a.executeStep(p, request);
	}
	if (!receipt) return null;
	const signer = await a.resolveSigner(p, request, receipt.keyId);
	if (!signer) throw fail('DURABLE_SIGNER_UNAVAILABLE', 'Step receipt signer unavailable.', 503);
	const expected = {
		tenantId: request.tenantId,
		workflowId: request.workflowId,
		executionId: request.executionId,
		revision: request.revision,
		runId: request.runId,
		stepId: request.stepId,
		kind: request.kind,
		operationId: request.operationId,
		inputDigest: request.inputDigest,
	};
	try {
		return verifyStepReceipt(receipt, expected, signer);
	} catch {
		throw fail('DURABLE_RECEIPT_INVALID', 'Checkpoint receipt signature or scope invalid.');
	}
}
function validateProjectionGenesis(row: Run, first: JournalEvent | undefined) {
	if (
		!first ||
		first.kind !== 'execution_created' ||
		typeof first.data !== 'object' ||
		first.data === null ||
		Array.isArray(first.data) ||
		first.data.planDigest !== row.plan_digest ||
		first.data.revision !== row.plan_json.revision
	)
		throw fail('DURABLE_JOURNAL_CHANGED', 'Journal genesis does not bind the immutable plan.');
}
function validateProjectionReceipts(stepRows: readonly StepRow[], events: readonly JournalEvent[]) {
	// The chain and immutable receipt rows must agree, including every
	// materialized output and receipt identity. Provider signatures were
	// checked before append; verify stored receipt digests again here.
	for (const event of events) {
		if (event.kind !== 'step_completed' && event.kind !== 'step_failed') continue;
		const step = stepRows.find((s) => s.step_id === event.stepId);
		const data = event.data;
		if (
			!step?.receipt_json ||
			typeof data !== 'object' ||
			data === null ||
			Array.isArray(data) ||
			data.receiptDigest !== journalHash(step.receipt_json) ||
			data.operationId !== step.operation_id ||
			data.inputDigest !== step.input_digest ||
			data.outputRef !== step.output_ref ||
			data.outputDigest !== step.output_digest ||
			data.outcome !== step.receipt_json.outcome ||
			(event.kind === 'step_completed' ? step.state !== 'completed' : step.state !== 'failed')
		)
			throw fail('DURABLE_JOURNAL_CHANGED', 'Journal step receipt inventory mismatch.');
	}
}
export class DurableExecutionService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: DurableAuthority,
	) {}
	async create(p: Principal, key: string, raw: CreateDurableExecutionInput) {
		const input = CreateDurableExecutionSchema.parse(raw);
		await authorize(this.authority, p, input.workflowId, 'start');
		const source = await this.authority.readPlan(p, input);
		if (
			!source ||
			source.tenantId !== p.tenantId ||
			source.workflowId !== input.workflowId ||
			source.executionId !== input.executionId ||
			(input.revision !== undefined && source.revision !== input.revision)
		)
			throw fail('DURABLE_PLAN_UNVERIFIED', 'Execution revision unavailable.', 403);
		const plan = normalizeDurablePlan(source),
			digest = journalHash(plan),
			id = journalHash(['f41-run', p.tenantId, input.workflowId, input.executionId]);
		if (input.expectedPlanDigest !== undefined && digest !== input.expectedPlanDigest)
			throw fail('DURABLE_PLAN_CONFLICT', 'Pinned execution plan digest mismatch.');
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f41.create',
				idempotencyKey: key,
				request: { ...input, planDigest: digest },
			},
			async (db) => {
				const inserted = await db.query(
					`INSERT INTO ${runs(db)}(id,tenant_id,workflow_id,execution_id,plan_json,plan_digest,sequence,tail_hash,status) VALUES($1,$2,$3,$4,$5::jsonb,$6,0,$7,'running') ON CONFLICT(id) DO NOTHING RETURNING id`,
					[
						id,
						p.tenantId,
						input.workflowId,
						input.executionId,
						JSON.stringify(plan),
						digest,
						JOURNAL_GENESIS,
					],
				);
				const row = await read(db, p, id, true);
				if (!row || row.plan_digest !== digest)
					throw fail('DURABLE_PLAN_CONFLICT', 'Pinned execution plan changed.');
				if (inserted.rowCount === 1) {
					await append(
						db,
						row,
						'execution_created',
						null,
						{
							planDigest: digest,
							revision: plan.revision,
							initialInputDigest: plan.initialInputDigest,
						},
						'running',
					);
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: id,
						topic: 'nrj8n.durable.advance',
						payload: { id },
					});
				}
				return { id };
			},
		);
		return await this.getById(p, id);
	}
	async getById(p: Principal, id: string) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) return null;
		await authorize(this.authority, p, row.workflow_id, 'read');
		return dto(row, await readSteps(this.db, p, id));
	}
	async journal(p: Principal, id: string) {
		const row = await this.required(p, id, 'read');
		const records = (
			await this.db.query<EventRow>(
				`SELECT * FROM ${events(this.db)} WHERE tenant_id=$1 AND run_id=$2 ORDER BY sequence`,
				[p.tenantId, id],
			)
		).rows;
		const evidence: JournalEvent[] = records.map((e) => ({
			tenantId: e.tenant_id,
			runId: e.run_id,
			sequence: e.sequence,
			prevHash: e.prev_hash,
			eventHash: e.event_hash,
			kind: e.kind,
			stepId: e.step_id,
			data: e.data_json,
		}));
		const verified = verifyDurableJournal(p.tenantId, id, evidence);
		if (verified.sequence !== row.sequence || verified.tailHash !== row.tail_hash)
			throw fail('DURABLE_JOURNAL_CHANGED', 'Journal head changed; retry a consistent snapshot.');
		return { events: evidence, ...verified };
	}

	/** Canonical F01 projection receipt. Verify the real immutable journal and
	 * its step inventory rather than signing a client-provided completion count. */
	async projection(p: Principal, id: string, includeReplayEvidence = false) {
		const row = await this.required(p, id, 'read');
		if (journalHash(normalizeDurablePlan(row.plan_json)) !== row.plan_digest)
			throw fail('DURABLE_PLAN_CONFLICT', 'Persisted plan digest changed.');
		const chain = await this.journal(p, id);
		validateProjectionGenesis(row, chain.events[0]);
		const stepRows = await readSteps(this.db, p, id);
		const latest = await read(this.db, p, id);
		if (
			!latest ||
			row.sequence !== latest.sequence ||
			row.tail_hash !== latest.tail_hash ||
			chain.sequence !== row.sequence ||
			chain.tailHash !== row.tail_hash
		)
			throw fail('DURABLE_JOURNAL_CHANGED', 'Journal changed; retry a consistent snapshot.');
		const order = validateStepDagOrder(row.plan_json.steps).topologicalOrder;
		const completed = chain.events.filter((e) => e.kind === 'step_completed').map((e) => e.stepId);
		if (
			completed.some((step, i) => step !== order[i]) ||
			stepRows.filter((s) => s.state === 'completed').length !== completed.length ||
			completed.some(
				(step) => !stepRows.some((s) => s.step_id === step && s.state === 'completed'),
			) ||
			(row.status === 'completed' && completed.length !== order.length)
		)
			throw fail('DURABLE_JOURNAL_CHANGED', 'Journal completion inventory mismatch.');
		validateProjectionReceipts(stepRows, chain.events);
		const projection = {
			runId: row.id,
			planDigest: row.plan_digest,
			revision: row.plan_json.revision,
			sequence: row.sequence,
			tailHash: row.tail_hash,
			status: row.status,
			completedStepIds: order.slice(0, completed.length),
		};
		if (!includeReplayEvidence) return projection;
		if (row.status !== 'completed' || completed.length < 1 || completed.length > 100)
			throw fail(
				'DURABLE_REPLAY_UNAVAILABLE',
				'Replay requires a complete journal of at most 100 steps.',
			);
		const checkpoints = order.map((stepId, stepIndex) => {
			const step = stepRows.find((s) => s.step_id === stepId);
			if (
				!step ||
				!Hex.safeParse(step.input_digest).success ||
				!Hex.safeParse(step.output_digest).success
			)
				throw fail('DURABLE_JOURNAL_CHANGED', 'Replay checkpoint digest missing.');
			return {
				stepIndex,
				nodeId: stepId,
				inputDigest: step.input_digest,
				outputDigest: step.output_digest,
			};
		});
		return { ...projection, checkpoints };
	}

	/** Advances exactly one next step. A crash after a provider effect but before
	 * checkpoint completion leaves a reserved stable operation; resume retrieves
	 * that receipt, never recomputes the already reserved input or a prior step. */
	async update(p: Principal, raw: UpdateDurableExecutionInput) {
		const { runId } = UpdateDurableExecutionSchema.parse(raw),
			row = await this.required(p, runId, 'execute');
		if (row.status === 'completed' || row.status === 'failed')
			return dto(row, await readSteps(this.db, p, runId));
		const states = await readSteps(this.db, p, runId),
			order = validateStepDagOrder(row.plan_json.steps).topologicalOrder;
		const next = order.find(
			(id) => !states.some((s) => s.step_id === id && s.state === 'completed'),
		);
		const step = row.plan_json.steps.find((s) => s.stepId === next);
		if (!step) throw fail('DURABLE_STATE_INVALID', 'No next checkpoint exists.');
		let reserved = states.find((s) => s.step_id === step.stepId);
		if (!reserved) {
			const input = await this.authority.resolveInput(
				p,
				row.plan_json,
				step,
				dependencyCheckpoints(step, states),
			);
			if (
				!input ||
				!Ref.safeParse(input.inputRef).success ||
				!Hex.safeParse(input.inputDigest).success
			)
				throw fail('DURABLE_INPUT_UNVERIFIED', 'Step input checkpoint unavailable.', 503);
			await this.reserve(p, row, step, input);
			reserved = (await readSteps(this.db, p, runId)).find((s) => s.step_id === step.stepId);
		}
		if (!reserved) throw Error('Step reservation missing.');
		if (reserved.state !== 'reserved') return await this.getById(p, runId);
		const receipt = await obtainReceipt(this.authority, p, requestFor(row, step, reserved));
		if (!receipt) return await this.getById(p, runId);
		await this.complete(p, row, reserved, receipt, order.length);
		return await this.getById(p, runId);
	}
	private async reserve(p: Principal, row: Run, step: DurableStep, input: InputCheckpoint) {
		const op = journalHash(['f41-step', row.id, step.stepId]);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f41.reserve',
				idempotencyKey: op,
				request: { id: row.id, stepId: step.stepId, ...input },
			},
			async (db) => {
				const current = await read(db, p, row.id, true);
				if (!current || current.status === 'failed' || current.status === 'completed')
					throw fail('DURABLE_STATE_INVALID', 'Execution is terminal.');
				const states = await readSteps(db, p, row.id),
					prior = states.find((s) => s.step_id === step.stepId);
				if (prior) {
					if (prior.input_digest !== input.inputDigest || prior.input_ref !== input.inputRef)
						throw fail('DURABLE_INPUT_CONFLICT', 'Step input changed after reservation.');
					return { id: row.id };
				}
				dependencyCheckpoints(step, states);
				if (states.some((s) => s.state === 'reserved'))
					throw fail('DURABLE_STEP_CONFLICT', 'Another checkpoint is reserved.');
				await db.query(
					`INSERT INTO ${steps(db)}(tenant_id,run_id,step_id,operation_id,input_ref,input_digest,state) VALUES($1,$2,$3,$4,$5,$6,'reserved')`,
					[p.tenantId, row.id, step.stepId, op, input.inputRef, input.inputDigest],
				);
				await append(
					db,
					current,
					'step_reserved',
					step.stepId,
					{ operationId: op, inputRef: input.inputRef, inputDigest: input.inputDigest },
					step.kind === 'approval' ? 'paused_hitl' : 'running',
				);
				return { id: row.id };
			},
		);
	}
	private async complete(
		p: Principal,
		row: Run,
		reserved: StepRow,
		receipt: StepReceipt,
		total: number,
	) {
		const digest = journalHash(receipt),
			completed = receipt.outcome === 'completed';
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f41.complete',
				idempotencyKey: reserved.operation_id,
				request: { id: row.id, receiptDigest: digest },
			},
			async (db) => {
				const current = await read(db, p, row.id, true);
				if (!current) throw Error('Execution missing.');
				const prior = (await readSteps(db, p, row.id)).find((s) => s.step_id === reserved.step_id);
				if (
					!prior ||
					prior.operation_id !== receipt.operationId ||
					prior.input_digest !== receipt.inputDigest
				)
					throw fail('DURABLE_RECEIPT_CONFLICT', 'Reservation changed.');
				if (prior.state !== 'reserved') {
					if (!prior.receipt_json || journalHash(prior.receipt_json) !== digest)
						throw fail('DURABLE_RECEIPT_CONFLICT', 'Step receipt changed.');
					return { id: row.id };
				}
				await db.query(
					`UPDATE ${steps(db)} SET state=$4,output_ref=$5,output_digest=$6,receipt_json=$7::jsonb WHERE tenant_id=$1 AND run_id=$2 AND step_id=$3`,
					[
						p.tenantId,
						row.id,
						prior.step_id,
						completed ? 'completed' : 'failed',
						receipt.outputRef,
						receipt.outputDigest,
						JSON.stringify(receipt),
					],
				);
				const head = await append(
					db,
					current,
					completed ? 'step_completed' : 'step_failed',
					prior.step_id,
					{
						operationId: prior.operation_id,
						inputDigest: prior.input_digest,
						receiptDigest: digest,
						outputRef: receipt.outputRef,
						outputDigest: receipt.outputDigest,
						outcome: receipt.outcome,
					},
					completed ? 'running' : 'failed',
				);
				const count = (await readSteps(db, p, row.id)).filter(
					(s) => s.state === 'completed',
				).length;
				if (completed && count === total)
					await append(
						db,
						head,
						'execution_completed',
						null,
						{ completedSteps: count },
						'completed',
					);
				return { id: row.id };
			},
		);
	}
	async dispatch(p: Principal) {
		scope(p);
		const box = new PostgresNrj8nOutbox(this.db),
			[event] = await box.claim(p.tenantId, 1, 300, 'nrj8n.durable.advance');
		if (!event) return null;
		try {
			const payload = z.object({ id: Hex }).strict().parse(event.payload),
				result = await this.update(p, { runId: payload.id });
			if (result?.status === 'completed' || result?.status === 'failed') {
				if (!(await box.complete(p.tenantId, event.id, event.leaseId)))
					throw fail('DURABLE_LEASE_LOST', 'Worker lease expired.');
			} else
				await box.retry(
					p.tenantId,
					event.id,
					event.leaseId,
					result?.status === 'paused_hitl' ? 60 : 1,
				);
			return result;
		} catch (error) {
			await box.retry(p.tenantId, event.id, event.leaseId, 5);
			throw error;
		}
	}
	private async required(p: Principal, id: string, action: Action) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) throw fail('DURABLE_NOT_FOUND', 'Execution not found.', 404);
		await authorize(this.authority, p, row.workflow_id, action);
		return row;
	}
}
export { validateStepDagOrder };
