import { randomUUID, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	agentDigest,
	verifyAgentPlan,
	verifyAgentStep,
	compileBoundedPlan,
	type AgentPlanReceipt,
	type AgentStepReceipt,
	type AgentPlanStep,
	type AgentToolPolicy,
} from './r03-f35-verified-plan';
export { validatePlanDagKahn, formatAgentSseFrame } from './r03-f35-verified-plan';
export const AUTONOMOUS_AGENT_EVENT_TYPE =
	'com.kestrel.r03.self_optimizing_autonomous_domain_agent_v2.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Id = z.string().uuid(),
	Money = z.number().int().min(0).max(50000000);
const Tool = z
	.object({
		toolRef: Ref,
		mode: z.enum(['read', 'draft', 'approval-required']),
		maxCostMicros: Money,
	})
	.strict();
const Profile = z
	.object({
		tenantId: Ref,
		actorId: Ref,
		workspaceId: Ref,
		profileRef: Ref,
		policyRevision: Ref,
		goalRef: Ref,
		goalDigest: Hex,
		planningCapMicros: Money,
		budgetCeilingMicros: Money,
		stepCeiling: z.number().int().min(1).max(25),
		tools: z.array(Tool).min(1).max(64),
	})
	.strict();
export const CreateAutonomousAgentRunSchema = z
	.object({
		workspaceId: Ref,
		profileRef: Ref,
		goalRef: Ref,
		maxSteps: z.number().int().min(1).max(25),
		maxBudgetMicros: Money.positive(),
	})
	.strict();
export const UpdateAutonomousAgentRunSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('halt') })
	.strict();
export type VerifiedAgentProfile = z.infer<typeof Profile>;
export type CreateAutonomousAgentRunInput = z.infer<typeof CreateAutonomousAgentRunSchema>;
type P = { tenantId: string; actorId: string };
type Signed<T> = { receipt: T; signature: string };
/** absent is authoritative: no operation started and any stale submission is fenced. Otherwise use unknown. */
type Lookup<T> = { state: 'absent' } | { state: 'unknown' } | ({ state: 'found' } & Signed<T>);
type Run = Record<string, unknown> & {
	id: string;
	actor_id: string;
	workspace_id: string;
	profile_json: VerifiedAgentProfile;
	profile_digest: string;
	max_steps: number;
	max_budget_micros: number;
	spent_micros: number;
	reserved_micros: number;
	state: 'planning' | 'running' | 'waiting_approval' | 'halt_requested' | 'completed' | 'halted';
	version: number;
	plan_json: AgentPlanReceipt | null;
	plan_digest: string | null;
	plan_signature: string | null;
	halt_reason: string | null;
};
type CompiledStep = AgentPlanStep & {
	order: number;
	mode: AgentToolPolicy['mode'];
	capMicros: number;
};
type Step = Record<string, unknown> & {
	step_id: string;
	step_json: CompiledStep;
	order_index: number;
	cap_micros: number;
	state: 'pending' | 'queued' | 'completed' | 'failed' | 'cancelled';
	binding: string | null;
	operation_id: string | null;
	approval_digest: string | null;
	receipt_json: AgentStepReceipt | null;
	receipt_signature: string | null;
};
export interface AutonomousAgentAuthority {
	authorize(
		p: P,
		w: string,
		profileRef: string,
		action: 'create' | 'read' | 'halt',
	): Promise<boolean>;
	resolveProfile(p: P, input: CreateAutonomousAgentRunInput): Promise<VerifiedAgentProfile | null>;
	authorizeWorkerPrincipal(p: P): Promise<boolean>;
	authorizeWorker(p: P, profile: VerifiedAgentProfile): Promise<boolean>;
	resolveSigner(p: P, keyId: string, purpose: 'plan' | 'step'): Promise<KeyObject | null>;
	/** Native R38 provider must enforce caps, stable operation lookup and only
	 * read opaque authorized goal refs; returned plan is untrusted until verified. */
	lookupPlan(
		p: P,
		profile: VerifiedAgentProfile,
		binding: string,
		signal?: AbortSignal,
	): Promise<Lookup<AgentPlanReceipt>>;
	planIdempotent(
		p: P,
		profile: VerifiedAgentProfile,
		binding: string,
		maxSteps: number,
		capMicros: number,
		signal?: AbortSignal,
	): Promise<Signed<AgentPlanReceipt>>;
	/** Native R22 grant and F03 exact approval, including authoritative input ref.
	 * No caller-provided approval or model text can authorize an effect. */
	authorizeStep(
		p: P,
		profile: VerifiedAgentProfile,
		step: CompiledStep,
		baseBinding: string,
	): Promise<{ state: 'allowed' | 'pending' | 'denied'; approvalDigest: string | null }>;
	lookupStep(
		p: P,
		profile: VerifiedAgentProfile,
		step: CompiledStep,
		binding: string,
		operationId: string,
		signal?: AbortSignal,
	): Promise<Lookup<AgentStepReceipt>>;
	/** Native F01/F41 executor; enforce exact scoped operation, budget ceiling,
	 * approval and stable idempotency. Fence stale/expired attempts and recheck cancellation immediately before native effect. Never call arbitrary provider/tool URLs. */
	executeStepIdempotent(
		p: P,
		profile: VerifiedAgentProfile,
		step: CompiledStep,
		binding: string,
		operationId: string,
		approvalDigest: string | null,
		dependencies: Array<{ stepId: string; outputRef: string; outputDigest: string }>,
		signal?: AbortSignal,
	): Promise<Signed<AgentStepReceipt>>;
}
export class AutonomousAgentError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AutonomousAgentError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new AutonomousAgentError(status, code, message);
const runs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_autonomous_agent_runs_f35'),
	steps = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f35_steps');
const planTopic = 'nrj8n.f35.plan',
	stepTopic = 'nrj8n.f35.step';
async function read(db: SqlQueryExecutor, p: P, id: string, worker = false, lock = false) {
	const r = (
		await db.query<Run>(
			`SELECT * FROM ${runs(db)} WHERE tenant_id=$1 AND id=$2${worker ? '' : ' AND actor_id=$3'}${lock ? ' FOR UPDATE' : ''}`,
			worker ? [p.tenantId, id] : [p.tenantId, id, p.actorId],
		)
	).rows[0];
	if (!r) throw fail('AGENT_NOT_FOUND', 'Agent run unavailable.', 404);
	return r;
}
async function readStep(db: SqlQueryExecutor, p: P, id: string, stepId: string) {
	const r = (
		await db.query<Step>(
			`SELECT * FROM ${steps(db)} WHERE tenant_id=$1 AND run_id=$2 AND step_id=$3`,
			[p.tenantId, id, stepId],
		)
	).rows[0];
	if (!r) throw fail('AGENT_STEP_NOT_FOUND', 'Agent step unavailable.', 404);
	return r;
}
function planBinding(r: Run) {
	return agentDigest([
		'f35-plan',
		r.id,
		r.profile_digest,
		r.max_steps,
		r.max_budget_micros,
		r.profile_json.planningCapMicros,
	]);
}
function terminal(r: Run) {
	return r.state === 'completed' || r.state === 'halted';
}
async function nativeWait<T>(work: Promise<T>, signal: AbortSignal) {
	if (signal.aborted) {
		void work.catch(() => {});
		throw fail('AGENT_NATIVE_DEADLINE', 'Native operation deadline exceeded.', 503);
	}
	let cancel: () => void = () => {};
	const expired = new Promise<never>((_, reject) => {
		cancel = () =>
			reject(fail('AGENT_NATIVE_DEADLINE', 'Native operation deadline exceeded.', 503));
		signal.addEventListener('abort', cancel, { once: true });
	});
	try {
		return await Promise.race([work, expired]);
	} finally {
		signal.removeEventListener('abort', cancel);
	}
}
export class AutonomousAgentService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: AutonomousAgentAuthority,
	) {}
	private async allow(p: P, w: string, ref: string, action: 'create' | 'read' | 'halt') {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, w, ref, action), true))
			throw fail('AGENT_ACCESS_DENIED', 'Agent profile access denied.', 403);
	}
	private async worker(p: P, r?: Run) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (
			!Object.is(await this.authority.authorizeWorkerPrincipal(p), true) ||
			(r &&
				(!Object.is(await this.authority.authorizeWorker(p, r.profile_json), true) ||
					agentDigest(r.profile_json) !== r.profile_digest))
		)
			throw fail('AGENT_WORKER_DENIED', 'Agent worker or profile scope denied.', 403);
	}
	async create(p: P, key: string, raw: unknown) {
		const i = CreateAutonomousAgentRunSchema.parse(raw);
		await this.allow(p, i.workspaceId, i.profileRef, 'create');
		const profile = Profile.parse(await this.authority.resolveProfile(p, i)),
			pd = agentDigest(profile);
		if (
			profile.tenantId !== p.tenantId ||
			profile.actorId !== p.actorId ||
			profile.workspaceId !== i.workspaceId ||
			profile.profileRef !== i.profileRef ||
			profile.goalRef !== i.goalRef ||
			i.maxSteps > profile.stepCeiling ||
			i.maxBudgetMicros > profile.budgetCeilingMicros ||
			profile.planningCapMicros > i.maxBudgetMicros ||
			new Set(profile.tools.map((t) => t.toolRef)).size !== profile.tools.length
		)
			throw fail('AGENT_PROFILE_SCOPE', 'Native tool/profile budget scope mismatch.', 403);
		return await this.coordinator.execute(
			{ ...p, operation: 'f35.create', idempotencyKey: key, request: { ...i, profileDigest: pd } },
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${runs(db)}(tenant_id,id,actor_id,workspace_id,profile_json,profile_digest,max_steps,max_budget_micros,spent_micros,reserved_micros,state,version) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,0,$9,'planning',1)`,
					[
						p.tenantId,
						id,
						p.actorId,
						i.workspaceId,
						canonicalNrj8nJson(profile),
						pd,
						i.maxSteps,
						i.maxBudgetMicros,
						profile.planningCapMicros,
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: id,
					topic: planTopic,
					payload: { id },
				});
				return { id, state: 'planning', version: 1, reservedMicros: profile.planningCapMicros };
			},
		);
	}
	private async enqueue(db: SqlQueryExecutor, p: P, id: string, stepId: string) {
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: id + ':' + stepId,
			topic: stepTopic,
			payload: { id, stepId },
		});
	}
	async planNext(p: P) {
		await this.worker(p);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 120, planTopic);
		if (!claim) return null;
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 90000);
		try {
			const { id } = z.object({ id: Id }).strict().parse(claim.payload),
				r = await read(this.db, p, id, true);
			await this.worker(p, r);
			if (r.plan_json || terminal(r)) {
				await box.complete(p.tenantId, claim.id, claim.leaseId);
				return { id, state: r.state };
			}
			const binding = planBinding(r),
				prior = await nativeWait(
					this.authority.lookupPlan(p, r.profile_json, binding, controller.signal),
					controller.signal,
				);
			if (prior.state !== 'found' && prior.state !== 'absent')
				throw fail('AGENT_PLAN_UNKNOWN', 'Planner outcome unavailable; no blind replay.', 503);
			if (prior.state === 'absent' && (await read(this.db, p, id, true)).state === 'halt_requested')
				return await this.stop(p, r, claim, 'halt_requested');
			const signed =
				prior.state === 'found'
					? prior
					: await nativeWait(
							this.authority.planIdempotent(
								p,
								r.profile_json,
								binding,
								r.max_steps,
								r.reserved_micros,
								controller.signal,
							),
							controller.signal,
						);
			const key = await this.authority.resolveSigner(p, signed.receipt.keyId, 'plan');
			if (!key) throw fail('AGENT_SIGNER_DENIED', 'Trusted planner signer unavailable.', 403);
			verifyAgentPlan(signed.receipt, binding, r.reserved_micros, signed.signature, key);
			let compiled: ReturnType<typeof compileBoundedPlan> | null = null;
			try {
				compiled = compileBoundedPlan(
					signed.receipt,
					r.profile_json.tools,
					r.max_steps,
					r.max_budget_micros,
				);
			} catch {
				/* Signed invalid plan is charged and halted, never executed. */
			}
			return await this.coordinator.execute(
				{
					...p,
					operation: 'f35.plan',
					idempotencyKey: agentDigest([claim.id, claim.leaseId]),
					request: { id, receiptDigest: agentDigest(signed) },
				},
				async (db) => {
					const current = await read(db, p, id, true, true);
					if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
						throw fail('AGENT_LEASE_LOST', 'Planner lease expired.');
					const halt = current.state === 'halt_requested' || compiled === null,
						initial = compiled?.steps[0],
						planDigest = agentDigest(signed.receipt);
					if (!halt && compiled && initial) {
						for (const item of compiled.steps)
							await db.query(
								`INSERT INTO ${steps(db)}(tenant_id,run_id,step_id,step_json,order_index,cap_micros,state) VALUES($1,$2,$3,$4::jsonb,$5,$6,$7)`,
								[
									p.tenantId,
									id,
									item.id,
									canonicalNrj8nJson(item),
									item.order,
									item.capMicros,
									item.order === 0 ? 'queued' : 'pending',
								],
							);
						await this.enqueue(db, p, id, initial.id);
					}
					await db.query(
						`UPDATE ${runs(db)} SET plan_json=$3::jsonb,plan_digest=$4,plan_signature=$5,spent_micros=$6,reserved_micros=$7,state=$8,halt_reason=$9,version=version+1 WHERE tenant_id=$1 AND id=$2`,
						[
							p.tenantId,
							id,
							canonicalNrj8nJson(signed.receipt),
							planDigest,
							signed.signature,
							signed.receipt.planningCostMicros,
							halt ? 0 : initial!.capMicros,
							halt ? 'halted' : 'running',
							halt ? (compiled === null ? 'invalid_plan' : 'halt_requested') : null,
						],
					);
					return {
						id,
						state: halt ? 'halted' : 'running',
						spentMicros: signed.receipt.planningCostMicros,
					};
				},
			);
		} catch (e) {
			await box.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw e;
		} finally {
			clearTimeout(timer);
			controller.abort();
		}
	}
	private async stop(
		p: P,
		r: Run,
		claim: { id: string; leaseId: string },
		reason: string,
		stepId?: string,
	) {
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f35.stop',
				idempotencyKey: agentDigest([claim.id, claim.leaseId]),
				request: { id: r.id, reason, stepId: stepId ?? null },
			},
			async (db) => {
				const current = await read(db, p, r.id, true, true);
				if (terminal(current)) throw fail('AGENT_STATE_CHANGED', 'Agent already terminal.');
				if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
					throw fail('AGENT_LEASE_LOST', 'Agent lease expired.');
				if (stepId)
					await db.query(
						`UPDATE ${steps(db)} SET state='cancelled' WHERE tenant_id=$1 AND run_id=$2 AND step_id=$3 AND state='queued'`,
						[p.tenantId, r.id, stepId],
					);
				await db.query(
					`UPDATE ${runs(db)} SET state='halted',halt_reason=$3,reserved_micros=0,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, r.id, reason],
				);
				return { id: r.id, state: 'halted', reason };
			},
		);
	}
	private async dependencies(p: P, id: string, s: Step) {
		const dependencies: Array<{ stepId: string; outputRef: string; outputDigest: string }> = [];
			for (const dep of s.step_json.dependsOn) {
				const row = await readStep(this.db, p, id, dep);
				if (row.state !== 'completed' || !row.receipt_json)
					throw fail('AGENT_DEPENDENCY_PENDING', 'Unfinished dependency.');
				dependencies.push({
					stepId: dep,
					outputRef: row.receipt_json.outputRef,
					outputDigest: row.receipt_json.outputDigest,
				});
			}
		return dependencies;
	}
	async stepNext(p: P) {
		await this.worker(p);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 120, stepTopic);
		if (!claim) return null;
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 90000);
		try {
			const { id, stepId } = z.object({ id: Id, stepId: Ref }).strict().parse(claim.payload),
				r = await read(this.db, p, id, true);
			await this.worker(p, r);
			let s = await readStep(this.db, p, id, stepId);
			if (terminal(r) || s.state !== 'queued') {
				await box.complete(p.tenantId, claim.id, claim.leaseId);
				return { id, state: r.state };
			}
			if (!r.plan_digest || r.reserved_micros !== s.cap_micros)
				throw fail('AGENT_RESERVATION_SCOPE', 'Step reservation mismatch.');
			const dependencies = await this.dependencies(p, id, s);
			const base = agentDigest([
				'f35-step-scope',
				id,
				r.profile_digest,
				r.plan_digest,
				s.step_json,
				dependencies,
			]);
			if (!s.operation_id) {
				if (r.state === 'halt_requested')
					return await this.stop(p, r, claim, 'halt_requested', stepId);
				const a = await this.authority.authorizeStep(p, r.profile_json, s.step_json, base);
				if (a.state === 'denied') return await this.stop(p, r, claim, 'approval_denied', stepId);
				if (
					a.state !== 'allowed' ||
					(s.step_json.mode === 'approval-required' && !a.approvalDigest)
				) {
					await this.db.query(
						`UPDATE ${runs(this.db)} SET state='waiting_approval',version=version+1 WHERE tenant_id=$1 AND id=$2 AND state='running'`,
						[p.tenantId, id],
					);
					await box.retry(p.tenantId, claim.id, claim.leaseId, 30);
					return { id, state: 'waiting_approval' };
				}
				if (a.approvalDigest !== null && !Hex.safeParse(a.approvalDigest).success)
					throw fail('AGENT_APPROVAL_SCOPE', 'Invalid native approval digest.', 403);
				const binding = agentDigest([base, a.approvalDigest]),
					operation = agentDigest(['f35-op', id, stepId, binding]);
				await this.coordinator.execute(
					{
						...p,
						operation: 'f35.attempt',
						idempotencyKey: operation,
						request: { id, stepId, binding },
					},
					async (db) => {
						const current = await read(db, p, id, true, true);
						if (terminal(current) || current.state === 'halt_requested')
							throw fail('AGENT_HALTED', 'Agent halt requested.');
						const changed = await db.query(
							`UPDATE ${steps(db)} SET binding=$4,operation_id=$5,approval_digest=$6 WHERE tenant_id=$1 AND run_id=$2 AND step_id=$3 AND state='queued' AND operation_id IS NULL RETURNING step_id`,
							[p.tenantId, id, stepId, binding, operation, a.approvalDigest],
						);
						if (changed.rowCount !== 1) throw fail('AGENT_STEP_CHANGED', 'Step attempt changed.');
						return { id, stepId };
					},
				);
				s = await readStep(this.db, p, id, stepId);
			}
			if (!s.operation_id || !s.binding)
				throw fail('AGENT_ATTEMPT_MISSING', 'Durable step binding missing.');
			const prior = await nativeWait(
				this.authority.lookupStep(
					p,
					r.profile_json,
					s.step_json,
					s.binding,
					s.operation_id,
					controller.signal,
				),
				controller.signal,
			);
			if (prior.state !== 'found' && prior.state !== 'absent')
				throw fail('AGENT_STEP_UNKNOWN', 'Native execution outcome unknown; no blind replay.', 503);
			let signed: Signed<AgentStepReceipt>;
			if (prior.state === 'found') signed = prior;
			else {
				const current = await read(this.db, p, id, true);
				if (current.state === 'halt_requested' || terminal(current))
					return await this.stop(p, r, claim, 'halt_requested', stepId);
				const a = await this.authority.authorizeStep(p, r.profile_json, s.step_json, base);
				if (a.state !== 'allowed' || a.approvalDigest !== s.approval_digest)
					return await this.stop(p, r, claim, 'approval_revoked', stepId);
				signed = await nativeWait(
					this.authority.executeStepIdempotent(
						p,
						r.profile_json,
						s.step_json,
						s.binding,
						s.operation_id,
						s.approval_digest,
						dependencies,
						controller.signal,
					),
					controller.signal,
				);
			}
			const key = await this.authority.resolveSigner(p, signed.receipt.keyId, 'step');
			if (!key) throw fail('AGENT_SIGNER_DENIED', 'Trusted executor signer unavailable.', 403);
			verifyAgentStep(
				signed.receipt,
				s.binding,
				s.operation_id,
				stepId,
				s.cap_micros,
				signed.signature,
				key,
			);
			return await this.coordinator.execute(
				{
					...p,
					operation: 'f35.step',
					idempotencyKey: agentDigest([claim.id, claim.leaseId]),
					request: { id, stepId, receiptDigest: agentDigest(signed) },
				},
				async (db) => {
					const current = await read(db, p, id, true, true);
					if (
						current.reserved_micros !== s.cap_micros ||
						!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId))
					)
						throw fail('AGENT_LEASE_LOST', 'Agent reservation or lease changed.');
					const spent = current.spent_micros + signed.receipt.costMicros;
					await db.query(
						`UPDATE ${steps(db)} SET state=$4,receipt_json=$5::jsonb,receipt_signature=$6 WHERE tenant_id=$1 AND run_id=$2 AND step_id=$3 AND state='queued'`,
						[
							p.tenantId,
							id,
							stepId,
							signed.receipt.outcome,
							canonicalNrj8nJson(signed.receipt),
							signed.signature,
						],
					);
					const next = (
						await db.query<Step>(
							`SELECT * FROM ${steps(db)} WHERE tenant_id=$1 AND run_id=$2 AND state='pending' ORDER BY order_index LIMIT 1`,
							[p.tenantId, id],
						)
					).rows[0];
					const halted = current.state === 'halt_requested' || signed.receipt.outcome === 'failed',
						state = halted ? 'halted' : next ? 'running' : 'completed',
						reserve = halted ? 0 : (next?.cap_micros ?? 0);
					if (spent + reserve > current.max_budget_micros)
						throw fail('AGENT_BUDGET_EXCEEDED', 'Agent reservation exceeds ceiling.');
					if (!halted && next) {
						await db.query(
							`UPDATE ${steps(db)} SET state='queued' WHERE tenant_id=$1 AND run_id=$2 AND step_id=$3 AND state='pending'`,
							[p.tenantId, id, next.step_id],
						);
						await this.enqueue(db, p, id, next.step_id);
					}
					await db.query(
						`UPDATE ${runs(db)} SET spent_micros=$3,reserved_micros=$4,state=$5,halt_reason=$6,version=version+1 WHERE tenant_id=$1 AND id=$2`,
						[
							p.tenantId,
							id,
							spent,
							reserve,
							state,
							halted
								? current.state === 'halt_requested'
									? 'halt_requested'
									: 'step_failed'
								: null,
						],
					);
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: id + ':result:' + stepId,
						topic: AUTONOMOUS_AGENT_EVENT_TYPE,
						payload: {
							id,
							stepId,
							state,
							spentMicros: spent,
							outputDigest: signed.receipt.outputDigest,
						},
					});
					return { id, state, spentMicros: spent, reservedMicros: reserve };
				},
			);
		} catch (e) {
			await box.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw e;
		} finally {
			clearTimeout(timer);
			controller.abort();
		}
	}
	async update(p: P, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const i = UpdateAutonomousAgentRunSchema.parse(raw),
			r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.profile_json.profileRef, 'halt');
		return await this.coordinator.execute(
			{ ...p, operation: 'f35.haltRequest', idempotencyKey: key, request: { id, ...i } },
			async (db) => {
				const changed = await db.query(
					`UPDATE ${runs(db)} SET state='halt_requested',version=version+1 WHERE tenant_id=$1 AND id=$2 AND version=$3 AND state IN('planning','running','waiting_approval') RETURNING id`,
					[p.tenantId, id, i.version],
				);
				if (changed.rowCount !== 1) throw fail('AGENT_VERSION_CONFLICT', 'Run state changed.');
				return { id, state: 'halt_requested', version: i.version + 1 };
			},
		);
	}
	async getById(p: P, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.profile_json.profileRef, 'read');
		const completed = (
			await this.db.query<{ count: string }>(
				`SELECT count(*)::text AS count FROM ${steps(this.db)} WHERE tenant_id=$1 AND run_id=$2 AND state='completed'`,
				[p.tenantId, id],
			)
		).rows[0];
		return {
			id,
			state: r.state,
			version: r.version,
			maxBudgetMicros: r.max_budget_micros,
			spentMicros: r.spent_micros,
			reservedMicros: r.reserved_micros,
			completedStepCount: Number(completed?.count ?? 0),
			haltReason: r.halt_reason,
		};
	}
}
