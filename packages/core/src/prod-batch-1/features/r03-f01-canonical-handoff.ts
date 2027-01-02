import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../db/nrj8n-mutation';
import {
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
	type FeatureStateRow,
} from '../db/postgres-repository';
import {
	type DagNodeSchema,
	CreateDurableDagSchema,
	DurableDagWorkflowService,
	normalizeDagNodes,
	validateAndSortDag,
	type DurableDagPayload,
	type DagExecutionTarget,
	type CanonicalDagProjection,
} from './r03-f01-durable-dag';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/);
export const CanonicalDagPrincipalSchema = z.object({ tenantId: Ref, actorId: Ref }).strict();
export type CanonicalDagPrincipal = z.infer<typeof CanonicalDagPrincipalSchema>;
export const CanonicalDagPlanSchema = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		executionId: Ref,
		revision: Digest,
		initialInputRef: Ref,
		initialInputDigest: Digest,
		steps: z
			.array(
				z
					.object({
						stepId: Ref,
						dependsOn: z.array(Ref).max(64),
						kind: z.enum(['pure', 'external', 'approval']),
						adapterRef: Ref,
					})
					.strict(),
			)
			.min(1)
			.max(250),
	})
	.strict();
export type CanonicalDagPlan = z.infer<typeof CanonicalDagPlanSchema>;
export const CanonicalDagBindingSchema = z
	.object({
		workflowId: Ref,
		revisionDigest: Digest,
		definitionDigest: Digest,
		steps: z
			.array(
				z
					.object({ stepId: Ref, kind: z.enum(['pure', 'external', 'approval']), adapterRef: Ref })
					.strict(),
			)
			.min(1)
			.max(250),
	})
	.strict();
export type CanonicalDagBinding = z.infer<typeof CanonicalDagBindingSchema>;
export const CanonicalDagReceiptSchema = z
	.object({
		runId: Digest,
		planDigest: Digest,
		revision: Digest,
		sequence: z.number().int().min(1).max(10000),
		tailHash: Digest,
		status: z.enum(['running', 'paused_hitl', 'completed', 'failed']),
		completedStepIds: z.array(Ref).max(250),
	})
	.strict();
export type CanonicalDagReceipt = z.infer<typeof CanonicalDagReceiptSchema>;
export const CanonicalDagSourceReadSchema = z
	.object({
		principal: CanonicalDagPrincipalSchema,
		workflowId: Ref,
		request: z.object({ executionId: Ref, revision: Digest }).strict(),
	})
	.strict();
export const CanonicalDagInputReadSchema = z
	.object({
		principal: CanonicalDagPrincipalSchema,
		workflowId: Ref,
		request: z
			.object({ executionId: Ref, revision: Digest, inputRef: Ref, inputDigest: Digest })
			.strict(),
	})
	.strict();
export type CanonicalDagAction = 'create' | 'read-source' | 'read-input' | 'dispatch' | 'refresh';
export interface CanonicalDagAuthority {
	authorize(
		p: CanonicalDagPrincipal,
		t: DagExecutionTarget,
		action: CanonicalDagAction,
	): Promise<boolean>;
	binding(p: CanonicalDagPrincipal, t: DagExecutionTarget): Promise<CanonicalDagBinding | null>;
	register(p: CanonicalDagPrincipal, plan: CanonicalDagPlan): Promise<CanonicalDagReceipt>;
	status(p: CanonicalDagPrincipal, plan: CanonicalDagPlan): Promise<CanonicalDagReceipt>;
}
export class CanonicalDagError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CanonicalDagError';
	}
}
const denied = () =>
	new CanonicalDagError(
		403,
		'CANONICAL_DAG_DENIED',
		'Canonical DAG scope, revision or adapter binding denied.',
	);
const unavailable = () =>
	new CanonicalDagError(
		503,
		'CANONICAL_DAG_UNAVAILABLE',
		'Canonical runtime authority unavailable; checkpoint retained.',
	);
const conflict = () =>
	new CanonicalDagError(
		409,
		'CANONICAL_DAG_CONFLICT',
		'Canonical runtime plan or journal evidence changed.',
	);
export const canonicalDagDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
export const canonicalDagDefinitionDigest = (nodes: ReadonlyArray<z.infer<typeof DagNodeSchema>>) =>
	canonicalDagDigest(normalizeDagNodes(nodes));
export const canonicalDagRunId = (plan: CanonicalDagPlan) =>
	canonicalDagDigest(['f41-run', plan.tenantId, plan.workflowId, plan.executionId]);
export const canonicalDagRegistration = (plan: CanonicalDagPlan) => ({
	executionId: plan.executionId,
	revision: plan.revision,
	planDigest: canonicalDagDigest(plan),
	operationId: canonicalDagDigest([
		'f01-f41-register-v1',
		plan.tenantId,
		plan.workflowId,
		plan.executionId,
		plan.revision,
	]),
});
type Row = FeatureStateRow<DurableDagPayload>;
function compileNodes(
	nodes: ReadonlyArray<z.infer<typeof DagNodeSchema>>,
	binding: CanonicalDagBinding,
	target: DagExecutionTarget,
) {
	CanonicalDagBindingSchema.parse(binding);
	if (
		binding.workflowId !== target.workflowId ||
		binding.revisionDigest !== target.revisionDigest ||
		binding.definitionDigest !== canonicalDagDefinitionDigest(nodes)
	)
		throw denied();
	const sorted = normalizeDagNodes(nodes),
		byId = new Map(binding.steps.map((s) => [s.stepId, s]));
	if (byId.size !== binding.steps.length || byId.size !== sorted.length) throw denied();
	return sorted.map((n) => {
		const b = byId.get(n.id);
		if (!b || n.dependsOn.length > 64) throw denied();
		return { stepId: n.id, dependsOn: [...n.dependsOn], kind: b.kind, adapterRef: b.adapterRef };
	});
}
export async function authorizeCanonicalDagDefinition(
	authority: CanonicalDagAuthority,
	p: CanonicalDagPrincipal,
	raw: unknown,
) {
	const i = CreateDurableDagSchema.parse(raw);
	if (!i.executionTarget) return;
	CanonicalDagPrincipalSchema.parse(p);
	if (!(await authority.authorize(p, i.executionTarget, 'create'))) throw denied();
	const binding = await authority.binding(p, i.executionTarget);
	if (!binding) throw denied();
	compileNodes(i.nodes, binding, i.executionTarget);
}
export function validateCanonicalDagReceipt(plan: CanonicalDagPlan, receipt: CanonicalDagReceipt) {
	CanonicalDagReceiptSchema.parse(receipt);
	if (
		receipt.runId !== canonicalDagRunId(plan) ||
		receipt.planDigest !== canonicalDagDigest(plan) ||
		receipt.revision !== plan.revision
	)
		throw conflict();
	const order = validateAndSortDag(
		plan.steps.map((n) => ({ id: n.stepId, type: n.kind, dependsOn: n.dependsOn, config: {} })),
	);
	// F41 processes deterministic topological order. A signed count alone is
	// insufficient: the exact ordered prefix of completed node IDs is required.
	if (
		receipt.completedStepIds.length > order.length ||
		receipt.completedStepIds.some((id, i) => id !== order[i]) ||
		(receipt.status === 'completed' && receipt.completedStepIds.length !== order.length)
	)
		throw conflict();
	if (receipt.status !== 'completed' && receipt.completedStepIds.length === order.length)
		throw conflict();
	if (
		receipt.sequence <
		1 + 2 * receipt.completedStepIds.length + (receipt.status === 'completed' ? 1 : 0)
	)
		throw conflict();
	return receipt;
}
function projectState(r: Row, receipt: CanonicalDagReceipt) {
	const old = r.payload.canonicalRun;
	if (old && old.runId !== receipt.runId) throw conflict();
	if (old && old.planDigest !== receipt.planDigest) throw conflict();
	if (old && receipt.sequence <= old.sequence) {
		if (
			receipt.sequence < old.sequence ||
			old.tailHash !== receipt.tailHash ||
			old.status !== receipt.status ||
			canonicalDagDigest(r.payload.completedNodes) !== canonicalDagDigest(receipt.completedStepIds)
		)
			throw conflict();
		return null;
	}
	if (
		r.payload.completedNodes.some((id, i) => receipt.completedStepIds[i] !== id) ||
		['completed', 'failed', 'cancelled'].includes(r.status)
	)
		throw conflict();
	const canonicalRun: CanonicalDagProjection = {
		runId: receipt.runId,
		planDigest: receipt.planDigest,
		sequence: receipt.sequence,
		tailHash: receipt.tailHash,
		status: receipt.status,
	};
	return {
		status: receipt.status === 'paused_hitl' ? 'checkpointed' : receipt.status,
		payload: {
			...r.payload,
			canonicalRun,
			completedNodes: receipt.completedStepIds,
			degradedFallbackUsed: false,
		},
	};
}
const repo = (db: SqlQueryExecutor) =>
	new PostgresFeatureStateRepository<DurableDagPayload>(db, 'nrj8n_core_f01_state_f01');
const result = (r: Row) => ({
	executionId: r.id,
	status: r.status,
	version: r.version,
	canonicalRun: r.payload.canonicalRun ? { ...r.payload.canonicalRun } : null,
	completedNodes: [...r.payload.completedNodes],
});
/** F01 is the immutable compiler/checkpoint ingress. F41 owns node execution
 * and the append-only journal; F01 reflects only verified canonical receipts. */
export class CanonicalDagHandoffService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly encryptionKeyHex: string,
		private readonly authority: CanonicalDagAuthority,
	) {}
	private domain(db: SqlQueryExecutor) {
		return new DurableDagWorkflowService({
			repo: repo(db),
			ledger: new PostgresUsageLedgerRepository(db),
			encryptionKeyHex: this.encryptionKeyHex,
		});
	}
	private async record(p: CanonicalDagPrincipal, id: string) {
		CanonicalDagPrincipalSchema.parse(p);
		Ref.parse(id);
		const r = await repo(this.db).findById(p.tenantId, id);
		if (!r) throw new CanonicalDagError(404, 'CANONICAL_DAG_NOT_FOUND', 'DAG execution not found.');
		return r;
	}
	private async compile(p: CanonicalDagPrincipal, r: Row, action: CanonicalDagAction) {
		const target = r.payload.executionTarget;
		if (!target || !r.payload.requestedBy) throw unavailable();
		if (!(await this.authority.authorize(p, target, action))) throw denied();
		const binding = await this.authority.binding(p, target);
		if (!binding) throw denied();
		const service = this.domain(this.db),
			nodes = service.decryptDefinition(r),
			initial = service.decryptCheckpoint(r);
		const plan = CanonicalDagPlanSchema.parse({
			tenantId: p.tenantId,
			workflowId: target.workflowId,
			executionId: r.id,
			revision: target.revisionDigest,
			initialInputRef: 'f01:' + r.id + ':initial',
			initialInputDigest: canonicalDagDigest(initial),
			steps: compileNodes(nodes, binding, target),
		});
		return { plan, initial };
	}
	async planRead(p: CanonicalDagPrincipal, workflow: string, id: string, revision: string) {
		const r = await this.record(p, id),
			{ plan } = await this.compile(p, r, 'read-source');
		if (plan.workflowId !== workflow || plan.revision !== revision) throw denied();
		return plan;
	}
	async inputRead(
		p: CanonicalDagPrincipal,
		workflow: string,
		id: string,
		revision: string,
		inputRef: string,
		inputDigest: string,
	) {
		const r = await this.record(p, id),
			{ plan, initial } = await this.compile(p, r, 'read-input');
		if (
			plan.workflowId !== workflow ||
			plan.revision !== revision ||
			plan.initialInputRef !== inputRef ||
			plan.initialInputDigest !== inputDigest
		)
			throw denied();
		return { inputRef, inputDigest, input: initial };
	}
	private async apply(
		db: SqlQueryExecutor,
		p: CanonicalDagPrincipal,
		plan: CanonicalDagPlan,
		receipt: CanonicalDagReceipt,
	) {
		const started = Date.now();
		validateCanonicalDagReceipt(plan, receipt);
		const r = await repo(db).findById(p.tenantId, plan.executionId);
		if (
			!r ||
			r.payload.executionTarget?.workflowId !== plan.workflowId ||
			r.payload.executionTarget.revisionDigest !== plan.revision
		)
			throw conflict();
		const next = projectState(r, receipt);
		if (!next) return r;
		const updated = await repo(db).updateWithOptimisticLock({
			tenantId: p.tenantId,
			id: r.id,
			expectedVersion: r.version,
			status: next.status,
			payload: next.payload,
			auditChecksum: canonicalDagDigest({
				tenantId: p.tenantId,
				id: r.id,
				version: r.version + 1,
				previousChecksum: r.auditChecksum,
				canonicalReceipt: receipt,
			}),
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F01',
			entityId: r.id,
			action: 'canonical_journal_projection',
			latencyMs: Math.max(0, Date.now() - started),
		});
		return updated;
	}
	async dispatch(worker: CanonicalDagPrincipal) {
		CanonicalDagPrincipalSchema.parse(worker);
		const box = new PostgresNrj8nOutbox(this.db),
			claims = await box.claim(worker.tenantId, 1, 60, 'nrj8n.dag.dispatch');
		const claim = claims[0];
		if (!claim) return null;
		try {
			const data = z
					.object({ executionId: Ref, requestDigest: Digest })
					.strict()
					.parse(claim.payload),
				r = await this.record(worker, data.executionId);
			if (r.payload.requestDigest !== data.requestDigest) throw conflict();
			const target = r.payload.executionTarget;
			if (!target || !r.payload.requestedBy) {
				await box.retry(worker.tenantId, claim.id, claim.leaseId, 300);
				return { executionId: r.id, state: 'awaiting-canonical-target' as const };
			}
			await this.compile(worker, r, 'dispatch');
			const requester = { tenantId: worker.tenantId, actorId: r.payload.requestedBy };
			const { plan } = await this.compile(requester, r, 'create');
			// Stable registration key; the F41 endpoint must return the same
			// durable run if a previous response was lost. No node runs here.
			const receipt = validateCanonicalDagReceipt(
				plan,
				await this.authority.register(requester, plan),
			);
			return await this.coordinator.execute(
				{
					...worker,
					operation: 'f01.canonical.dispatch',
					idempotencyKey: canonicalDagDigest([claim.id, claim.leaseId]),
					request: { executionId: r.id, receiptDigest: canonicalDagDigest(receipt) },
				},
				async (db) => {
					const updated = await this.apply(db, worker, plan, receipt);
					if (
						!(await new PostgresNrj8nOutbox(db).complete(worker.tenantId, claim.id, claim.leaseId))
					)
						throw conflict();
					return { ...result(updated), state: 'handed-off' as const };
				},
			);
		} catch (error) {
			await box.retry(worker.tenantId, claim.id, claim.leaseId, 5);
			return {
				state: 'retrying' as const,
				code: error instanceof CanonicalDagError ? error.code : 'CANONICAL_DAG_RETRY',
			};
		}
	}
	async refresh(p: CanonicalDagPrincipal, id: string) {
		const r = await this.record(p, id),
			{ plan } = await this.compile(p, r, 'refresh');
		if (!r.payload.canonicalRun || ['completed', 'failed', 'cancelled'].includes(r.status))
			return result(r);
		const receipt = validateCanonicalDagReceipt(plan, await this.authority.status(p, plan));
		if (!projectState(r, receipt)) return result(r);
		return (
			await this.coordinator.execute(
				{
					...p,
					operation: 'f01.canonical.refresh',
					idempotencyKey: canonicalDagDigest([id, receipt.sequence]),
					request: { executionId: id, receiptDigest: canonicalDagDigest(receipt) },
				},
				async (db) => result(await this.apply(db, p, plan, receipt)),
			)
		).result;
	}
}
