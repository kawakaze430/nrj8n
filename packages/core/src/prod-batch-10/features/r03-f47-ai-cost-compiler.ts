import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';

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
	synthesizeDeterministicRule,
	verifyCompilerHoldout,
	type RuleArtifact,
	type CompilerTrace,
	type CompilerRates,
} from './r03-f47-deterministic-rules';

export const AI_COST_COMPILER_EVENT_TYPE =
	'com.kestrel.r03.deterministic_first_ai_cost_compiler_llm_regex_slm.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Id = z.string().uuid();
const Scalar = z.union([z.string().max(4096), z.number().finite(), z.boolean(), z.null()]);
const Trace = z
	.object({
		runId: Ref,
		input: z.record(z.string(), z.unknown()),
		expected: Scalar,
		baselineCostMicros: z.number().int().min(0).max(1000000000),
	})
	.strict();
const History = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		nodeId: Ref,
		sourceRevision: Ref,
		snapshotId: Ref,
		training: z.array(Trace).min(20).max(200),
		holdout: z.array(Trace).length(500),
		contract: z
			.object({
				paths: z
					.array(z.array(z.string().max(64)).min(1).max(4))
					.min(1)
					.max(32),
				delimiters: z.array(z.string().max(64)).max(16),
			})
			.strict(),
	})
	.strict();
const Rates = z
	.object({
		fixedCostMicros: z.number().int().min(0).max(1000000000),
		runtimeCostMicrosPerSecond: z.number().int().min(0).max(1000000000),
		rateRevision: Ref,
	})
	.strict();
export const CreateAiCostCompilationSchema = z
	.object({
		workflowId: Ref,
		nodeId: Ref,
		sourceRevision: Ref,
		targetStrategy: z.enum(['auto', 'jsonata', 'regex', 'qwen3-4b-lora']).default('auto'),
	})
	.strict();
export const UpdateAiCostCompilationSchema = z
	.object({
		version: z.number().int().positive(),
		action: z.enum(['swap', 'rollback']),
	})
	.strict();
export type CreateAiCostCompilationInput = z.input<typeof CreateAiCostCompilationSchema>;
export type UpdateAiCostCompilationInput = z.infer<typeof UpdateAiCostCompilationSchema>;
export type CompilerHistory = z.infer<typeof History>;
type Principal = { tenantId: string; actorId: string };
type Metrics = ReturnType<typeof verifyCompilerHoldout>;
type Row = Record<string, unknown> & {
	id: string;
	workflow_id: string;
	node_id: string;
	source_revision: string;
	snapshot_digest: string;
	rule_json: RuleArtifact;
	rule_digest: string;
	metrics_json: Metrics;
	status: 'candidate' | 'swapped' | 'rolled-back';
	version: number;
	swap_receipt: string | null;
	rollback_receipt: string | null;
};
type Scope = { workflowId: string; nodeId: string; sourceRevision: string };
type SwapBinding = Scope & {
	ruleDigest: string;
	holdoutEvidenceDigest: string;
	snapshotDigest: string;
};
export interface AiCostCompilerAuthority {
	authorize(
		p: Principal,
		scope: Scope,
		action: 'compile' | 'read' | 'swap' | 'rollback',
	): Promise<boolean>;
	/** Authenticated R38/F41 trace harvester, latest independent 500 holdout
	 * preceded by disjoint training, DLP-filtered scalar outputs and allowed
	 * non-sensitive field/delimiter contract. Baseline costs from actual R07. */
	readHistory(p: Principal, scope: Scope): Promise<CompilerHistory | null>;
	rates(p: Principal, scope: Scope): Promise<CompilerRates | null>;
	/** Independently attested F46 shadow gate for exact immutable rule artifact.
	 * No swap from local/compiler-reported numbers alone. */
	verifyShadowGate(
		p: Principal,
		binding: SwapBinding,
	): Promise<{
		ruleDigest: string;
		holdoutEvidenceDigest: string;
		shadowEvidenceDigest: string;
		safe: boolean;
	} | null>;
	/** Native engine/F05 DB-only revision CAS sharing the mutation transaction.
	 * A rollback restores only the exact prior LLM revision. */
	apply(
		db: SqlQueryExecutor,
		p: Principal,
		binding: SwapBinding,
		rule: RuleArtifact,
		action: 'swap' | 'rollback',
		shadowEvidenceDigest: string | null,
	): Promise<{
		before: string;
		after: string;
		ruleDigest: string;
		shadowEvidenceDigest: string | null;
	}>;
}
export class AiCostCompilerError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AiCostCompilerError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new AiCostCompilerError(status, code, message);
const table = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_deterministic_compilations_f47');
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
function scopeOf(row: Row): Scope {
	return { workflowId: row.workflow_id, nodeId: row.node_id, sourceRevision: row.source_revision };
}
function bindingOf(row: Row): SwapBinding {
	return {
		...scopeOf(row),
		ruleDigest: row.rule_digest,
		holdoutEvidenceDigest: row.metrics_json.evidenceDigest,
		snapshotDigest: row.snapshot_digest,
	};
}
function dto(row: Row) {
	return {
		id: row.id,
		...bindingOf(row),
		rule: row.rule_json,
		metrics: row.metrics_json,
		status: row.status,
		version: row.version,
		swapReceipt: row.swap_receipt,
		rollbackReceipt: row.rollback_receipt,
	};
}
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const row = (
		await db.query<Row>(
			`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!row) throw fail('COMPILER_NOT_FOUND', 'Compilation not found.', 404);
	return row;
}
function boundTraces(ts: readonly CompilerTrace[]) {
	for (const t of ts) {
		const encoded = canonicalNrj8nJson(t.input);
		if (Buffer.byteLength(encoded, 'utf8') > 65536)
			throw fail('COMPILER_TRACE_TOO_LARGE', 'Training trace exceeds 64 KiB.', 400);
	}
}
export class AiCostCompilerService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: AiCostCompilerAuthority,
	) {}
	private async authorize(
		p: Principal,
		scope: Scope,
		action: 'compile' | 'read' | 'swap' | 'rollback',
	) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, scope, action), true))
			throw fail('COMPILER_ACCESS_DENIED', 'Compilation access denied.', 403);
	}
	async create(p: Principal, key: string, raw: unknown) {
		const input = CreateAiCostCompilationSchema.parse(raw),
			scope = {
				workflowId: input.workflowId,
				nodeId: input.nodeId,
				sourceRevision: input.sourceRevision,
			};
		await this.authorize(p, scope, 'compile');
		if (input.targetStrategy === 'qwen3-4b-lora')
			throw fail(
				'COMPILER_SLM_UNAVAILABLE',
				'No verified R38 distilled model artifact provider configured.',
				503,
			);
		const history = History.parse(await this.authority.readHistory(p, scope)),
			rates = Rates.parse(await this.authority.rates(p, scope));
		if (
			history.tenantId !== p.tenantId ||
			history.workflowId !== scope.workflowId ||
			history.nodeId !== scope.nodeId ||
			history.sourceRevision !== scope.sourceRevision
		) {
			throw fail('COMPILER_HISTORY_SCOPE', 'Trace history scope mismatch.', 403);
		}
		boundTraces(history.training);
		boundTraces(history.holdout);
		const snapshotDigest = hash(history);
		const rule = synthesizeDeterministicRule(
			history.training,
			history.contract,
			input.targetStrategy,
		);
		if (!rule)
			throw fail('COMPILER_NO_RULE', 'No safe deterministic candidate fits independent training.');
		const ruleDigest = hash(rule),
			metrics = verifyCompilerHoldout(
				rule,
				new Set(history.training.map((t) => t.runId)),
				history.holdout,
				rates,
			);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f47.compile',
				idempotencyKey: key,
				request: { ...input, snapshotDigest, ruleDigest, ratesDigest: hash(rates) },
			},
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${table(db)}(id,tenant_id,workflow_id,node_id,source_revision,snapshot_digest,rule_json,rule_digest,metrics_json,status)
			 VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9::jsonb,'candidate')`,
					[
						id,
						p.tenantId,
						scope.workflowId,
						scope.nodeId,
						scope.sourceRevision,
						snapshotDigest,
						canonicalNrj8nJson(rule),
						ruleDigest,
						canonicalNrj8nJson(metrics),
					],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F47',
					entityId: id,
					action: 'compile',
					latencyMs: 0,
				});
				return { id, ruleDigest, metrics: { ...metrics } };
			},
		);
	}
	async getById(p: Principal, id: string) {
		Id.parse(id);
		const row = await read(this.db, p, id);
		await this.authorize(p, scopeOf(row), 'read');
		return dto(row);
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const input = UpdateAiCostCompilationSchema.parse(raw),
			row = await read(this.db, p, id);
		await this.authorize(p, scopeOf(row), input.action);
		const binding = bindingOf(row);
		let gateDigest: string | null = null;
		if (input.action === 'swap') {
			if (
				!row.metrics_json.eligible ||
				row.metrics_json.parityBps < 9900 ||
				row.metrics_json.costReductionBps === null ||
				row.metrics_json.costReductionBps < 7000
			)
				throw fail('COMPILER_THRESHOLD_DENIED', 'Both 99% parity and 70% cost reduction required.');
			const gate = await this.authority.verifyShadowGate(p, binding);
			if (
				!gate ||
				!Object.is(gate.safe, true) ||
				gate.ruleDigest !== binding.ruleDigest ||
				gate.holdoutEvidenceDigest !== binding.holdoutEvidenceDigest ||
				!Hex.safeParse(gate.shadowEvidenceDigest).success
			)
				throw fail('COMPILER_SHADOW_DENIED', 'Independent F46 safety gate missing.');
			gateDigest = gate.shadowEvidenceDigest;
		}
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f47.apply',
				idempotencyKey: key,
				request: { id, ...input, ruleDigest: binding.ruleDigest, gateDigest },
			},
			async (db) => {
				const current = await read(db, p, id, true);
				if (
					current.version !== input.version ||
					current.status !== (input.action === 'swap' ? 'candidate' : 'swapped') ||
					hash(current.rule_json) !== current.rule_digest ||
					hash(bindingOf(current)) !== hash(binding)
				)
					throw fail(
						'COMPILER_VERSION_CONFLICT',
						'Compilation state changed or immutable artifact mismatch.',
					);
				const receipt = await this.authority.apply(
					db,
					p,
					binding,
					current.rule_json,
					input.action,
					gateDigest,
				);
				const before = input.action === 'swap' ? binding.sourceRevision : binding.ruleDigest,
					after = input.action === 'swap' ? binding.ruleDigest : binding.sourceRevision;
				if (
					receipt.before !== before ||
					receipt.after !== after ||
					receipt.ruleDigest !== binding.ruleDigest ||
					receipt.shadowEvidenceDigest !== gateDigest
				)
					throw fail('COMPILER_CAS_RECEIPT_INVALID', 'Canonical node revision receipt mismatch.');
				const digest = hash(receipt),
					status = input.action === 'swap' ? 'swapped' : 'rolled-back';
				await db.query(
					`UPDATE ${table(db)} SET status=$3,version=version+1,${input.action === 'swap' ? 'swap_receipt' : 'rollback_receipt'}=$4
			 WHERE tenant_id=$1 AND id=$2 AND version=$5`,
					[p.tenantId, id, status, digest, input.version],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F47',
					entityId: id,
					action: input.action,
					latencyMs: 0,
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f47:' + id + ':' + status,
					topic: AI_COST_COMPILER_EVENT_TYPE,
					payload: { id, status, ruleDigest: binding.ruleDigest, receiptDigest: digest },
				});
				return { id, status, receiptDigest: digest };
			},
		);
	}
}
