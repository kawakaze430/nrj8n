import { createHash, randomUUID, type KeyObject } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	type Nrj8nJson,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	benchmarkSigningBytes,
	evaluateBenchmark,
	verifyBenchmark,
	type BenchmarkEvidence,
	type BenchmarkPolicy,
	type SignedBenchmark,
} from './r03-f79-benchmark-evidence';

export const OPEN_WEIGHT_AI_EVENT_TYPE =
	'com.kestrel.r03.open_weight_ai_model_strategy_gpu_finetuning.v1';
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const identifier = z.string().min(1).max(255);
const version = z.number().int().min(1).max(2_147_483_646);
export const CreateOpenWeightAiSchema = z
	.object({
		deploymentTier: z.enum(['low_cost_l4', 'balanced_l40s', 'max_quality_h100']),
		primaryModel: identifier,
		modelRevisionDigest: digest,
		guardrailRevisionDigest: digest,
		engineImageDigest: digest,
		baselineRevisionDigest: digest,
		datasetDigest: digest,
		fineTuningMethod: z
			.enum(['none', 'qlora', 'grpo_daytona', 'teacher_distillation'])
			.default('none'),
	})
	.strict();
export const UpdateOpenWeightAiSchema = z.discriminatedUnion('action', [
	z.object({ action: z.literal('record_benchmark'), version, receiptId: identifier }).strict(),
	z.object({ action: z.enum(['request_promotion', 'archive']), version }).strict(),
]);
export type CreateOpenWeightAiInput = z.infer<typeof CreateOpenWeightAiSchema>;
export type UpdateOpenWeightAiInput = z.infer<typeof UpdateOpenWeightAiSchema>;
type Config = z.infer<typeof CreateOpenWeightAiSchema>;
type Principal = { tenantId: string; actorId: string };
type Status = 'benchmarking' | 'qualified' | 'rejected' | 'promotion_requested' | 'archived';
type Action = 'create' | 'read' | 'record_benchmark' | 'request_promotion' | 'archive';
export type ModelStrategyAuthorizer = (
	principal: Principal,
	modelId: string,
	action: Action,
) => Promise<boolean>;
export interface ModelApproval {
	modelId: string;
	modelRevisionDigest: string;
	guardrailRevisionDigest: string;
	engineImageDigest: string;
	license: BenchmarkEvidence['license'];
	licenseArtifactDigest: string;
	hardwareId: string;
	vramCapacityMiB: number;
	approvedFineTuningMethods: Array<Config['fineTuningMethod']>;
	policy: BenchmarkPolicy;
}
export type ModelApprovalProvider = (
	principal: Principal,
	config: Config,
) => Promise<ModelApproval | null>;
export interface BenchmarkEvidenceProvider {
	readReceipt(
		principal: Principal,
		strategyId: string,
		receiptId: string,
	): Promise<SignedBenchmark | null>;
	resolveSigner(principal: Principal, keyId: string): Promise<KeyObject | null>;
}
interface StoredApproval {
	license: BenchmarkEvidence['license'];
	licenseArtifactDigest: string;
	hardwareId: string;
	vramCapacityMiB: number;
	policy: BenchmarkPolicy;
}
export interface OpenWeightAiPayload {
	config: Config;
	approval: StoredApproval;
	benchmarkDigest: string | null;
	benchmarkObservedAtMs: number | null;
	metrics: ReturnType<typeof evaluateBenchmark> | null;
}
interface StrategyRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: Status;
	version: number;
	payload_json: OpenWeightAiPayload;
}
export class OpenWeightAiError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'OpenWeightAiError';
	}
}
const strategies = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_open_weight_ai_f79');
const benchmarks = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_model_benchmarks_f79');
const checksum = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
function dto(row: StrategyRow) {
	const { config, approval, benchmarkDigest, benchmarkObservedAtMs, metrics } = row.payload_json;
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		config: { ...config },
		license: approval.license,
		licenseArtifactDigest: approval.licenseArtifactDigest,
		benchmarkDigest,
		benchmarkObservedAtMs,
		metrics: metrics ? { ...metrics } : null,
	};
}
async function readRow(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const result = await db.query<StrategyRow>(
		`SELECT id,tenant_id,status,version,payload_json FROM ${strategies(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	return result.rows[0] ?? null;
}
async function record(db: SqlQueryExecutor, p: Principal, row: StrategyRow, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F79',
		entityId: row.id,
		action,
		latencyMs: 0,
	});
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f79:' + row.id + ':' + row.version,
		topic: OPEN_WEIGHT_AI_EVENT_TYPE,
		payload: {
			strategyId: row.id,
			version: row.version,
			status: row.status,
			benchmarkDigest: row.payload_json.benchmarkDigest,
		},
	});
}

/** The approval provider verifies pinned license artifacts, permitted fine-
 * tuning methods, serving image and guardrail model. The benchmark provider
 * supplies signed measured receipts, never caller-declared scores or costs. */
export class OpenWeightAiStrategyService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: ModelStrategyAuthorizer,
		private readonly approveModel: ModelApprovalProvider,
		private readonly evidenceProvider: BenchmarkEvidenceProvider,
	) {}
	private async requireAccess(p: Principal, modelId: string, action: Action) {
		if (!p.tenantId || !p.actorId || !(await this.authorize(p, modelId, action)))
			throw new OpenWeightAiError(403, 'MODEL_STRATEGY_DENIED', 'Strategy access denied.');
	}
	private async requireApproval(p: Principal, config: Config): Promise<StoredApproval> {
		const approval = await this.approveModel(p, config);
		if (
			!approval ||
			approval.modelId !== config.primaryModel ||
			approval.modelRevisionDigest !== config.modelRevisionDigest ||
			approval.guardrailRevisionDigest !== config.guardrailRevisionDigest ||
			approval.engineImageDigest !== config.engineImageDigest ||
			!['Apache-2.0', 'MIT'].includes(approval.license) ||
			!digest.safeParse(approval.licenseArtifactDigest).success ||
			!approval.hardwareId ||
			!Number.isSafeInteger(approval.vramCapacityMiB) ||
			approval.vramCapacityMiB <= 0 ||
			!approval.approvedFineTuningMethods.includes(config.fineTuningMethod)
		)
			throw new OpenWeightAiError(
				403,
				'MODEL_EVIDENCE_REQUIRED',
				'Pinned model, license, guardrail, hardware or training method is not approved.',
			);
		return {
			license: approval.license,
			licenseArtifactDigest: approval.licenseArtifactDigest,
			hardwareId: approval.hardwareId,
			vramCapacityMiB: approval.vramCapacityMiB,
			policy: approval.policy,
		};
	}
	async create(p: Principal, idempotencyKey: string, raw: unknown) {
		const config = CreateOpenWeightAiSchema.parse(raw);
		await this.requireAccess(p, config.primaryModel, 'create');
		const approval = await this.requireApproval(p, config);
		return await this.coordinator.execute(
			{ ...p, operation: 'f79.create', idempotencyKey, request: { ...config } },
			async (db) => {
				const id = randomUUID(),
					payload: OpenWeightAiPayload = {
						config,
						approval,
						benchmarkDigest: null,
						benchmarkObservedAtMs: null,
						metrics: null,
					};
				const result = await db.query<StrategyRow>(
					`INSERT INTO ${strategies(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum)
			 VALUES($1,$2,$3,'benchmarking',$4::jsonb,$5) RETURNING id,tenant_id,status,version,payload_json`,
					[
						id,
						p.tenantId,
						id,
						canonicalNrj8nJson(payload),
						checksum({ id, tenantId: p.tenantId, version: 1, payload }),
					],
				);
				if (!result.rows[0]) throw new Error('Strategy insert failed.');
				await record(db, p, result.rows[0], 'strategy_created');
				return dto(result.rows[0]);
			},
		);
	}
	async getById(p: Principal, id: string) {
		const row = await readRow(this.db, p, id);
		if (!row) return null;
		await this.requireAccess(p, row.payload_json.config.primaryModel, 'read');
		return dto(row);
	}
	async update(p: Principal, id: string, idempotencyKey: string, raw: unknown) {
		const input = UpdateOpenWeightAiSchema.parse(raw);
		const visible = await readRow(this.db, p, id);
		if (!visible) return null;
		const config = visible.payload_json.config;
		await this.requireAccess(p, config.primaryModel, input.action);
		const approval = input.action === 'archive' ? null : await this.requireApproval(p, config);
		let signed: SignedBenchmark | null = null,
			benchmarkDigest: string | null = null,
			metrics: ReturnType<typeof evaluateBenchmark> | null = null;
		if (input.action === 'record_benchmark') {
			signed = await this.evidenceProvider.readReceipt(p, id, input.receiptId);
			if (!signed || signed.evidence.receiptId !== input.receiptId || !approval)
				throw new OpenWeightAiError(
					404,
					'BENCHMARK_RECEIPT_MISSING',
					'Signed benchmark receipt unavailable.',
				);
			const publicKey = await this.evidenceProvider.resolveSigner(p, signed.keyId);
			if (!publicKey)
				throw new OpenWeightAiError(
					403,
					'BENCHMARK_SIGNER_UNTRUSTED',
					'Benchmark signer is not trusted.',
				);
			benchmarkDigest = verifyBenchmark(
				signed,
				publicKey,
				{
					tenantId: p.tenantId,
					strategyId: id,
					modelId: config.primaryModel,
					modelRevisionDigest: config.modelRevisionDigest,
					guardrailRevisionDigest: config.guardrailRevisionDigest,
					engineImageDigest: config.engineImageDigest,
					baselineRevisionDigest: config.baselineRevisionDigest,
					datasetDigest: config.datasetDigest,
					license: approval.license,
					licenseArtifactDigest: approval.licenseArtifactDigest,
					hardwareId: approval.hardwareId,
					vramCapacityMiB: approval.vramCapacityMiB,
				},
				Date.now(),
			);
			metrics = evaluateBenchmark(signed.evidence, approval.policy);
		}
		const req: Nrj8nJson =
			input.action === 'record_benchmark'
				? {
						id,
						action: input.action,
						version: input.version,
						receiptId: input.receiptId,
						benchmarkDigest,
					}
				: { id, action: input.action, version: input.version };
		return await this.coordinator.execute(
			{ ...p, operation: 'f79.update', idempotencyKey, request: req },
			async (db) => {
				const row = await readRow(db, p, id, true);
				if (!row || row.version !== input.version)
					throw new OpenWeightAiError(409, 'VERSION_CONFLICT', 'Strategy version changed.');
				if (row.status === 'archived' || row.status === 'promotion_requested')
					throw new OpenWeightAiError(
						409,
						'STRATEGY_TERMINAL',
						'Strategy is archived or awaiting promotion review.',
					);
				let status: Status,
					payload = row.payload_json;
				if (
					input.action === 'record_benchmark' &&
					signed &&
					benchmarkDigest &&
					metrics &&
					approval
				) {
					const stored = await db.query(
						`INSERT INTO ${benchmarks(db)}(tenant_id,strategy_id,receipt_id,evidence_digest,evidence_json,signer_key_id,signature_hex,metrics_json)
				 VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8::jsonb) ON CONFLICT(tenant_id,strategy_id,receipt_id) DO NOTHING RETURNING receipt_id`,
						[
							p.tenantId,
							id,
							input.receiptId,
							benchmarkDigest,
							benchmarkSigningBytes(signed.evidence).toString('utf8'),
							signed.keyId,
							signed.signatureHex,
							canonicalNrj8nJson(metrics),
						],
					);
					if (stored.rowCount !== 1)
						throw new OpenWeightAiError(
							409,
							'BENCHMARK_RECEIPT_REUSED',
							'Benchmark receipt already attached.',
						);
					payload = {
						...row.payload_json,
						approval,
						benchmarkDigest,
						benchmarkObservedAtMs: signed.evidence.observedAtMs,
						metrics,
					};
					status = metrics.accepted ? 'qualified' : 'rejected';
				} else if (input.action === 'request_promotion' && approval) {
					if (
						row.status !== 'qualified' ||
						!payload.metrics?.accepted ||
						!payload.benchmarkDigest ||
						!payload.benchmarkObservedAtMs ||
						Date.now() - payload.benchmarkObservedAtMs > 7 * 24 * 60 * 60 * 1000 ||
						checksum(payload.approval) !== checksum(approval)
					) {
						throw new OpenWeightAiError(
							409,
							'BENCHMARK_GATE_REQUIRED',
							'Current approved evidence must pass benchmark policy before promotion review.',
						);
					}
					// No GPU deployment or commercial spend here. Separate host provider
					// and owner approval must bind the exact evidence before activation.
					status = 'promotion_requested';
				} else if (input.action === 'archive') {
					status = 'archived';
				} else throw new Error('Benchmark evidence unavailable.');
				const result = await db.query<StrategyRow>(
					`UPDATE ${strategies(db)} SET status=$3,payload_json=$4::jsonb,audit_checksum=$5,version=version+1,updated_at=clock_timestamp()
			 WHERE tenant_id=$1 AND id=$2 AND version=$6 RETURNING id,tenant_id,status,version,payload_json`,
					[
						p.tenantId,
						id,
						status,
						canonicalNrj8nJson(payload),
						checksum({ id, tenantId: p.tenantId, status, payload, version: row.version + 1 }),
						row.version,
					],
				);
				if (!result.rows[0])
					throw new OpenWeightAiError(409, 'VERSION_CONFLICT', 'Strategy version changed.');
				await record(db, p, result.rows[0], 'strategy_' + input.action);
				return dto(result.rows[0]);
			},
		);
	}
	async remove(p: Principal, id: string, idempotencyKey: string, expectedVersion: number) {
		return await this.update(p, id, idempotencyKey, {
			action: 'archive',
			version: expectedVersion,
		});
	}
}
export {
	benchmarkSigningBytes,
	evaluateBenchmark,
	verifyBenchmark,
} from './r03-f79-benchmark-evidence';
export type {
	BenchmarkEvidence,
	BenchmarkPolicy,
	SignedBenchmark,
} from './r03-f79-benchmark-evidence';
