import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch16FeatureRepository } from '../db/batch16-postgres-repository';

export const AUTONOMOUS_NL_EXEC_EVENT_TYPE =
	'com.kestrel.r03.autonomous_natural_language_ai_execution.v1';

export class AutonomousNlExecError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AutonomousNlExecError';
	}
}

export const CreateAutonomousNlExecSchema = z.object({
	naturalLanguageBrief: z.string().min(10).max(4000),
	mcpToolSurface: z
		.array(
			z.enum([
				'synthesize_workflow_dag',
				'validate_and_mock_run',
				'deploy_shadow_replay',
				'inspect_dlq_and_patch',
				'compile_llm_to_deterministic',
				'trigger_durable_workflow',
			]),
		)
		.min(1),
	hasExternalWriteOrPayment: z.boolean().default(false),
	hitlApprovalRequired: z.boolean().default(true),
	maxBudgetCents: z.number().int().min(1).max(50_000).default(500),
	maxLoopSteps: z.number().int().min(1).max(50).default(12),
});

export const UpdateAutonomousNlExecSchema = z.object({
	version: z.number().int().min(1),
	executionStatus: z.enum([
		'planned',
		'awaiting_hitl',
		'shadow_verified',
		'promoted',
		'rolled_back',
	]),
	hitlApprovedBy: z.string().min(2).max(128).optional(),
});

export type CreateAutonomousNlExecInput = z.infer<typeof CreateAutonomousNlExecSchema>;
export type UpdateAutonomousNlExecInput = z.infer<typeof UpdateAutonomousNlExecSchema>;

export interface AutonomousNlExecPayload {
	naturalLanguageBrief: string;
	mcpToolSurface: string[];
	hasExternalWriteOrPayment: boolean;
	hitlApprovalRequired: boolean;
	hitlApprovedBy: string | null;
	maxBudgetCents: number;
	maxLoopSteps: number;
	merkleAuditDigestSha256: string;
	executionStatus: 'planned' | 'awaiting_hitl' | 'shadow_verified' | 'promoted' | 'rolled_back';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class AutonomousNlExecutionService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch16FeatureRepository<AutonomousNlExecPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateAutonomousNlExecInput,
	): Promise<{
		record: FeatureStateRow<AutonomousNlExecPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateAutonomousNlExecSchema.parse(rawInput);

		if (input.hasExternalWriteOrPayment && !input.hitlApprovalRequired) {
			throw new AutonomousNlExecError(
				403,
				'HITL_GATE_REQUIRED_FOR_EXTERNAL_WRITE',
				'External writes or payments in autonomous NL execution require F54 HITL approval gating.',
			);
		}

		const degraded = this.circuitBreaker.getState() === 'OPEN';
		const digest = sha256Canonical({
			tenantId: principal.tenantId,
			brief: input.naturalLanguageBrief,
			mcpToolSurface: input.mcpToolSurface,
			maxBudgetCents: input.maxBudgetCents,
		});

		const initialStatus = input.hasExternalWriteOrPayment
			? 'awaiting_hitl'
			: degraded
				? 'planned'
				: 'shadow_verified';

		const payload: AutonomousNlExecPayload = {
			naturalLanguageBrief: input.naturalLanguageBrief,
			mcpToolSurface: Array.from(new Set(input.mcpToolSurface)),
			hasExternalWriteOrPayment: input.hasExternalWriteOrPayment,
			hitlApprovalRequired: input.hitlApprovalRequired,
			hitlApprovedBy: null,
			maxBudgetCents: input.maxBudgetCents,
			maxLoopSteps: input.maxLoopSteps,
			merkleAuditDigestSha256: digest,
			executionStatus: initialStatus,
			degradedFallbackUsed: degraded,
			cloudEvent: buildCloudEventEnvelope({
				type: AUTONOMOUS_NL_EXEC_EVENT_TYPE,
				source: `/nrj8n/tenants/${principal.tenantId}/autonomous-nl-execution`,
				subject: digest.slice(0, 16),
				tenantId: principal.tenantId,
				data: {
					toolCount: input.mcpToolSurface.length,
					initialStatus,
					maxBudgetCents: input.maxBudgetCents,
				},
			}),
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F80',
				entityId: row.id,
				action: 'autonomous_nl_plan_create',
				latencyMs: Math.max(1, Date.now() - startedAt),
			});
		}

		return { record: row, deduplicated, latencyMs: Math.max(1, Date.now() - startedAt) };
	}

	async list(tenantId: string, limit = 50): Promise<FeatureStateRow<AutonomousNlExecPayload>[]> {
		return await this.repo.listByTenant(tenantId, limit);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<AutonomousNlExecPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateAutonomousNlExecInput,
	): Promise<FeatureStateRow<AutonomousNlExecPayload>> {
		const input = UpdateAutonomousNlExecSchema.parse(rawInput);
		const current = await this.repo.findById(principal.tenantId, id);
		if (!current) {
			throw new AutonomousNlExecError(404, 'EXECUTION_NOT_FOUND', `Execution ${id} not found`);
		}
		if (
			input.executionStatus === 'promoted' &&
			current.payload.hasExternalWriteOrPayment &&
			!input.hitlApprovedBy &&
			!current.payload.hitlApprovedBy
		) {
			throw new AutonomousNlExecError(
				403,
				'HITL_APPROVER_REQUIRED',
				'Promoting an external-write autonomous workflow requires hitlApprovedBy.',
			);
		}
		return await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current.payload,
				executionStatus: input.executionStatus,
				hitlApprovedBy: input.hitlApprovedBy ?? current.payload.hitlApprovedBy,
			},
		});
	}

	async remove(tenantId: string, id: string): Promise<boolean> {
		return await this.repo.deleteById(tenantId, id);
	}
}
