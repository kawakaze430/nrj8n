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
import type { PostgresBatch14FeatureRepository } from '../db/batch14-postgres-repository';

export const MULTI_AGENT_CONSENSUS_EVENT_TYPE =
	'com.kestrel.r03.visual_multi_agent_supervisor_consensus_router_node.v1';

export class MultiAgentConsensusError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'MultiAgentConsensusError';
	}
}

export const AgentBranchVoteSchema = z.object({
	agentId: z.string().min(2).max(64),
	role: z.enum(['extractor', 'verifier', 'policy_critic', 'specialist']),
	verdict: z.string().min(1).max(128),
	confidence: z.number().min(0).max(1),
	jsonOutput: z.record(z.string(), z.unknown()),
});

export const CreateMultiAgentConsensusSchema = z.object({
	workflowId: z.string().min(3).max(128),
	consensusMode: z.enum(['majority_vote', 'critic_pass', 'unanimous']).default('majority_vote'),
	requiredJsonKeys: z.array(z.string().min(1).max(64)).min(1).max(32),
	branches: z.array(AgentBranchVoteSchema).min(2).max(12),
	criticApproved: z.boolean().optional(),
});

export const UpdateMultiAgentConsensusSchema = z.object({
	version: z.number().int().min(1),
	overrideDecision: z.enum(['promote', 'quarantine', 're_evaluate']),
	criticApproved: z.boolean().optional(),
	nodeStatus: z.enum(['active', 'consensus_reached', 'quarantined', 'archived']),
});

export type CreateMultiAgentConsensusInput = z.infer<typeof CreateMultiAgentConsensusSchema>;
export type UpdateMultiAgentConsensusInput = z.infer<typeof UpdateMultiAgentConsensusSchema>;

export interface MultiAgentConsensusPayload {
	workflowId: string;
	consensusMode: 'majority_vote' | 'critic_pass' | 'unanimous';
	requiredJsonKeys: string[];
	branches: Array<z.infer<typeof AgentBranchVoteSchema>>;
	winningVerdict: string | null;
	voteTally: Record<string, number>;
	consensusReached: boolean;
	jsonContractCompliancePercent: number;
	criticApproved: boolean;
	consensusDigestSha256: string;
	nodeStatus: 'active' | 'consensus_reached' | 'quarantined' | 'archived';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class MultiAgentConsensusService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch14FeatureRepository<MultiAgentConsensusPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateMultiAgentConsensusInput,
	): Promise<{
		record: FeatureStateRow<MultiAgentConsensusPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateMultiAgentConsensusSchema.parse(rawInput);

		for (const branch of input.branches) {
			for (const requiredKey of input.requiredJsonKeys) {
				if (!(requiredKey in branch.jsonOutput) || branch.jsonOutput[requiredKey] === undefined) {
					throw new MultiAgentConsensusError(
						400,
						'CONSENSUS_JSON_CONTRACT_VIOLATION',
						`Branch "${branch.agentId}" is missing required JSON key "${requiredKey}".`,
					);
				}
			}
		}

		if (
			input.consensusMode === 'critic_pass' &&
			!input.branches.some((b) => b.role === 'policy_critic')
		) {
			throw new MultiAgentConsensusError(
				400,
				'CONSENSUS_MISSING_POLICY_CRITIC',
				'critic_pass consensus mode requires at least one policy_critic branch.',
			);
		}

		const voteTally: Record<string, number> = {};
		for (const branch of input.branches) {
			voteTally[branch.verdict] = (voteTally[branch.verdict] ?? 0) + 1;
		}

		const sortedVotes = Object.entries(voteTally).sort((a, b) => b[1] - a[1]);
		const topVerdict = sortedVotes[0]?.[0] ?? null;
		const topCount = sortedVotes[0]?.[1] ?? 0;
		const criticApproved = input.criticApproved ?? false;

		let consensusReached = false;
		if (input.consensusMode === 'majority_vote') {
			consensusReached = topCount > input.branches.length / 2;
		} else if (input.consensusMode === 'unanimous') {
			consensusReached = topCount === input.branches.length;
		} else {
			consensusReached = criticApproved;
		}

		const consensusDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			consensusMode: input.consensusMode,
			voteTally,
			consensusReached,
		});

		const nodeStatus: MultiAgentConsensusPayload['nodeStatus'] = consensusReached
			? 'consensus_reached'
			: 'quarantined';

		const cloudEvent = buildCloudEventEnvelope({
			type: MULTI_AGENT_CONSENSUS_EVENT_TYPE,
			source: 'urn:nrj8n:batch14:r03-f69',
			subject: input.workflowId,
			tenantId: principal.tenantId,
			data: {
				workflowId: input.workflowId,
				consensusMode: input.consensusMode,
				winningVerdict: consensusReached ? topVerdict : null,
				consensusReached,
				jsonContractCompliancePercent: 100,
			},
		});

		const payload: MultiAgentConsensusPayload = {
			workflowId: input.workflowId,
			consensusMode: input.consensusMode,
			requiredJsonKeys: input.requiredJsonKeys,
			branches: input.branches,
			winningVerdict: consensusReached ? topVerdict : null,
			voteTally,
			consensusReached,
			jsonContractCompliancePercent: 100,
			criticApproved,
			consensusDigestSha256,
			nodeStatus,
			degradedFallbackUsed: this.circuitBreaker.getState() === 'OPEN',
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F69',
			entityId: row.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs,
		});

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		principal: { tenantId: string },
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<MultiAgentConsensusPayload>[]> {
		return await this.repo.listByTenant(principal.tenantId, limit, offset);
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<FeatureStateRow<MultiAgentConsensusPayload> | null> {
		return await this.repo.findById(principal.tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateMultiAgentConsensusInput,
	): Promise<{
		record: FeatureStateRow<MultiAgentConsensusPayload> | null;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = UpdateMultiAgentConsensusSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(0, Date.now() - startedAt) };
		}

		const current = existing.payload;
		if (
			input.overrideDecision === 'promote' &&
			!current.consensusReached &&
			input.criticApproved !== true
		) {
			throw new MultiAgentConsensusError(
				409,
				'CONSENSUS_NOT_REACHED',
				'Cannot promote a multi-agent consensus node before consensus or critic approval.',
			);
		}

		const nextCriticApproved = input.criticApproved ?? current.criticApproved;
		const nextConsensusReached = current.consensusReached || input.criticApproved === true;

		const cloudEvent = buildCloudEventEnvelope({
			type: MULTI_AGENT_CONSENSUS_EVENT_TYPE,
			source: 'urn:nrj8n:batch14:r03-f69',
			subject: current.workflowId,
			tenantId: principal.tenantId,
			data: {
				workflowId: current.workflowId,
				overrideDecision: input.overrideDecision,
				consensusReached: nextConsensusReached,
				nodeStatus: input.nodeStatus,
			},
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current,
				criticApproved: nextCriticApproved,
				consensusReached: nextConsensusReached,
				nodeStatus: input.nodeStatus,
				cloudEvent,
			},
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F69',
				entityId: id,
				action: input.overrideDecision,
				latencyMs,
			});
		}

		return { record: updated, latencyMs };
	}

	async delete(principal: { tenantId: string; actorId: string }, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F69',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}
