import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	canonicalJson,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch11FeatureRepository } from '../db/batch11-postgres-repository';

export const HITL_APPROVAL_EVENT_TYPE =
	'com.kestrel.r03.multi_channel_interactive_hitl_approval_cards.v1';

export class HitlApprovalCardError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'HitlApprovalCardError';
	}
}

export const HITL_CHANNELS = ['slack', 'teams', 'r25_email', 'r40_plane', 'web'] as const;
export const HITL_PREVIEW_KINDS = [
	'email_draft',
	'sql_mutation',
	'invoice_amount',
	'pr_diff',
] as const;

export const CreateHitlApprovalCardSchema = z.object({
	workflowId: z.string().min(3).max(128),
	executionId: z.string().min(3).max(128),
	channel: z.enum(HITL_CHANNELS),
	previewKind: z.enum(HITL_PREVIEW_KINDS),
	diffPreview: z.string().min(4).max(8000),
	requiredApproverRole: z.string().min(2).max(64).default('finance_approver'),
	backupApproverRole: z.string().min(2).max(64).default('ops_lead'),
	escalationMinutes: z.number().int().min(5).max(10080).default(60),
});

export const UpdateHitlApprovalCardSchema = z.object({
	version: z.number().int().min(1),
	decision: z.enum(['approved', 'edited', 'rejected']),
	actionTokenSignature: z.string().min(16).max(256),
	approverRole: z.string().min(2).max(64),
	editedDiffPreview: z.string().min(4).max(8000).optional(),
	comment: z.string().max(1000).optional(),
});

export type CreateHitlApprovalCardInput = z.infer<typeof CreateHitlApprovalCardSchema>;
export type UpdateHitlApprovalCardInput = z.infer<typeof UpdateHitlApprovalCardSchema>;

export interface HitlApprovalCardPayload {
	workflowId: string;
	executionId: string;
	channel: (typeof HITL_CHANNELS)[number];
	previewKind: (typeof HITL_PREVIEW_KINDS)[number];
	diffPreview: string;
	diffDigestSha256: string;
	requiredApproverRole: string;
	backupApproverRole: string;
	escalationMinutes: number;
	actionTokenSignature: string;
	decisionStatus: 'pending' | 'approved' | 'edited' | 'rejected';
	decidedBy: string | null;
	decidedByRole: string | null;
	decidedAtIso: string | null;
	decisionComment: string | null;
	auditSignatureSha256: string | null;
	signatureLatencyMs: number | null;
	signatureSlaMet: boolean | null;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class HitlApprovalCardService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch11FeatureRepository<HitlApprovalCardPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
	) {
		if (!signingSecret || signingSecret.length < 16) {
			throw new HitlApprovalCardError(
				500,
				'HITL_SIGNING_SECRET_INVALID',
				'HITL approval signing secret must be at least 16 characters.',
			);
		}
	}

	private computeActionTokenSignature(params: {
		tenantId: string;
		workflowId: string;
		executionId: string;
		channel: (typeof HITL_CHANNELS)[number];
		previewKind: (typeof HITL_PREVIEW_KINDS)[number];
		diffDigestSha256: string;
	}): string {
		return createHmac('sha256', this.signingSecret)
			.update(canonicalJson(params), 'utf8')
			.digest('hex');
	}

	private verifyActionTokenSignature(expected: string, provided: string): boolean {
		const expectedBuf = Buffer.from(expected, 'utf8');
		const providedBuf = Buffer.from(provided, 'utf8');
		if (expectedBuf.length !== providedBuf.length) {
			return false;
		}
		return timingSafeEqual(expectedBuf, providedBuf);
	}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateHitlApprovalCardInput,
	): Promise<{
		record: FeatureStateRow<HitlApprovalCardPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateHitlApprovalCardSchema.parse(rawInput);

		const diffDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			executionId: input.executionId,
			previewKind: input.previewKind,
			diffPreview: input.diffPreview,
		});

		const { result: actionTokenSignature, degradedFallbackUsed } =
			await this.circuitBreaker.execute<string>(
				async () =>
					this.computeActionTokenSignature({
						tenantId: principal.tenantId,
						workflowId: input.workflowId,
						executionId: input.executionId,
						channel: input.channel,
						previewKind: input.previewKind,
						diffDigestSha256,
					}),
				() =>
					this.computeActionTokenSignature({
						tenantId: principal.tenantId,
						workflowId: input.workflowId,
						executionId: input.executionId,
						channel: input.channel,
						previewKind: input.previewKind,
						diffDigestSha256,
					}),
			);

		const cloudEvent = buildCloudEventEnvelope({
			type: HITL_APPROVAL_EVENT_TYPE,
			source: '/nrj8n/workflow-runner/hitl-approval-cards',
			subject: input.executionId,
			tenantId: principal.tenantId,
			data: {
				workflowId: input.workflowId,
				executionId: input.executionId,
				channel: input.channel,
				previewKind: input.previewKind,
				diffDigestSha256,
				requiredApproverRole: input.requiredApproverRole,
				backupApproverRole: input.backupApproverRole,
				escalationMinutes: input.escalationMinutes,
				decisionStatus: 'pending',
				degradedFallbackUsed,
			},
		});

		const payload: HitlApprovalCardPayload = {
			workflowId: input.workflowId,
			executionId: input.executionId,
			channel: input.channel,
			previewKind: input.previewKind,
			diffPreview: input.diffPreview,
			diffDigestSha256,
			requiredApproverRole: input.requiredApproverRole,
			backupApproverRole: input.backupApproverRole,
			escalationMinutes: input.escalationMinutes,
			actionTokenSignature,
			decisionStatus: 'pending',
			decidedBy: null,
			decidedByRole: null,
			decidedAtIso: null,
			decisionComment: null,
			auditSignatureSha256: null,
			signatureLatencyMs: null,
			signatureSlaMet: null,
			degradedFallbackUsed,
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F54',
				entityId: row.id,
				action: 'create',
				latencyMs,
			});
		}

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<HitlApprovalCardPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<HitlApprovalCardPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateHitlApprovalCardInput,
	): Promise<{ record: FeatureStateRow<HitlApprovalCardPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateHitlApprovalCardSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		if (existing.payload.decisionStatus !== 'pending') {
			throw new HitlApprovalCardError(
				409,
				'HITL_ALREADY_DECIDED',
				`Approval card ${id} has already been decided (${existing.payload.decisionStatus}).`,
			);
		}

		const expectedSignature = this.computeActionTokenSignature({
			tenantId: principal.tenantId,
			workflowId: existing.payload.workflowId,
			executionId: existing.payload.executionId,
			channel: existing.payload.channel,
			previewKind: existing.payload.previewKind,
			diffDigestSha256: existing.payload.diffDigestSha256,
		});

		const signatureValid = this.verifyActionTokenSignature(
			expectedSignature,
			input.actionTokenSignature,
		);
		if (!signatureValid) {
			throw new HitlApprovalCardError(
				403,
				'HITL_ACTION_TOKEN_INVALID',
				'Provided actionTokenSignature failed constant-time verification.',
			);
		}

		const allowedRoles = new Set<string>([
			existing.payload.requiredApproverRole,
			existing.payload.backupApproverRole,
			'admin',
		]);
		if (!allowedRoles.has(input.approverRole)) {
			throw new HitlApprovalCardError(
				403,
				'HITL_APPROVER_ROLE_FORBIDDEN',
				`Approver role '${input.approverRole}' is not authorized to decide this card.`,
			);
		}

		const nextDiffPreview =
			input.decision === 'edited' && input.editedDiffPreview
				? input.editedDiffPreview
				: existing.payload.diffPreview;
		const decidedAtIso = new Date().toISOString();
		const signStartedAt = Date.now();

		const { result: auditSignatureSha256, degradedFallbackUsed } =
			await this.circuitBreaker.execute<string>(
				async () =>
					sha256Canonical({
						tenantId: principal.tenantId,
						cardId: id,
						decision: input.decision,
						actorId: principal.actorId,
						approverRole: input.approverRole,
						diffPreview: nextDiffPreview,
						decidedAtIso,
					}),
				() =>
					sha256Canonical({
						tenantId: principal.tenantId,
						cardId: id,
						decision: input.decision,
						actorId: principal.actorId,
						approverRole: input.approverRole,
						diffPreview: nextDiffPreview,
						decidedAtIso,
					}),
			);

		const signatureLatencyMs = Math.max(0, Date.now() - signStartedAt);
		const signatureSlaMet = signatureLatencyMs < 1000;

		const nextPayload: HitlApprovalCardPayload = {
			...existing.payload,
			diffPreview: nextDiffPreview,
			decisionStatus: input.decision,
			decidedBy: principal.actorId,
			decidedByRole: input.approverRole,
			decidedAtIso,
			decisionComment: input.comment ?? null,
			auditSignatureSha256,
			signatureLatencyMs,
			signatureSlaMet,
			degradedFallbackUsed: existing.payload.degradedFallbackUsed || degradedFallbackUsed,
			cloudEvent: buildCloudEventEnvelope({
				type: HITL_APPROVAL_EVENT_TYPE,
				source: '/nrj8n/workflow-runner/hitl-approval-cards',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					workflowId: existing.payload.workflowId,
					executionId: existing.payload.executionId,
					channel: existing.payload.channel,
					decisionStatus: input.decision,
					decidedBy: principal.actorId,
					decidedByRole: input.approverRole,
					auditSignatureSha256,
					signatureLatencyMs,
					signatureSlaMet,
				},
			}),
		};

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});
		if (!updated) {
			return null;
		}

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F54',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F54',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
