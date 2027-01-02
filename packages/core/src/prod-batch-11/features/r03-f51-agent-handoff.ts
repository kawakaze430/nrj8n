import {
	createCipheriv,
	createDecipheriv,
	createHmac,
	randomBytes,
	timingSafeEqual,
} from 'node:crypto';
import { isIP } from 'node:net';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch11FeatureRepository } from '../db/batch11-postgres-repository';
import type { HandoffSuspendEvidence, HandoffRuntimeReceipt } from './r03-f51-runtime-protocol';

export const AGENT_HANDOFF_EVENT_TYPE = 'com.kestrel.r03.long_running_agent_checkpoint_handoff.v1';

export class AgentHandoffError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AgentHandoffError';
	}
}

export const CreateAgentHandoffSchema = z.strictObject({
	agentSessionId: z.string().min(3).max(128),
	microVmId: z.string().min(3).max(128),
	sourceSystem: z.enum(['r38_open_jarvis', 'r40_plane_agent']).default('r38_open_jarvis'),
	checkpointStateJson: z.string().min(2).max(32768),
	expectedWaitMinutes: z.number().int().min(1).max(10080).default(60),
	multiStageApproval: z.boolean().default(false),
	requiredApprovals: z.number().int().min(1).max(10).optional(),
	approvalChannel: z.enum(['web', 'slack', 'email']).default('slack'),
	callbackUrl: z.string().max(2048).url().startsWith('https://'),
});

export const UpdateAgentHandoffSchema = z.strictObject({
	version: z.number().int().min(1),
	resumeAction: z.enum(['approve_and_resume', 'cancel_checkpoint']),
	callbackTokenSignature: z.string().regex(/^[0-9a-f]{64}$/i),
	reviewerNote: z.string().max(500).optional(),
});

export type CreateAgentHandoffInput = z.input<typeof CreateAgentHandoffSchema>;
export type UpdateAgentHandoffInput = z.input<typeof UpdateAgentHandoffSchema>;

export interface EncryptedCheckpointBlob {
	ivHex: string;
	authTagHex: string;
	ciphertextHex: string;
}

export interface AgentHandoffPayload {
	/** Present only on independently signed R38/R40 provider registrations. */
	providerEvidence?: HandoffSuspendEvidence;
	providerDecisionActorId?: string;
	agentSessionId: string;
	microVmId: string;
	sourceSystem: 'r38_open_jarvis' | 'r40_plane_agent';
	expectedWaitMinutes: number;
	multiStageApproval: boolean;
	requiredApprovals: number;
	approvalActorIds: readonly string[];
	approvalChannel: 'web' | 'slack' | 'email';
	callbackUrl: string;
	createdBy: string;
	/** No VM metric is asserted without an actual R38/R40 runtime acknowledgement. */
	idleVmMinutesBurned: number | null;
	status: 'suspended' | 'resume_requested' | 'resumed' | 'cancelled';
	checkpointDigestSha256: string;
	requestDigestSha256: string;
	encryptedCheckpoint: EncryptedCheckpointBlob;
	callbackNonce: string;
	callbackExpiresAtMs: number;
	reviewerNote: string | null;
	decisionAt: string | null;
	resumedAt: string | null;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

type HandoffRow = FeatureStateRow<AgentHandoffPayload>;
type Principal = { tenantId: string; actorId: string };

function validateScope(principal: Principal, key?: string): void {
	if (
		!principal.tenantId.trim() ||
		!principal.actorId.trim() ||
		(key !== undefined && (!key.trim() || key.length > 256))
	) {
		throw new AgentHandoffError(
			400,
			'INVALID_HANDOFF_SCOPE',
			'A valid tenant, actor and key are required.',
		);
	}
}

function canonicalCheckpoint(value: string): string {
	try {
		const parsed: unknown = JSON.parse(value);
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
			throw new Error('not object');
		const canonical = canonicalNrj8nJson(parsed);
		if (Buffer.byteLength(canonical, 'utf8') > 32768) throw new Error('checkpoint limit');
		return canonical;
	} catch {
		throw new AgentHandoffError(
			400,
			'INVALID_CHECKPOINT',
			'Checkpoint must be finite JSON within 32 KiB.',
		);
	}
}

function normalizeCallbackUrl(value: string): string {
	const url = new URL(value);
	const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
	if (
		url.protocol !== 'https:' ||
		url.username ||
		url.password ||
		url.hash ||
		isIP(host) !== 0 ||
		host === 'localhost' ||
		host.endsWith('.localhost') ||
		host.endsWith('.local')
	) {
		throw new AgentHandoffError(
			400,
			'INVALID_CALLBACK_URL',
			'An HTTPS provider hostname is required.',
		);
	}
	// Delivery is an outbox intent only; the provider worker must verify its configured
	// destination allowlist and DNS before any network request.
	return url.toString();
}

function digestCheckpoint(
	tenantId: string,
	agentSessionId: string,
	microVmId: string,
	plaintext: string,
) {
	return sha256Canonical({ tenantId, agentSessionId, microVmId, checkpointStateJson: plaintext });
}

function associatedData(
	tenantId: string,
	idempotencyKey: string,
	payload: Pick<
		AgentHandoffPayload,
		'agentSessionId' | 'microVmId' | 'checkpointDigestSha256' | 'callbackNonce'
	>,
): Buffer {
	return Buffer.from(
		canonicalNrj8nJson({
			tenantId,
			idempotencyKey,
			agentSessionId: payload.agentSessionId,
			microVmId: payload.microVmId,
			checkpointDigestSha256: payload.checkpointDigestSha256,
			callbackNonce: payload.callbackNonce,
		}),
		'utf8',
	);
}

function encryptCheckpoint(
	plaintext: string,
	encryptionKey: Buffer,
	aad: Buffer,
): EncryptedCheckpointBlob {
	const iv = randomBytes(12);
	const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv);
	cipher.setAAD(aad);
	const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
	return {
		ivHex: iv.toString('hex'),
		authTagHex: cipher.getAuthTag().toString('hex'),
		ciphertextHex: encrypted.toString('hex'),
	};
}

function callbackSignature(secret: string, row: HandoffRow): string {
	return createHmac('sha256', secret)
		.update(
			canonicalNrj8nJson({
				tenantId: row.tenantId,
				handoffId: row.id,
				idempotencyKey: row.idempotencyKey,
				agentSessionId: row.payload.agentSessionId,
				microVmId: row.payload.microVmId,
				checkpointDigestSha256: row.payload.checkpointDigestSha256,
				nonce: row.payload.callbackNonce,
				expiresAtMs: row.payload.callbackExpiresAtMs,
				callbackUrl: row.payload.callbackUrl,
			}),
		)
		.digest('hex');
}

function verifyHexSignature(expected: string, provided: string): boolean {
	if (!/^[a-f0-9]{64}$/i.test(provided)) return false;
	return timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(provided, 'hex'));
}

function keyedRequest(
	secret: string,
	principal: Principal,
	operation: string,
	request: unknown,
): string {
	return createHmac('sha256', secret)
		.update(canonicalNrj8nJson([principal.tenantId, principal.actorId, operation, request]))
		.digest('hex');
}

export class AgentHandoffService {
	constructor(
		private readonly repo: PostgresBatch11FeatureRepository<AgentHandoffPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly encryptionKey: Buffer,
		private readonly clock: () => number = Date.now,
	) {
		if (!signingSecret || Buffer.byteLength(signingSecret, 'utf8') < 32) {
			throw new Error('AgentHandoffService requires a signing secret of at least 32 bytes.');
		}
		if (encryptionKey.length !== 32) {
			throw new Error('AgentHandoffService requires a 32-byte encryption key.');
		}
		if (Buffer.from(signingSecret, 'utf8').equals(encryptionKey)) {
			throw new Error('Handoff signing and encryption keys must be separate.');
		}
	}

	issueCallbackToken(principal: Principal, row: HandoffRow): string | null {
		if (row.tenantId !== principal.tenantId || row.payload.createdBy !== principal.actorId) {
			throw new AgentHandoffError(
				403,
				'HANDOFF_FORBIDDEN',
				'Only the authorized creator may issue a token.',
			);
		}
		if (
			row.payload.providerEvidence ||
			row.payload.status !== 'suspended' ||
			this.clock() >= row.payload.callbackExpiresAtMs
		) {
			return null;
		}
		return callbackSignature(this.signingSecret, row);
	}

	decryptCheckpoint(row: HandoffRow): string {
		const blob = row.payload.encryptedCheckpoint;
		if (
			!/^[a-f0-9]{24}$/i.test(blob.ivHex) ||
			!/^[a-f0-9]{32}$/i.test(blob.authTagHex) ||
			!/^(?:[a-f0-9]{2})+$/i.test(blob.ciphertextHex)
		) {
			throw new AgentHandoffError(
				400,
				'INVALID_CHECKPOINT_CIPHERTEXT',
				'Malformed checkpoint blob.',
			);
		}
		const decipher = createDecipheriv(
			'aes-256-gcm',
			this.encryptionKey,
			Buffer.from(blob.ivHex, 'hex'),
		);
		decipher.setAAD(associatedData(row.tenantId, row.idempotencyKey, row.payload));
		decipher.setAuthTag(Buffer.from(blob.authTagHex, 'hex'));
		const plaintext = Buffer.concat([
			decipher.update(Buffer.from(blob.ciphertextHex, 'hex')),
			decipher.final(),
		]).toString('utf8');
		if (
			digestCheckpoint(
				row.tenantId,
				row.payload.agentSessionId,
				row.payload.microVmId,
				plaintext,
			) !== row.payload.checkpointDigestSha256
		) {
			throw new AgentHandoffError(
				400,
				'CHECKPOINT_DIGEST_MISMATCH',
				'Checkpoint integrity check failed.',
			);
		}
		return plaintext;
	}

	private replay(
		principal: Principal,
		row: HandoffRow,
		requestDigestSha256: string,
		startedAt: number,
	) {
		if (row.payload.requestDigestSha256 !== requestDigestSha256) {
			throw new AgentHandoffError(
				409,
				'IDEMPOTENCY_PAYLOAD_CONFLICT',
				'The key already identifies a different handoff.',
			);
		}
		return {
			record: row,
			deduplicated: true,
			callbackTokenSignature: this.issueCallbackToken(principal, row),
			latencyMs: Math.max(1, this.clock() - startedAt),
		};
	}

	async create(
		principal: Principal,
		idempotencyKey: string,
		rawInput: CreateAgentHandoffInput,
		providerEvidence?: HandoffSuspendEvidence,
	) {
		const startedAt = this.clock();
		validateScope(principal, idempotencyKey);
		const input = CreateAgentHandoffSchema.parse(rawInput);
		if (input.expectedWaitMinutes < 15 && !input.multiStageApproval) {
			throw new AgentHandoffError(
				400,
				'HANDOFF_WAIT_THRESHOLD_NOT_MET',
				'Expected wait must be at least 15 minutes or require multiple approvals.',
			);
		}
		const requiredApprovals = input.requiredApprovals ?? (input.multiStageApproval ? 2 : 1);
		if (
			(input.multiStageApproval && requiredApprovals < 2) ||
			(!input.multiStageApproval && requiredApprovals !== 1)
		) {
			throw new AgentHandoffError(
				400,
				'INVALID_APPROVAL_COUNT',
				'Approval count does not match the handoff policy.',
			);
		}
		const checkpoint = canonicalCheckpoint(input.checkpointStateJson);
		const callbackUrl = normalizeCallbackUrl(input.callbackUrl);
		const requestDigestSha256 = keyedRequest(this.signingSecret, principal, 'create', {
			...input,
			checkpointStateJson: checkpoint,
			callbackUrl,
			requiredApprovals,
			...(providerEvidence
				? { providerEvidence: { proof: providerEvidence.proof, policy: providerEvidence.policy } }
				: {}),
		});
		if (providerEvidence) {
			const b = providerEvidence.proof.body,
				policy = providerEvidence.policy;
			if (
				b.principal.tenantId !== principal.tenantId ||
				b.principal.actorId !== principal.actorId ||
				b.agentSessionId !== input.agentSessionId ||
				b.microVmId !== input.microVmId ||
				b.sourceSystem !== input.sourceSystem ||
				policy.callbackUrl !== callbackUrl ||
				policy.expectedWaitMinutes !== input.expectedWaitMinutes ||
				policy.multiStageApproval !== input.multiStageApproval ||
				policy.requiredApprovals !== requiredApprovals ||
				policy.approvalChannel !== input.approvalChannel ||
				new Set(policy.approverIds).size !== policy.approverIds.length ||
				policy.approverIds.length < requiredApprovals
			)
				throw new AgentHandoffError(
					403,
					'HANDOFF_PROVIDER_SCOPE_DENIED',
					'Provider checkpoint policy mismatch.',
				);
		}
		const previous = await this.repo.findByIdempotencyKey(principal.tenantId, idempotencyKey);
		if (previous) return this.replay(principal, previous, requestDigestSha256, startedAt);

		const checkpointDigestSha256 = digestCheckpoint(
			principal.tenantId,
			input.agentSessionId,
			input.microVmId,
			checkpoint,
		);
		const callbackNonce = randomBytes(32).toString('hex');
		const callbackExpiresAtMs = startedAt + (input.expectedWaitMinutes + 60) * 60_000;
		const encryptedCheckpoint = encryptCheckpoint(
			checkpoint,
			this.encryptionKey,
			associatedData(principal.tenantId, idempotencyKey, {
				agentSessionId: input.agentSessionId,
				microVmId: input.microVmId,
				checkpointDigestSha256,
				callbackNonce,
			}),
		);
		const cloudEvent = buildCloudEventEnvelope({
			type: AGENT_HANDOFF_EVENT_TYPE,
			source: '/nrj8n/agent-handoff',
			subject: input.microVmId,
			tenantId: principal.tenantId,
			data: {
				agentSessionId: input.agentSessionId,
				microVmId: input.microVmId,
				sourceSystem: input.sourceSystem,
				status: 'suspended',
				checkpointDigestSha256,
				idleVmMinutesBurned: null,
			},
		});
		const payload: AgentHandoffPayload = {
			...(providerEvidence ? { providerEvidence } : {}),
			agentSessionId: input.agentSessionId,
			microVmId: input.microVmId,
			sourceSystem: input.sourceSystem,
			expectedWaitMinutes: input.expectedWaitMinutes,
			multiStageApproval: input.multiStageApproval,
			requiredApprovals,
			approvalActorIds: [],
			approvalChannel: input.approvalChannel,
			callbackUrl,
			createdBy: principal.actorId,
			idleVmMinutesBurned: null,
			status: 'suspended',
			checkpointDigestSha256,
			requestDigestSha256,
			encryptedCheckpoint,
			callbackNonce,
			callbackExpiresAtMs,
			reviewerNote: null,
			decisionAt: null,
			resumedAt: null,
			degradedFallbackUsed: true,
			cloudEvent,
		};
		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});
		if (deduplicated) return this.replay(principal, row, requestDigestSha256, startedAt);

		const latencyMs = Math.max(1, this.clock() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F51',
			entityId: row.id,
			action: 'create',
			latencyMs,
		});
		return {
			record: row,
			deduplicated: false,
			callbackTokenSignature: this.issueCallbackToken(principal, row),
			latencyMs,
		};
	}

	async list(principal: { tenantId: string }, limit = 50, offset = 0) {
		const startedAt = this.clock();
		const items = await this.repo.listByTenant(principal.tenantId, limit, offset);
		return { items, latencyMs: Math.max(1, this.clock() - startedAt) };
	}

	async getById(principal: { tenantId: string }, id: string) {
		const startedAt = this.clock();
		const record = await this.repo.findById(principal.tenantId, id);
		return { record, latencyMs: Math.max(1, this.clock() - startedAt) };
	}

	async update(
		principal: Principal,
		id: string,
		rawInput: UpdateAgentHandoffInput,
		verifiedProviderDecision = false,
	) {
		const startedAt = this.clock();
		validateScope(principal);
		const input = UpdateAgentHandoffSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return { record: null, latencyMs: Math.max(1, this.clock() - startedAt) };
		const payload = existing.payload;
		if (
			payload.providerEvidence &&
			(!verifiedProviderDecision ||
				!payload.providerEvidence.policy.approverIds.includes(principal.actorId))
		)
			throw new AgentHandoffError(
				403,
				'HANDOFF_PROVIDER_APPROVER_DENIED',
				'Verified provider handoff requires an assigned canonical native decision.',
			);
		if (payload.status !== 'suspended') {
			throw new AgentHandoffError(
				409,
				'HANDOFF_ALREADY_FINALIZED',
				'Handoff is no longer awaiting approval.',
			);
		}
		if (this.clock() >= payload.callbackExpiresAtMs) {
			throw new AgentHandoffError(403, 'HANDOFF_CALLBACK_TOKEN_EXPIRED', 'Callback token expired.');
		}
		const expectedSignature = callbackSignature(this.signingSecret, existing);
		if (!verifyHexSignature(expectedSignature, input.callbackTokenSignature)) {
			throw new AgentHandoffError(
				403,
				'HANDOFF_CALLBACK_TOKEN_INVALID',
				'Signed callback token verification failed.',
			);
		}

		const approvals = [...payload.approvalActorIds];
		let status: AgentHandoffPayload['status'] = 'cancelled';
		if (input.resumeAction === 'approve_and_resume') {
			if (approvals.includes(principal.actorId)) {
				throw new AgentHandoffError(
					409,
					'HANDOFF_DUPLICATE_APPROVER',
					'Each approval requires a distinct reviewer.',
				);
			}
			approvals.push(principal.actorId);
			status = approvals.length >= payload.requiredApprovals ? 'resume_requested' : 'suspended';
		}
		const decisionAt = new Date(this.clock()).toISOString();
		const nextPayload: AgentHandoffPayload = {
			...payload,
			...(verifiedProviderDecision ? { providerDecisionActorId: principal.actorId } : {}),
			status,
			approvalActorIds: approvals,
			reviewerNote: input.reviewerNote ?? null,
			decisionAt,
			resumedAt: null,
			cloudEvent: buildCloudEventEnvelope({
				type: AGENT_HANDOFF_EVENT_TYPE,
				source: '/nrj8n/agent-handoff',
				subject: payload.microVmId,
				tenantId: principal.tenantId,
				data: {
					agentSessionId: payload.agentSessionId,
					microVmId: payload.microVmId,
					status,
					requiredApprovals: payload.requiredApprovals,
					approvals: approvals.length,
					decisionAt,
					idleVmMinutesBurned: null,
				},
			}),
		};
		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});
		const latencyMs = Math.max(1, this.clock() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F51',
				entityId: id,
				action: status === 'suspended' ? 'approve_stage' : status,
				latencyMs,
			});
		}
		return { record: updated, latencyMs };
	}

	async decideVerified(
		principal: Principal,
		row: HandoffRow,
		input: Omit<UpdateAgentHandoffInput, 'callbackTokenSignature'>,
	) {
		if (
			!row.payload.providerEvidence ||
			row.tenantId !== principal.tenantId ||
			!row.payload.providerEvidence.policy.approverIds.includes(principal.actorId)
		)
			throw new AgentHandoffError(
				403,
				'HANDOFF_PROVIDER_APPROVER_DENIED',
				'Verified provider approver required.',
			);
		return await this.update(
			principal,
			row.id,
			{ ...input, callbackTokenSignature: callbackSignature(this.signingSecret, row) },
			true,
		);
	}
	async settleResume(principal: Principal, row: HandoffRow, receipt: HandoffRuntimeReceipt) {
		if (
			!row.payload.providerEvidence ||
			row.tenantId !== principal.tenantId ||
			row.payload.status !== 'resume_requested' ||
			receipt.outcome !== 'resumed' ||
			receipt.checkpointDigestSha256 !== row.payload.checkpointDigestSha256
		)
			throw new AgentHandoffError(
				409,
				'HANDOFF_RECEIPT_CONFLICT',
				'Verified resume intent changed.',
			);
		const resumedAt = new Date(receipt.completedAtMs).toISOString(),
			payload: AgentHandoffPayload = {
				...row.payload,
				status: 'resumed',
				resumedAt,
				idleVmMinutesBurned: receipt.idleVmMinutesBurned,
				degradedFallbackUsed: false,
				cloudEvent: buildCloudEventEnvelope({
					type: AGENT_HANDOFF_EVENT_TYPE,
					source: '/nrj8n/agent-handoff',
					subject: row.payload.microVmId,
					tenantId: principal.tenantId,
					data: {
						agentSessionId: row.payload.agentSessionId,
						status: 'resumed',
						resumedAt,
						idleVmMinutesBurned: receipt.idleVmMinutesBurned,
					},
				}),
			};
		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id: row.id,
			expectedVersion: row.version,
			payload,
		});
		if (!updated)
			throw new AgentHandoffError(409, 'HANDOFF_RECEIPT_CONFLICT', 'Verified resume row absent.');
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F51',
			entityId: row.id,
			action: 'provider_resumed',
			latencyMs: 0,
		});
		return updated;
	}
	async remove(principal: Principal, id: string) {
		const startedAt = this.clock();
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return { deleted: false, latencyMs: Math.max(1, this.clock() - startedAt) };
		if (existing.payload.status !== 'cancelled' && existing.payload.status !== 'resumed') {
			throw new AgentHandoffError(409, 'HANDOFF_ACTIVE', 'Pending handoff cannot be deleted.');
		}
		const deleted = await this.repo.deleteVersioned(principal.tenantId, id, existing.version);
		const latencyMs = Math.max(1, this.clock() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F51',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}

export type HandoffKeys = { signingSecret: string; encryptionKey: Buffer; clock?: () => number };

export function handoffService(db: SqlQueryExecutor, keys: HandoffKeys) {
	return new AgentHandoffService(
		new PostgresBatch11FeatureRepository<AgentHandoffPayload>(
			db,
			'nrj8n_agent_checkpoint_handoffs_f51',
		),
		new PostgresUsageLedgerRepository(db),
		keys.signingSecret,
		keys.encryptionKey,
		keys.clock,
	);
}

/** Atomic creation of the stored checkpoint, audit and approval-delivery intent. */
export async function createAgentHandoffTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: Principal,
	idempotencyKey: string,
	rawInput: CreateAgentHandoffInput,
	keys: HandoffKeys,
	providerEvidence?: HandoffSuspendEvidence,
) {
	validateScope(principal, idempotencyKey);
	const input = CreateAgentHandoffSchema.parse(rawInput);
	const requestDigest = keyedRequest(keys.signingSecret, principal, 'create-transaction', {
		...input,
		checkpointStateJson: canonicalCheckpoint(input.checkpointStateJson),
		callbackUrl: normalizeCallbackUrl(input.callbackUrl),
		...(providerEvidence
			? { providerEvidence: { proof: providerEvidence.proof, policy: providerEvidence.policy } }
			: {}),
	});
	return await coordinator.execute(
		{
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			operation: 'nrj8n.agent-handoff.create',
			idempotencyKey,
			request: { requestDigest },
		},
		async (db) => {
			const created = await handoffService(db, keys).create(
				principal,
				idempotencyKey,
				input,
				providerEvidence,
			);
			const row = created.record;
			if (row.payload.status === 'suspended') {
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: principal.tenantId,
					eventKey: `handoff-approval:${row.id}`,
					topic: 'nrj8n.agent-handoff.approval',
					payload: { handoffId: row.id, sourceSystem: row.payload.sourceSystem },
				});
			}
			// Never persist the raw callback signature in the coordinator's replay result.
			return {
				handoffId: row.id,
				version: row.version,
				status: row.payload.status,
				expiresAtMs: row.payload.callbackExpiresAtMs,
			};
		},
	);
}

/** Record an authorized decision and enqueue a single resume/cancel intent atomically. */
export async function decideAgentHandoffTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: Principal,
	idempotencyKey: string,
	handoffId: string,
	rawInput: UpdateAgentHandoffInput,
	keys: HandoffKeys,
) {
	validateScope(principal, idempotencyKey);
	const input = UpdateAgentHandoffSchema.parse(rawInput);
	const requestDigest = keyedRequest(keys.signingSecret, principal, 'decision-transaction', {
		handoffId,
		...input,
	});
	return await coordinator.execute(
		{
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			operation: 'nrj8n.agent-handoff.decision',
			idempotencyKey,
			request: { requestDigest },
		},
		async (db) => {
			const decision = await handoffService(db, keys).update(principal, handoffId, input);
			const row = decision.record;
			if (!row) throw new AgentHandoffError(404, 'HANDOFF_NOT_FOUND', 'Handoff was not found.');
			if (row.payload.status === 'resume_requested' || row.payload.status === 'cancelled') {
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: principal.tenantId,
					eventKey: `handoff-decision:${row.id}`,
					topic:
						row.payload.status === 'resume_requested'
							? 'nrj8n.agent-handoff.resume'
							: 'nrj8n.agent-handoff.cancel',
					payload: { handoffId: row.id, sourceSystem: row.payload.sourceSystem },
				});
			}
			return {
				handoffId: row.id,
				version: row.version,
				status: row.payload.status,
				approvals: row.payload.approvalActorIds.length,
			};
		},
	);
}
