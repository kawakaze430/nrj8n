import { createHmac, timingSafeEqual } from 'node:crypto';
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
import type { PostgresBatch12FeatureRepository } from '../db/batch12-postgres-repository';

export const BROWSER_ACTUATION_PAUSED_EVENT_TYPE = 'kestrel.r15.task.paused_hitl';
export const BROWSER_ACTUATION_SUCCEEDED_EVENT_TYPE = 'kestrel.r15.task.succeeded';

export class BrowserActuationError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'BrowserActuationError';
	}
}

export const CreateBrowserActuationSchema = z.object({
	workflowId: z.string().min(3).max(128),
	targetPortalUrl: z.string().url(),
	actuationGoal: z.string().min(5).max(1000),
	encounteredChallenge: z.enum(['none', '2fa', 'captcha']).default('none'),
	extractedJson: z.record(z.string(), z.unknown()).default({}),
	screenshotDigestSha256: z.string().min(16).max(128).optional(),
});

export const UpdateBrowserActuationSchema = z.object({
	version: z.number().int().min(1),
	hitlResumeToken: z.string().min(32).max(256),
	resolution: z.enum(['succeeded', 'aborted']),
	extractedJson: z.record(z.string(), z.unknown()).optional(),
});

export type CreateBrowserActuationInput = z.infer<typeof CreateBrowserActuationSchema>;
export type UpdateBrowserActuationInput = z.infer<typeof UpdateBrowserActuationSchema>;

export interface BrowserActuationPayload {
	workflowId: string;
	targetPortalUrl: string;
	actuationGoal: string;
	encounteredChallenge: 'none' | '2fa' | 'captcha';
	status: 'paused_hitl' | 'succeeded' | 'aborted';
	extractedJson: Record<string, unknown>;
	screenshotDigestSha256?: string;
	portalDigestSha256: string;
	hitlResumeToken: string;
	dataLossCount: number;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function assertSafePortalUrl(rawUrl: string): void {
	if (!rawUrl.startsWith('https://')) {
		throw new BrowserActuationError(
			400,
			'BROWSER_PORTAL_URL_UNSAFE',
			'targetPortalUrl must use the https:// scheme.',
		);
	}

	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		throw new BrowserActuationError(
			400,
			'BROWSER_PORTAL_URL_UNSAFE',
			'targetPortalUrl is not a valid URL.',
		);
	}

	if (parsed.protocol !== 'https:') {
		throw new BrowserActuationError(
			400,
			'BROWSER_PORTAL_URL_UNSAFE',
			'targetPortalUrl must use the https:// protocol.',
		);
	}

	const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
	const isBlockedHost =
		normalizedHost === 'localhost' ||
		normalizedHost === '127.0.0.1' ||
		normalizedHost === '::1' ||
		normalizedHost === '169.254.169.254' ||
		normalizedHost.startsWith('10.') ||
		normalizedHost.startsWith('192.168.');

	if (isBlockedHost) {
		throw new BrowserActuationError(
			400,
			'BROWSER_PORTAL_URL_UNSAFE',
			`targetPortalUrl host "${normalizedHost}" is blocked for SSRF protection.`,
		);
	}
}

function computeHitlResumeToken(params: {
	tenantId: string;
	workflowId: string;
	targetPortalUrl: string;
	portalDigestSha256: string;
	signingSecret: string;
}): string {
	const material = `${params.tenantId}:${params.workflowId}:${params.targetPortalUrl}:${params.portalDigestSha256}`;
	return createHmac('sha256', params.signingSecret).update(material).digest('hex');
}

function verifyHitlResumeToken(expectedToken: string, providedToken: string): void {
	const expectedBuf = Buffer.from(expectedToken, 'utf8');
	const providedBuf = Buffer.from(providedToken, 'utf8');
	if (expectedBuf.length !== providedBuf.length || !timingSafeEqual(expectedBuf, providedBuf)) {
		throw new BrowserActuationError(
			403,
			'BROWSER_HITL_TOKEN_INVALID',
			'HITL resume token verification failed.',
		);
	}
}

export class BrowserActuationService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch12FeatureRepository<BrowserActuationPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
	) {
		if (!signingSecret || signingSecret.length < 16) {
			throw new BrowserActuationError(
				500,
				'BROWSER_SIGNING_SECRET_INVALID',
				'signingSecret must be at least 16 characters.',
			);
		}
	}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateBrowserActuationInput,
	): Promise<{
		record: FeatureStateRow<BrowserActuationPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateBrowserActuationSchema.parse(rawInput);

		assertSafePortalUrl(input.targetPortalUrl);

		const isPausedHitl = input.encounteredChallenge !== 'none';
		const status: BrowserActuationPayload['status'] = isPausedHitl ? 'paused_hitl' : 'succeeded';
		const eventType = isPausedHitl
			? BROWSER_ACTUATION_PAUSED_EVENT_TYPE
			: BROWSER_ACTUATION_SUCCEEDED_EVENT_TYPE;

		const portalDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			targetPortalUrl: input.targetPortalUrl,
			actuationGoal: input.actuationGoal,
			screenshotDigestSha256: input.screenshotDigestSha256 ?? null,
		});

		const hitlResumeToken = computeHitlResumeToken({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			targetPortalUrl: input.targetPortalUrl,
			portalDigestSha256,
			signingSecret: this.signingSecret,
		});

		const { result: createResult, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				const cloudEvent = buildCloudEventEnvelope({
					type: eventType,
					source: `/nrj8n/r15-browser-actuation/${input.workflowId}`,
					subject: input.workflowId,
					tenantId: principal.tenantId,
					data: {
						workflowId: input.workflowId,
						targetPortalUrl: input.targetPortalUrl,
						encounteredChallenge: input.encounteredChallenge,
						status,
						portalDigestSha256,
						dataLossCount: 0,
					},
				});

				const payload: BrowserActuationPayload = {
					workflowId: input.workflowId,
					targetPortalUrl: input.targetPortalUrl,
					actuationGoal: input.actuationGoal,
					encounteredChallenge: input.encounteredChallenge,
					status,
					extractedJson: { ...input.extractedJson },
					...(input.screenshotDigestSha256 !== undefined
						? { screenshotDigestSha256: input.screenshotDigestSha256 }
						: {}),
					portalDigestSha256,
					hitlResumeToken,
					dataLossCount: 0,
					degradedFallbackUsed: false,
					cloudEvent,
				};

				return await this.repo.createIdempotent({
					tenantId: principal.tenantId,
					idempotencyKey,
					payload,
					createdBy: principal.actorId,
				});
			},
			async () => {
				throw new BrowserActuationError(
					503,
					'BROWSER_ACTUATION_CIRCUIT_OPEN',
					'Browser actuation repository is temporarily unavailable.',
				);
			},
		);

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (!createResult.deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F60',
				entityId: createResult.row.id,
				action: 'create',
				latencyMs,
			});
		}

		const record = degradedFallbackUsed
			? {
					...createResult.row,
					payload: { ...createResult.row.payload, degradedFallbackUsed: true },
				}
			: createResult.row;

		return { record, deduplicated: createResult.deduplicated, latencyMs };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<BrowserActuationPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<BrowserActuationPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateBrowserActuationInput,
	): Promise<{ record: FeatureStateRow<BrowserActuationPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateBrowserActuationSchema.parse(rawInput);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		if (existing.payload.status !== 'paused_hitl') {
			throw new BrowserActuationError(
				409,
				'BROWSER_TASK_NOT_PAUSED',
				`Browser actuation task is in status "${existing.payload.status}" and cannot be resumed.`,
			);
		}

		const expectedToken = computeHitlResumeToken({
			tenantId: principal.tenantId,
			workflowId: existing.payload.workflowId,
			targetPortalUrl: existing.payload.targetPortalUrl,
			portalDigestSha256: existing.payload.portalDigestSha256,
			signingSecret: this.signingSecret,
		});
		verifyHitlResumeToken(expectedToken, input.hitlResumeToken);

		const mergedExtractedJson: Record<string, unknown> = {
			...existing.payload.extractedJson,
			...(input.extractedJson ?? {}),
		};

		const { result: updated } = await this.circuitBreaker.execute(
			async () => {
				const nextPayload: BrowserActuationPayload = {
					...existing.payload,
					status: input.resolution,
					extractedJson: mergedExtractedJson,
					dataLossCount: 0,
					cloudEvent: buildCloudEventEnvelope({
						type: BROWSER_ACTUATION_SUCCEEDED_EVENT_TYPE,
						source: `/nrj8n/r15-browser-actuation/${existing.payload.workflowId}`,
						subject: id,
						tenantId: principal.tenantId,
						data: {
							workflowId: existing.payload.workflowId,
							targetPortalUrl: existing.payload.targetPortalUrl,
							resolution: input.resolution,
							status: input.resolution,
							portalDigestSha256: existing.payload.portalDigestSha256,
							dataLossCount: 0,
						},
					}),
				};

				return await this.repo.updateWithOptimisticLock({
					tenantId: principal.tenantId,
					id,
					expectedVersion: input.version,
					payload: nextPayload,
				});
			},
			async () => {
				throw new BrowserActuationError(
					503,
					'BROWSER_ACTUATION_CIRCUIT_OPEN',
					'Browser actuation repository is temporarily unavailable.',
				);
			},
		);

		if (!updated) {
			return null;
		}

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F60',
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
				featureId: 'R03-F60',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}

	formatSseSnapshot(records: ReadonlyArray<FeatureStateRow<BrowserActuationPayload>>): string {
		const snapshot = {
			count: records.length,
			items: records.map((row) => ({
				id: row.id,
				tenantId: row.tenantId,
				version: row.version,
				workflowId: row.payload.workflowId,
				targetPortalUrl: row.payload.targetPortalUrl,
				encounteredChallenge: row.payload.encounteredChallenge,
				status: row.payload.status,
				portalDigestSha256: row.payload.portalDigestSha256,
				dataLossCount: row.payload.dataLossCount,
				updatedAt: row.updatedAt,
			})),
		};
		return `event: r15-browser-actuation-snapshot\ndata: ${JSON.stringify(snapshot)}\n\n`;
	}
}
