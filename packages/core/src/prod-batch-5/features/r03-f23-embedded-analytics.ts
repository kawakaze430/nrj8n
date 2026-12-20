import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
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
import type { PostgresBatch5FeatureRepository } from '../db/batch5-postgres-repository';

/**
 * R03-F23 — R37 Embedded Analytics & Executive Dashboards
 * - Short-lived HS256 embed JWT minting and constant-time verification
 * - <250ms P95 render SLA compliance tracking
 * - [SES-2] circuit-broken BI engine query with degraded fallback
 */

export const EMBEDDED_ANALYTICS_EVENT_TYPE =
	'com.kestrel.r03.r37_embedded_analytics_executive_dashboards.v1' as const;

const EMBED_JWT_ISSUER = 'nrj8n-r37-bi' as const;
const MIN_SIGNING_SECRET_LENGTH = 32;

export const CreateEmbeddedAnalyticsSchema = z.object({
	dashboardName: z.string().trim().min(2).max(128),
	datasetId: z.string().trim().min(2).max(128),
	embedTtlSeconds: z.number().int().min(60).max(900).default(300),
	refreshCron: z.string().trim().min(5).max(64).default('0 */6 * * *'),
	allowedOrigins: z.array(z.string().url()).min(1).max(10),
	widgetSlugs: z.array(z.string().trim().min(1)).min(1).max(25),
	targetRenderP95Ms: z.number().int().min(10).max(250).default(250),
});

export const UpdateEmbeddedAnalyticsSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['active', 'paused', 'revoked']),
	embedTtlSeconds: z.number().int().min(60).max(900).optional(),
	rotateToken: z.boolean().optional().default(false),
});

export type CreateEmbeddedAnalyticsInput = z.input<typeof CreateEmbeddedAnalyticsSchema>;
export type UpdateEmbeddedAnalyticsInput = z.input<typeof UpdateEmbeddedAnalyticsSchema>;

export interface EmbedJwtPayload {
	readonly iss: typeof EMBED_JWT_ISSUER;
	readonly sub: string;
	readonly tid: string;
	readonly did: string;
	readonly iat: number;
	readonly exp: number;
	readonly jti: string;
}

export interface EmbeddedAnalyticsPayload {
	readonly dashboardName: string;
	readonly datasetId: string;
	readonly embedTtlSeconds: number;
	readonly refreshCron: string;
	readonly allowedOrigins: readonly string[];
	readonly widgetSlugs: readonly string[];
	readonly targetRenderP95Ms: number;
	readonly renderLatencyMs: number;
	readonly embedTokenFingerprintSha256: string;
	readonly embedJwtPreview: string;
	readonly embedExpiresAt: string;
	readonly slaCompliant: boolean;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class EmbeddedAnalyticsError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'EmbeddedAnalyticsError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

function assertValidSigningSecret(signingSecret: string): void {
	if (typeof signingSecret !== 'string' || signingSecret.length < MIN_SIGNING_SECRET_LENGTH) {
		throw new EmbeddedAnalyticsError(
			500,
			'INVALID_SIGNING_SECRET',
			`signingSecret must be at least ${MIN_SIGNING_SECRET_LENGTH} characters long.`,
		);
	}
}

function base64UrlEncodeJson(value: unknown): string {
	return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
}

export function mintEmbedJwt(params: {
	actorId: string;
	tenantId: string;
	dashboardName: string;
	ttlSeconds: number;
	signingSecret: string;
	nowEpochSeconds?: number;
}): { token: string; payload: EmbedJwtPayload; expiresAt: string } {
	assertValidSigningSecret(params.signingSecret);

	const iat = params.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
	const exp = iat + params.ttlSeconds;
	const header = { alg: 'HS256', typ: 'JWT' } as const;
	const payload: EmbedJwtPayload = {
		iss: EMBED_JWT_ISSUER,
		sub: params.actorId,
		tid: params.tenantId,
		did: params.dashboardName,
		iat,
		exp,
		jti: randomUUID(),
	};

	const signingInput = `${base64UrlEncodeJson(header)}.${base64UrlEncodeJson(payload)}`;
	const signature = createHmac('sha256', params.signingSecret)
		.update(signingInput, 'utf8')
		.digest('base64url');

	return {
		token: `${signingInput}.${signature}`,
		payload,
		expiresAt: new Date(exp * 1000).toISOString(),
	};
}

export function verifyEmbedJwt(
	token: string,
	signingSecret: string,
	nowEpochSeconds?: number,
): { valid: true; payload: EmbedJwtPayload } | { valid: false; reason: string } {
	assertValidSigningSecret(signingSecret);

	const parts = token.split('.');
	if (parts.length !== 3) {
		return { valid: false, reason: 'MALFORMED_TOKEN' };
	}

	const [headerB64, payloadB64, signatureB64] = parts;
	if (!headerB64 || !payloadB64 || !signatureB64) {
		return { valid: false, reason: 'MALFORMED_TOKEN' };
	}

	let header: Record<string, unknown>;
	try {
		header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as Record<
			string,
			unknown
		>;
	} catch {
		return { valid: false, reason: 'INVALID_HEADER' };
	}

	if (header.alg !== 'HS256' || header.typ !== 'JWT') {
		return { valid: false, reason: 'UNSUPPORTED_ALGORITHM' };
	}

	const expectedSig = createHmac('sha256', signingSecret)
		.update(`${headerB64}.${payloadB64}`, 'utf8')
		.digest();
	const actualSig = Buffer.from(signatureB64, 'base64url');

	if (expectedSig.length !== actualSig.length || !timingSafeEqual(expectedSig, actualSig)) {
		return { valid: false, reason: 'INVALID_SIGNATURE' };
	}

	let parsed: Record<string, unknown>;
	try {
		parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as Record<
			string,
			unknown
		>;
	} catch {
		return { valid: false, reason: 'INVALID_PAYLOAD' };
	}

	if (
		parsed.iss !== EMBED_JWT_ISSUER ||
		typeof parsed.sub !== 'string' ||
		typeof parsed.tid !== 'string' ||
		typeof parsed.did !== 'string' ||
		typeof parsed.jti !== 'string' ||
		typeof parsed.iat !== 'number' ||
		typeof parsed.exp !== 'number'
	) {
		return { valid: false, reason: 'INVALID_CLAIMS' };
	}

	const now = nowEpochSeconds ?? Math.floor(Date.now() / 1000);
	if (parsed.exp <= now) {
		return { valid: false, reason: 'TOKEN_EXPIRED' };
	}

	return {
		valid: true,
		payload: {
			iss: EMBED_JWT_ISSUER,
			sub: parsed.sub,
			tid: parsed.tid,
			did: parsed.did,
			iat: parsed.iat,
			exp: parsed.exp,
			jti: parsed.jti,
		},
	};
}

export class EmbeddedAnalyticsService {
	private readonly repo: PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly signingSecret: string;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly queryBiEngineFn?: (
		dashboardName: string,
		tenantId: string,
	) => Promise<{ renderLatencyMs: number }>;

	constructor(params: {
		repo: PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>;
		ledger: PostgresUsageLedgerRepository;
		signingSecret: string;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		queryBiEngineFn?: (
			dashboardName: string,
			tenantId: string,
		) => Promise<{ renderLatencyMs: number }>;
	}) {
		assertValidSigningSecret(params.signingSecret);
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.signingSecret = params.signingSecret;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.queryBiEngineFn = params.queryBiEngineFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateEmbeddedAnalyticsInput,
	): Promise<{
		record: FeatureStateRow<EmbeddedAnalyticsPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startMs = Date.now();
		const input = CreateEmbeddedAnalyticsSchema.parse(rawInput);

		const { result: engineResult, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				if (this.queryBiEngineFn) {
					return this.queryBiEngineFn(input.dashboardName, principal.tenantId);
				}
				return { renderLatencyMs: Math.min(input.targetRenderP95Ms, 120) };
			},
			() => ({ renderLatencyMs: input.targetRenderP95Ms }),
		);

		const minted = mintEmbedJwt({
			actorId: principal.actorId,
			tenantId: principal.tenantId,
			dashboardName: input.dashboardName,
			ttlSeconds: input.embedTtlSeconds,
			signingSecret: this.signingSecret,
		});

		const embedTokenFingerprintSha256 = sha256Canonical({
			token: minted.token,
			jti: minted.payload.jti,
			tenantId: principal.tenantId,
		});
		const slaCompliant = engineResult.renderLatencyMs <= input.targetRenderP95Ms;

		const cloudEvent = buildCloudEventEnvelope({
			type: EMBEDDED_ANALYTICS_EVENT_TYPE,
			source: '/nrj8n/analytics/embedded-dashboards',
			subject: input.dashboardName,
			tenantId: principal.tenantId,
			data: {
				dashboardName: input.dashboardName,
				datasetId: input.datasetId,
				embedTtlSeconds: input.embedTtlSeconds,
				targetRenderP95Ms: input.targetRenderP95Ms,
				renderLatencyMs: engineResult.renderLatencyMs,
				slaCompliant,
				embedTokenFingerprintSha256,
			},
		});

		const payload: EmbeddedAnalyticsPayload = {
			dashboardName: input.dashboardName,
			datasetId: input.datasetId,
			embedTtlSeconds: input.embedTtlSeconds,
			refreshCron: input.refreshCron,
			allowedOrigins: input.allowedOrigins,
			widgetSlugs: input.widgetSlugs,
			targetRenderP95Ms: input.targetRenderP95Ms,
			renderLatencyMs: engineResult.renderLatencyMs,
			embedTokenFingerprintSha256,
			embedJwtPreview: minted.token,
			embedExpiresAt: minted.expiresAt,
			slaCompliant,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			dashboardName: input.dashboardName,
			datasetId: input.datasetId,
			embedTokenFingerprintSha256,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: 'active',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F23',
			entityId: record.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return { record, deduplicated, degradedFallbackUsed };
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<EmbeddedAnalyticsPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<EmbeddedAnalyticsPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateEmbeddedAnalyticsInput,
	): Promise<FeatureStateRow<EmbeddedAnalyticsPayload> | null> {
		const startMs = Date.now();
		const input = UpdateEmbeddedAnalyticsSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;

		const nextTtlSeconds = input.embedTtlSeconds ?? existing.payload.embedTtlSeconds;
		let embedTokenFingerprintSha256 = existing.payload.embedTokenFingerprintSha256;
		let embedJwtPreview = existing.payload.embedJwtPreview;
		let embedExpiresAt = existing.payload.embedExpiresAt;

		if (input.rotateToken) {
			const minted = mintEmbedJwt({
				actorId: principal.actorId,
				tenantId: principal.tenantId,
				dashboardName: existing.payload.dashboardName,
				ttlSeconds: nextTtlSeconds,
				signingSecret: this.signingSecret,
			});
			embedTokenFingerprintSha256 = sha256Canonical({
				token: minted.token,
				jti: minted.payload.jti,
				tenantId: principal.tenantId,
			});
			embedJwtPreview = minted.token;
			embedExpiresAt = minted.expiresAt;
		}

		const nextPayload: EmbeddedAnalyticsPayload = {
			...existing.payload,
			embedTtlSeconds: nextTtlSeconds,
			embedTokenFingerprintSha256,
			embedJwtPreview,
			embedExpiresAt,
		};

		const auditChecksum = sha256Canonical({
			id,
			tenantId: principal.tenantId,
			status: input.status,
			version: input.version + 1,
			embedTokenFingerprintSha256,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: input.status,
			payload: nextPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F23',
			entityId: id,
			action: input.rotateToken ? 'update_rotate_token' : 'update',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return updated;
	}

	public async delete(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<boolean> {
		const startMs = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F23',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startMs),
			});
		}
		return deleted;
	}

	public verifyToken(
		token: string,
	): { valid: true; payload: EmbedJwtPayload } | { valid: false; reason: string } {
		return verifyEmbedJwt(token, this.signingSecret);
	}
}
