import { gzipSync } from 'node:zlib';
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
import type { PostgresBatch7FeatureRepository } from '../db/batch7-postgres-repository';

export const I18N_RTL_EVENT_TYPE = 'com.kestrel.r03.full_i18n_rtl_regional_compliance_pack.v1';

const SLA_MAX_GZIPPED_BYTES = 15_360;
const RTL_LANGUAGES = new Set(['ar', 'he', 'fa', 'ur']);
const MINIMAL_EN_US_FALLBACK_LOCALE = 'en-US';
const MINIMAL_EN_US_FALLBACK_MESSAGES: Record<string, string> = {
	'app.title': 'Kestrel',
	'app.loading': 'Loading...',
	'app.error': 'An unexpected error occurred.',
};

export class I18nRtlError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'I18nRtlError';
	}
}

export const CreateI18nBundleSchema = z.object({
	locale: z.string().regex(/^[a-z]{2}(-[A-Z]{2})?$/),
	regionPack: z.enum(['EU-GDPR', 'US-CCPA', 'MENA-RTL', 'APAC-PDPA', 'GLOBAL']).default('GLOBAL'),
	messages: z.record(z.string().min(1).max(128), z.string().min(1).max(1024)),
	dateFormat: z.string().min(4).max(32).default('YYYY-MM-DD'),
	currencyCode: z
		.string()
		.regex(/^[A-Z]{3}$/)
		.default('USD'),
});

export const UpdateI18nBundleSchema = z.object({
	version: z.number().int().min(1),
	messages: z.record(z.string().min(1).max(128), z.string().min(1).max(1024)).optional(),
	regionPack: z.enum(['EU-GDPR', 'US-CCPA', 'MENA-RTL', 'APAC-PDPA', 'GLOBAL']).optional(),
});

export type CreateI18nBundleInput = z.infer<typeof CreateI18nBundleSchema>;
export type UpdateI18nBundleInput = z.infer<typeof UpdateI18nBundleSchema>;

export interface I18nBundlePayload {
	locale: string;
	regionPack: 'EU-GDPR' | 'US-CCPA' | 'MENA-RTL' | 'APAC-PDPA' | 'GLOBAL';
	textDirection: 'rtl' | 'ltr';
	messages: Record<string, string>;
	dateFormat: string;
	currencyCode: string;
	bundleDigestSha256: string;
	gzippedBytes: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type CompileLocaleFn = (params: {
	locale: string;
	messages: Record<string, string>;
}) => Promise<{ gzippedBytes: number }>;

export function resolveTextDirection(locale: string): 'rtl' | 'ltr' {
	const baseLanguage = locale.split('-')[0]?.toLowerCase() ?? '';
	return RTL_LANGUAGES.has(baseLanguage) ? 'rtl' : 'ltr';
}

export function validateIcuMessages(messages: Record<string, string>): void {
	const entries = Object.entries(messages);
	if (entries.length === 0) {
		throw new I18nRtlError(400, 'INVALID_ICU_SYNTAX', 'Messages bundle cannot be empty.');
	}

	for (const [key, template] of entries) {
		let depth = 0;
		for (const char of template) {
			if (char === '{') {
				depth += 1;
			} else if (char === '}') {
				depth -= 1;
				if (depth < 0) {
					throw new I18nRtlError(
						400,
						'INVALID_ICU_SYNTAX',
						`Unbalanced closing brace in ICU message for key '${key}'.`,
					);
				}
			}
		}
		if (depth !== 0) {
			throw new I18nRtlError(
				400,
				'INVALID_ICU_SYNTAX',
				`Unbalanced opening brace in ICU message for key '${key}'.`,
			);
		}
	}
}

export class I18nRtlService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch7FeatureRepository<I18nBundlePayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly compileLocaleFn?: (params: {
			locale: string;
			messages: Record<string, string>;
		}) => Promise<{ gzippedBytes: number }>,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateI18nBundleInput,
	): Promise<{
		record: FeatureStateRow<I18nBundlePayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateI18nBundleSchema.parse(rawInput);
		validateIcuMessages(input.messages);

		const computedGzippedBytes = gzipSync(
			Buffer.from(JSON.stringify(input.messages), 'utf8'),
		).byteLength;
		const fallbackGzippedBytes = gzipSync(
			Buffer.from(JSON.stringify(MINIMAL_EN_US_FALLBACK_MESSAGES), 'utf8'),
		).byteLength;

		const { result: compileOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			locale: string;
			messages: Record<string, string>;
			gzippedBytes: number;
		}>(
			async () => {
				if (this.compileLocaleFn) {
					const res = await this.compileLocaleFn({
						locale: input.locale,
						messages: input.messages,
					});
					return {
						locale: input.locale,
						messages: input.messages,
						gzippedBytes: res.gzippedBytes,
					};
				}
				return {
					locale: input.locale,
					messages: input.messages,
					gzippedBytes: computedGzippedBytes,
				};
			},
			() => ({
				locale: MINIMAL_EN_US_FALLBACK_LOCALE,
				messages: MINIMAL_EN_US_FALLBACK_MESSAGES,
				gzippedBytes: fallbackGzippedBytes,
			}),
		);

		const textDirection = resolveTextDirection(compileOutcome.locale);
		const slaTargetMet = compileOutcome.gzippedBytes < SLA_MAX_GZIPPED_BYTES;
		const bundleDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			locale: compileOutcome.locale,
			regionPack: input.regionPack,
			dateFormat: input.dateFormat,
			currencyCode: input.currencyCode,
			messages: compileOutcome.messages,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: I18N_RTL_EVENT_TYPE,
			source: '/nrj8n/i18n/rtl-pack',
			subject: `${compileOutcome.locale}@${input.regionPack}`,
			tenantId: principal.tenantId,
			data: {
				locale: compileOutcome.locale,
				regionPack: input.regionPack,
				textDirection,
				gzippedBytes: compileOutcome.gzippedBytes,
				bundleDigestSha256,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: I18nBundlePayload = {
			locale: compileOutcome.locale,
			regionPack: input.regionPack,
			textDirection,
			messages: compileOutcome.messages,
			dateFormat: input.dateFormat,
			currencyCode: input.currencyCode,
			bundleDigestSha256,
			gzippedBytes: compileOutcome.gzippedBytes,
			slaTargetMet,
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
				featureId: 'R03-F33',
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
	): Promise<ReadonlyArray<FeatureStateRow<I18nBundlePayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<I18nBundlePayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateI18nBundleInput,
	): Promise<{ record: FeatureStateRow<I18nBundlePayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateI18nBundleSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		if (input.messages !== undefined) {
			validateIcuMessages(input.messages);
		}

		const nextMessages = input.messages ?? existing.payload.messages;
		const nextRegionPack = input.regionPack ?? existing.payload.regionPack;
		const nextGzippedBytes =
			input.messages !== undefined
				? gzipSync(Buffer.from(JSON.stringify(nextMessages), 'utf8')).byteLength
				: existing.payload.gzippedBytes;
		const nextSlaTargetMet = nextGzippedBytes < SLA_MAX_GZIPPED_BYTES;
		const nextDigest = sha256Canonical({
			tenantId: principal.tenantId,
			locale: existing.payload.locale,
			regionPack: nextRegionPack,
			dateFormat: existing.payload.dateFormat,
			currencyCode: existing.payload.currencyCode,
			messages: nextMessages,
		});

		const nextPayload: I18nBundlePayload = {
			...existing.payload,
			messages: nextMessages,
			regionPack: nextRegionPack,
			bundleDigestSha256: nextDigest,
			gzippedBytes: nextGzippedBytes,
			slaTargetMet: nextSlaTargetMet,
			cloudEvent: buildCloudEventEnvelope({
				type: I18N_RTL_EVENT_TYPE,
				source: '/nrj8n/i18n/rtl-pack',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					locale: existing.payload.locale,
					regionPack: nextRegionPack,
					gzippedBytes: nextGzippedBytes,
					bundleDigestSha256: nextDigest,
					slaTargetMet: nextSlaTargetMet,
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
			featureId: 'R03-F33',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async delete(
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
				featureId: 'R03-F33',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
