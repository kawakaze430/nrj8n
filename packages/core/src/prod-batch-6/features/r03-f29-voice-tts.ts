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
import type { PostgresBatch6FeatureRepository } from '../db/batch6-postgres-repository';

export const VOICE_TTS_EVENT_TYPE =
	'com.kestrel.r03.r02_multilingual_tts_r10_voice_command_mode.v1';

export class VoiceTtsError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'VoiceTtsError';
	}
}

export const CreateVoiceTtsSchema = z.object({
	locale: z.string().regex(/^[a-z]{2}(-[A-Z]{2})?$/, 'Invalid BCP-47 locale'),
	voiceId: z.string().min(2).max(64),
	codec: z.enum(['opus', 'pcm16']).default('opus'),
	sampleRateHz: z.enum(['16000', '24000', '48000']).default('24000'),
	sileroVadThreshold: z.number().min(0.1).max(0.95).default(0.5),
	utteranceText: z.string().min(1).max(4096),
	voiceCommandIntent: z
		.enum(['synthesize', 'trigger-workflow', 'approve-hitl', 'pause-run'])
		.default('synthesize'),
	simulatedTtfaMs: z.number().min(0).max(5000).default(110),
});

export const UpdateVoiceTtsSchema = z.object({
	version: z.number().int().min(1),
	sileroVadThreshold: z.number().min(0.1).max(0.95).optional(),
	voiceCommandIntent: z
		.enum(['synthesize', 'trigger-workflow', 'approve-hitl', 'pause-run'])
		.optional(),
	sessionStatus: z.enum(['active', 'paused', 'completed']).optional(),
});

export type CreateVoiceTtsInput = z.infer<typeof CreateVoiceTtsSchema>;
export type UpdateVoiceTtsInput = z.infer<typeof UpdateVoiceTtsSchema>;

export interface VoiceTtsPayload {
	locale: string;
	voiceId: string;
	requestedCodec: 'opus' | 'pcm16';
	effectiveCodec: 'opus' | 'pcm16';
	sampleRateHz: '16000' | '24000' | '48000';
	sileroVadThreshold: number;
	utteranceTextLength: number;
	voiceCommandIntent: 'synthesize' | 'trigger-workflow' | 'approve-hitl' | 'pause-run';
	sessionStatus: 'active' | 'paused' | 'completed';
	chunkCount: number;
	ttfaMs: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	audioSessionFingerprintSha256: string;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type SynthesizeAudioFn = (params: {
	locale: string;
	voiceId: string;
	codec: 'opus' | 'pcm16';
	utteranceText: string;
}) => Promise<{ ttfaMs: number; chunkCount: number }>;

export function formatVoiceSseFrame(eventName: string, data: Record<string, unknown>): string {
	return `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
}

function hasUnsafeControlChars(text: string): boolean {
	for (let i = 0; i < text.length; i++) {
		const code = text.charCodeAt(i);
		const isDisallowedAscii = code < 32 && code !== 9 && code !== 10 && code !== 13;
		if (isDisallowedAscii || code === 127) {
			return true;
		}
	}
	return false;
}

export class VoiceTtsService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch6FeatureRepository<VoiceTtsPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly synthesizeAudioFn?: SynthesizeAudioFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateVoiceTtsInput,
	): Promise<{
		record: FeatureStateRow<VoiceTtsPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateVoiceTtsSchema.parse(rawInput);

		if (/<script/i.test(input.utteranceText) || hasUnsafeControlChars(input.utteranceText)) {
			throw new VoiceTtsError(
				400,
				'UNSAFE_UTTERANCE_TEXT',
				'Utterance text contains disallowed script tags or control characters.',
			);
		}

		const deterministicChunkCount = Math.max(1, Math.ceil(input.utteranceText.length / 48));

		const { result: synthesisOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			ttfaMs: number;
			chunkCount: number;
			effectiveCodec: 'opus' | 'pcm16';
		}>(
			async () => {
				if (this.synthesizeAudioFn) {
					const synthesized = await this.synthesizeAudioFn({
						locale: input.locale,
						voiceId: input.voiceId,
						codec: input.codec,
						utteranceText: input.utteranceText,
					});
					return {
						ttfaMs: synthesized.ttfaMs,
						chunkCount: synthesized.chunkCount,
						effectiveCodec: input.codec,
					};
				}
				return {
					ttfaMs: input.simulatedTtfaMs,
					chunkCount: deterministicChunkCount,
					effectiveCodec: input.codec,
				};
			},
			() => ({
				ttfaMs: Math.max(1, Date.now() - startedAt),
				chunkCount: deterministicChunkCount,
				effectiveCodec: 'pcm16',
			}),
		);

		const slaTargetMet = synthesisOutcome.ttfaMs < 220;
		const audioSessionFingerprintSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			locale: input.locale,
			voiceId: input.voiceId,
			effectiveCodec: synthesisOutcome.effectiveCodec,
			sampleRateHz: input.sampleRateHz,
			utteranceText: input.utteranceText,
			voiceCommandIntent: input.voiceCommandIntent,
			chunkCount: synthesisOutcome.chunkCount,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: VOICE_TTS_EVENT_TYPE,
			source: '/nrj8n/comms/voice-tts',
			subject: `${input.locale}:${input.voiceId}`,
			tenantId: principal.tenantId,
			data: {
				locale: input.locale,
				voiceId: input.voiceId,
				effectiveCodec: synthesisOutcome.effectiveCodec,
				sampleRateHz: input.sampleRateHz,
				voiceCommandIntent: input.voiceCommandIntent,
				chunkCount: synthesisOutcome.chunkCount,
				ttfaMs: synthesisOutcome.ttfaMs,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: VoiceTtsPayload = {
			locale: input.locale,
			voiceId: input.voiceId,
			requestedCodec: input.codec,
			effectiveCodec: synthesisOutcome.effectiveCodec,
			sampleRateHz: input.sampleRateHz,
			sileroVadThreshold: input.sileroVadThreshold,
			utteranceTextLength: input.utteranceText.length,
			voiceCommandIntent: input.voiceCommandIntent,
			sessionStatus: 'active',
			chunkCount: synthesisOutcome.chunkCount,
			ttfaMs: synthesisOutcome.ttfaMs,
			slaTargetMet,
			degradedFallbackUsed,
			audioSessionFingerprintSha256,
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
				featureId: 'R03-F29',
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
	): Promise<ReadonlyArray<FeatureStateRow<VoiceTtsPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<VoiceTtsPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateVoiceTtsInput,
	): Promise<{ record: FeatureStateRow<VoiceTtsPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateVoiceTtsSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const sileroVadThreshold = input.sileroVadThreshold ?? existing.payload.sileroVadThreshold;
		const voiceCommandIntent = input.voiceCommandIntent ?? existing.payload.voiceCommandIntent;
		const sessionStatus = input.sessionStatus ?? existing.payload.sessionStatus;

		const nextPayload: VoiceTtsPayload = {
			...existing.payload,
			sileroVadThreshold,
			voiceCommandIntent,
			sessionStatus,
			cloudEvent: buildCloudEventEnvelope({
				type: VOICE_TTS_EVENT_TYPE,
				source: '/nrj8n/comms/voice-tts',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					sileroVadThreshold,
					voiceCommandIntent,
					sessionStatus,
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
			featureId: 'R03-F29',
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
				featureId: 'R03-F29',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
