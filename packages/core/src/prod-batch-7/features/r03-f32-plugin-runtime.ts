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
import type { PostgresBatch7FeatureRepository } from '../db/batch7-postgres-repository';

export const PLUGIN_RUNTIME_EVENT_TYPE =
	'com.kestrel.r03.sandboxed_plugin_marketplace_hook_runtime.v1';

const ALLOWED_SANDBOX_CAPABILITIES: ReadonlySet<string> = new Set([
	'workflow:read',
	'workflow:emit-event',
	'kv:tenant-scoped',
	'http:allowlisted',
	'ui:panel-slot',
]);

export class PluginRuntimeError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'PluginRuntimeError';
	}
}

export const CreatePluginExtensionSchema = z.object({
	pluginId: z
		.string()
		.min(3)
		.max(128)
		.regex(/^[a-z0-9._-]+$/i),
	pluginVersion: z.string().regex(/^\d+\.\d+\.\d+$/),
	hookPoint: z.enum(['before-execute', 'after-execute', 'on-webhook', 'ui-toolbar']),
	capabilities: z.array(z.string().min(2).max(64)).min(1).max(16),
	wasmBundleSha256: z.string().regex(/^[a-f0-9]{64}$/, 'Expected 64-char SHA-256 wasm digest'),
	publisherSignatureHmac: z.string().min(32).max(128).optional(),
	memoryLimitMb: z.number().int().min(8).max(256).default(64),
	simulatedColdStartMs: z.number().min(0).max(1000).default(9),
});

export const UpdatePluginExtensionSchema = z.object({
	version: z.number().int().min(1),
	enabled: z.boolean().optional(),
	capabilities: z.array(z.string().min(2).max(64)).min(1).max(16).optional(),
});

export type CreatePluginExtensionInput = z.infer<typeof CreatePluginExtensionSchema>;
export type UpdatePluginExtensionInput = z.infer<typeof UpdatePluginExtensionSchema>;

export interface PluginExtensionPayload {
	pluginId: string;
	pluginVersion: string;
	hookPoint: 'before-execute' | 'after-execute' | 'on-webhook' | 'ui-toolbar';
	capabilities: readonly string[];
	wasmBundleSha256: string;
	manifestDigestSha256: string;
	verifiedSignature: boolean;
	enabled: boolean;
	memoryLimitMb: number;
	coldStartMs: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type ColdStartSandboxFn = (params: {
	pluginId: string;
	wasmBundleSha256: string;
}) => Promise<{ coldStartMs: number }>;

export function assertAllowedCapabilities(capabilities: readonly string[]): void {
	for (const cap of capabilities) {
		if (!ALLOWED_SANDBOX_CAPABILITIES.has(cap)) {
			throw new PluginRuntimeError(
				403,
				'FORBIDDEN_PLUGIN_CAPABILITY',
				`Capability '${cap}' is denied by sandbox manifest policy.`,
			);
		}
	}
}

export function computePluginSignature(
	pluginId: string,
	pluginVersion: string,
	wasmBundleSha256: string,
	signingSecret: string,
): string {
	return createHmac('sha256', signingSecret)
		.update(`${pluginId}@${pluginVersion}:${wasmBundleSha256}`, 'utf8')
		.digest('hex');
}

export function verifyPluginSignature(
	pluginId: string,
	pluginVersion: string,
	wasmBundleSha256: string,
	providedSignature: string,
	signingSecret: string,
): boolean {
	const expected = computePluginSignature(pluginId, pluginVersion, wasmBundleSha256, signingSecret);
	const a = Buffer.from(expected, 'utf8');
	const b = Buffer.from(providedSignature, 'utf8');
	if (a.length !== b.length) {
		return false;
	}
	return timingSafeEqual(a, b);
}

export class PluginRuntimeService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch7FeatureRepository<PluginExtensionPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly coldStartSandboxFn?: ColdStartSandboxFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreatePluginExtensionInput,
	): Promise<{
		record: FeatureStateRow<PluginExtensionPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreatePluginExtensionSchema.parse(rawInput);
		assertAllowedCapabilities(input.capabilities);

		let verifiedSignature = true;
		if (input.publisherSignatureHmac !== undefined) {
			verifiedSignature = verifyPluginSignature(
				input.pluginId,
				input.pluginVersion,
				input.wasmBundleSha256,
				input.publisherSignatureHmac,
				this.signingSecret,
			);
			if (!verifiedSignature) {
				throw new PluginRuntimeError(
					403,
					'INVALID_PLUGIN_SIGNATURE',
					'Plugin publisher HMAC-SHA256 signature verification failed.',
				);
			}
		}

		const { result: sandboxOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			coldStartMs: number;
			enabled: boolean;
		}>(
			async () => {
				if (this.coldStartSandboxFn) {
					const res = await this.coldStartSandboxFn({
						pluginId: input.pluginId,
						wasmBundleSha256: input.wasmBundleSha256,
					});
					return { coldStartMs: res.coldStartMs, enabled: true };
				}
				return { coldStartMs: input.simulatedColdStartMs, enabled: true };
			},
			() => ({
				coldStartMs: 0,
				enabled: false,
			}),
		);

		const manifestDigestSha256 = sha256Canonical({
			pluginId: input.pluginId,
			pluginVersion: input.pluginVersion,
			hookPoint: input.hookPoint,
			capabilities: [...input.capabilities].sort(),
			wasmBundleSha256: input.wasmBundleSha256,
		});

		const slaTargetMet = sandboxOutcome.coldStartMs < 20;
		const cloudEvent = buildCloudEventEnvelope({
			type: PLUGIN_RUNTIME_EVENT_TYPE,
			source: '/nrj8n/plugins/runtime',
			subject: `${input.pluginId}@${input.pluginVersion}`,
			tenantId: principal.tenantId,
			data: {
				pluginId: input.pluginId,
				hookPoint: input.hookPoint,
				coldStartMs: sandboxOutcome.coldStartMs,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: PluginExtensionPayload = {
			pluginId: input.pluginId,
			pluginVersion: input.pluginVersion,
			hookPoint: input.hookPoint,
			capabilities: input.capabilities,
			wasmBundleSha256: input.wasmBundleSha256,
			manifestDigestSha256,
			verifiedSignature,
			enabled: sandboxOutcome.enabled,
			memoryLimitMb: input.memoryLimitMb,
			coldStartMs: sandboxOutcome.coldStartMs,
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
				featureId: 'R03-F32',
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
	): Promise<ReadonlyArray<FeatureStateRow<PluginExtensionPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<PluginExtensionPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdatePluginExtensionInput,
	): Promise<{ record: FeatureStateRow<PluginExtensionPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdatePluginExtensionSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextCaps = input.capabilities ?? existing.payload.capabilities;
		assertAllowedCapabilities(nextCaps);

		const nextPayload: PluginExtensionPayload = {
			...existing.payload,
			enabled: input.enabled ?? existing.payload.enabled,
			capabilities: nextCaps,
			cloudEvent: buildCloudEventEnvelope({
				type: PLUGIN_RUNTIME_EVENT_TYPE,
				source: '/nrj8n/plugins/runtime',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					enabled: input.enabled ?? existing.payload.enabled,
					capabilityCount: nextCaps.length,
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
			featureId: 'R03-F32',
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
				featureId: 'R03-F32',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
