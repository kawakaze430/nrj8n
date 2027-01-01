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
import type { PostgresBatch9FeatureRepository } from '../db/batch9-postgres-repository';

export const CODE_SANDBOX_EVENT_TYPE =
	'com.kestrel.r03.wasmtime_gvisor_isolated_multi_tenant_code_nodes.v1';

const ALLOWED_RUNTIMES = ['wasmtime', 'gvisor', 'daytona-microvm'] as const;
const DEPRECATED_RUNTIMES = new Set(['vm2', 'isolated-vm']);

export type SandboxRuntime = (typeof ALLOWED_RUNTIMES)[number];

function isAllowedRuntime(value: string): value is SandboxRuntime {
	return (ALLOWED_RUNTIMES as readonly string[]).includes(value);
}

export class CodeSandboxError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CodeSandboxError';
	}
}

export const CreateCodeSandboxSchema = z.object({
	nodeName: z.string().min(2).max(128),
	runtime: z.string().min(2).max(32),
	language: z.enum(['js', 'python', 'rust']),
	sourceCode: z.string().min(1).max(32768),
	memoryLimitMb: z.number().int().min(16).max(512).default(128),
	cpuQuotaMs: z.number().int().min(50).max(30000).default(2000),
	allowHostFs: z.boolean().default(false),
	allowHostNet: z.boolean().default(false),
	simulatedColdStartMs: z.number().min(1).max(2000).default(12),
});

export const UpdateCodeSandboxSchema = z.object({
	version: z.number().int().min(1),
	memoryLimitMb: z.number().int().min(16).max(512).optional(),
	cpuQuotaMs: z.number().int().min(50).max(30000).optional(),
	sandboxState: z.enum(['ready', 'terminated', 'quarantined']).optional(),
});

export type CreateCodeSandboxInput = z.infer<typeof CreateCodeSandboxSchema>;
export type UpdateCodeSandboxInput = z.infer<typeof UpdateCodeSandboxSchema>;

export interface CodeSandboxPayload {
	nodeName: string;
	runtime: SandboxRuntime;
	effectiveRuntime: SandboxRuntime;
	language: 'js' | 'python' | 'rust';
	memoryLimitMb: number;
	cpuQuotaMs: number;
	allowHostFs: boolean;
	allowHostNet: boolean;
	coldStartMs: number;
	slaTargetMet: boolean;
	sourceDigestSha256: string;
	sandboxState: 'ready' | 'terminated' | 'quarantined';
	readOnlyFallback: boolean;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type ExecuteSandboxFn = (params: {
	runtime: string;
	language: string;
}) => Promise<{ coldStartMs: number }>;

export class CodeSandboxService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch9FeatureRepository<CodeSandboxPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly executeSandboxFn?: ExecuteSandboxFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateCodeSandboxInput,
	): Promise<{
		record: FeatureStateRow<CodeSandboxPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateCodeSandboxSchema.parse(rawInput);

		const normalizedRuntime = input.runtime.trim().toLowerCase();
		if (DEPRECATED_RUNTIMES.has(normalizedRuntime) || !isAllowedRuntime(normalizedRuntime)) {
			throw new CodeSandboxError(
				400,
				'UNSAFE_OR_UNSUPPORTED_RUNTIME',
				`Runtime '${input.runtime}' is deprecated, unsafe, or unsupported. Allowed runtimes: ${ALLOWED_RUNTIMES.join(', ')}.`,
			);
		}

		if (input.allowHostFs || input.allowHostNet) {
			throw new CodeSandboxError(
				403,
				'HOST_ISOLATION_ESCAPE_DENIED',
				'Host filesystem and host network access are forbidden in multi-tenant code sandboxes.',
			);
		}

		const { result: execOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			effectiveRuntime: SandboxRuntime;
			coldStartMs: number;
			readOnlyFallback: boolean;
		}>(
			async () => {
				const coldStartMs = this.executeSandboxFn
					? (
							await this.executeSandboxFn({
								runtime: normalizedRuntime,
								language: input.language,
							})
						).coldStartMs
					: input.simulatedColdStartMs;
				return {
					effectiveRuntime: normalizedRuntime,
					coldStartMs,
					readOnlyFallback: false,
				};
			},
			() => ({
				effectiveRuntime: 'wasmtime',
				coldStartMs: input.simulatedColdStartMs,
				readOnlyFallback: true,
			}),
		);

		const slaLimitMs = execOutcome.effectiveRuntime === 'wasmtime' ? 25 : 400;
		const slaTargetMet = execOutcome.coldStartMs < slaLimitMs;

		const sourceDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			nodeName: input.nodeName,
			runtime: normalizedRuntime,
			language: input.language,
			sourceCode: input.sourceCode,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: CODE_SANDBOX_EVENT_TYPE,
			source: '/nrj8n/runtime/code-sandboxes',
			subject: input.nodeName,
			tenantId: principal.tenantId,
			data: {
				nodeName: input.nodeName,
				runtime: normalizedRuntime,
				effectiveRuntime: execOutcome.effectiveRuntime,
				language: input.language,
				coldStartMs: execOutcome.coldStartMs,
				slaTargetMet,
				sourceDigestSha256,
				readOnlyFallback: execOutcome.readOnlyFallback,
				degradedFallbackUsed,
			},
		});

		const payload: CodeSandboxPayload = {
			nodeName: input.nodeName,
			runtime: normalizedRuntime,
			effectiveRuntime: execOutcome.effectiveRuntime,
			language: input.language,
			memoryLimitMb: input.memoryLimitMb,
			cpuQuotaMs: input.cpuQuotaMs,
			allowHostFs: false,
			allowHostNet: false,
			coldStartMs: execOutcome.coldStartMs,
			slaTargetMet,
			sourceDigestSha256,
			sandboxState: 'ready',
			readOnlyFallback: execOutcome.readOnlyFallback,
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
				featureId: 'R03-F45',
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
	): Promise<ReadonlyArray<FeatureStateRow<CodeSandboxPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<CodeSandboxPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateCodeSandboxInput,
	): Promise<{ record: FeatureStateRow<CodeSandboxPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateCodeSandboxSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextMemoryLimitMb = input.memoryLimitMb ?? existing.payload.memoryLimitMb;
		const nextCpuQuotaMs = input.cpuQuotaMs ?? existing.payload.cpuQuotaMs;
		const nextSandboxState = input.sandboxState ?? existing.payload.sandboxState;

		const nextPayload: CodeSandboxPayload = {
			...existing.payload,
			memoryLimitMb: nextMemoryLimitMb,
			cpuQuotaMs: nextCpuQuotaMs,
			sandboxState: nextSandboxState,
			cloudEvent: buildCloudEventEnvelope({
				type: CODE_SANDBOX_EVENT_TYPE,
				source: '/nrj8n/runtime/code-sandboxes',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					nodeName: existing.payload.nodeName,
					memoryLimitMb: nextMemoryLimitMb,
					cpuQuotaMs: nextCpuQuotaMs,
					sandboxState: nextSandboxState,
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
			featureId: 'R03-F45',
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
				featureId: 'R03-F45',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
