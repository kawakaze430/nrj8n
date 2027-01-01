import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch8FeatureRepository } from '../db/batch8-postgres-repository';

export const STANDALONE_WEB_EVENT_TYPE = 'com.kestrel.r03.standalone_web_application.v1';

const WEB_SHELL_CONTRACT = 'contracts.ui.webshell.npm.v1' as const;
const DEGRADED_BANNER_MESSAGE =
	'Sibling platform flags unavailable — running in standalone L1 mode';

const WebRouteSchema = z.enum([
	'/workflows',
	'/executions',
	'/credentials',
	'/ai-agents',
	'/admin/queues',
]);

const WebThemeSchema = z.enum(['light', 'dark', 'system']);

export class StandaloneWebError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'StandaloneWebError';
	}
}

export const CreateWebSessionSchema = z.object({
	userId: z.string().min(2).max(128),
	activeRoute: WebRouteSchema.default('/workflows'),
	theme: WebThemeSchema.default('system'),
	lcpMs: z.number().min(50).max(10000).default(780),
	clsScore: z.number().min(0).max(1).default(0.02),
	inpMs: z.number().min(1).max(2000).default(45),
	wcagCriticalViolations: z.number().int().min(0).max(100).default(0),
	commandPaletteEnabled: z.boolean().default(true),
});

export const UpdateWebSessionSchema = z.object({
	version: z.number().int().min(1),
	activeRoute: WebRouteSchema.optional(),
	theme: WebThemeSchema.optional(),
	commandPaletteEnabled: z.boolean().optional(),
});

export type CreateWebSessionInput = z.infer<typeof CreateWebSessionSchema>;
export type UpdateWebSessionInput = z.infer<typeof UpdateWebSessionSchema>;

export interface WebSessionPayload {
	userId: string;
	activeRoute: z.infer<typeof WebRouteSchema>;
	theme: z.infer<typeof WebThemeSchema>;
	lcpMs: number;
	clsScore: number;
	inpMs: number;
	wcagCriticalViolations: number;
	commandPaletteEnabled: boolean;
	coreWebVitalsSlaMet: boolean;
	standaloneMode: true;
	webShellContract: typeof WEB_SHELL_CONTRACT;
	flags: Record<string, boolean>;
	degradedFallbackUsed: boolean;
	degradedBanner: string | null;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type HydrateFlagsFn = (params: {
	tenantId: string;
	userId: string;
}) => Promise<{ flags: Record<string, boolean> }>;

export class StandaloneWebService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch8FeatureRepository<WebSessionPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly hydrateFlagsFn?: HydrateFlagsFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateWebSessionInput,
	): Promise<{
		record: FeatureStateRow<WebSessionPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateWebSessionSchema.parse(rawInput);

		if (input.wcagCriticalViolations > 0) {
			throw new StandaloneWebError(
				400,
				'WCAG_AA_VIOLATION',
				`Session rejected: ${input.wcagCriticalViolations} critical WCAG AA violation(s) detected.`,
			);
		}

		const coreWebVitalsSlaMet = input.lcpMs < 1200 && input.clsScore < 0.05 && input.inpMs < 100;

		const defaultFlags: Record<string, boolean> = {
			commandPalette: input.commandPaletteEnabled,
			standaloneL1Mode: true,
			siblingFlagsHydrated: false,
		};

		const { result: hydrated, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			flags: Record<string, boolean>;
		}>(
			async () => {
				if (this.hydrateFlagsFn) {
					return await this.hydrateFlagsFn({
						tenantId: principal.tenantId,
						userId: input.userId,
					});
				}
				return { flags: defaultFlags };
			},
			() => ({ flags: defaultFlags }),
		);

		const degradedBanner = degradedFallbackUsed ? DEGRADED_BANNER_MESSAGE : null;

		const cloudEvent = buildCloudEventEnvelope({
			type: STANDALONE_WEB_EVENT_TYPE,
			source: '/nrj8n/ui/standalone-web',
			subject: `${input.userId}:${input.activeRoute}`,
			tenantId: principal.tenantId,
			data: {
				userId: input.userId,
				activeRoute: input.activeRoute,
				theme: input.theme,
				coreWebVitalsSlaMet,
				standaloneMode: true,
				webShellContract: WEB_SHELL_CONTRACT,
				degradedFallbackUsed,
			},
		});

		const payload: WebSessionPayload = {
			userId: input.userId,
			activeRoute: input.activeRoute,
			theme: input.theme,
			lcpMs: input.lcpMs,
			clsScore: input.clsScore,
			inpMs: input.inpMs,
			wcagCriticalViolations: input.wcagCriticalViolations,
			commandPaletteEnabled: input.commandPaletteEnabled,
			coreWebVitalsSlaMet,
			standaloneMode: true,
			webShellContract: WEB_SHELL_CONTRACT,
			flags: hydrated.flags,
			degradedFallbackUsed,
			degradedBanner,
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
				featureId: 'R03-F38',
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
	): Promise<ReadonlyArray<FeatureStateRow<WebSessionPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<WebSessionPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateWebSessionInput,
	): Promise<{ record: FeatureStateRow<WebSessionPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateWebSessionSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const activeRoute = input.activeRoute ?? existing.payload.activeRoute;
		const theme = input.theme ?? existing.payload.theme;
		const commandPaletteEnabled =
			input.commandPaletteEnabled ?? existing.payload.commandPaletteEnabled;

		const nextPayload: WebSessionPayload = {
			...existing.payload,
			activeRoute,
			theme,
			commandPaletteEnabled,
			standaloneMode: true,
			webShellContract: WEB_SHELL_CONTRACT,
			cloudEvent: buildCloudEventEnvelope({
				type: STANDALONE_WEB_EVENT_TYPE,
				source: '/nrj8n/ui/standalone-web',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					activeRoute,
					theme,
					commandPaletteEnabled,
					standaloneMode: true,
					webShellContract: WEB_SHELL_CONTRACT,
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
			featureId: 'R03-F38',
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
				featureId: 'R03-F38',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
