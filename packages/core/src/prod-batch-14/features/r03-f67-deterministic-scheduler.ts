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

export const DETERMINISTIC_SCHEDULER_EVENT_TYPE =
	'com.kestrel.r03.deterministic_cron_timezone_holiday_aware_scheduler.v1';

export class DeterministicSchedulerError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'DeterministicSchedulerError';
	}
}

export const CreateDeterministicSchedulerSchema = z.object({
	scheduleName: z.string().min(3).max(128),
	cronExpression: z.string().min(9).max(64),
	timezone: z.string().min(3).max(64),
	holidayCalendar: z.enum(['IN_RBI', 'US_NYSE', 'EU_TARGET2', 'NONE']).default('IN_RBI'),
	holidayDatesIso: z.array(z.string().regex(/^\d{4}-\d{2}-\d{2}$/)).default([]),
	businessDayOffset: z
		.enum(['none', 'last_business_day_of_month', 'next_business_day'])
		.default('none'),
	catchupPolicy: z
		.enum(['skip_missed', 'catchup_latest_one', 'catchup_all'])
		.default('catchup_latest_one'),
	simulationYears: z.number().int().min(1).max(20).default(10),
});

export const UpdateDeterministicSchedulerSchema = z.object({
	version: z.number().int().min(1),
	catchupPolicy: z.enum(['skip_missed', 'catchup_latest_one', 'catchup_all']).optional(),
	holidayDatesIso: z.array(z.string().regex(/^\d{4}-\d{2}-\d{2}$/)).optional(),
	scheduleStatus: z.enum(['active', 'paused', 'archived']),
});

export type CreateDeterministicSchedulerInput = z.infer<typeof CreateDeterministicSchedulerSchema>;
export type UpdateDeterministicSchedulerInput = z.infer<typeof UpdateDeterministicSchedulerSchema>;

export interface DeterministicSchedulerPayload {
	scheduleName: string;
	cronExpression: string;
	timezone: string;
	holidayCalendar: 'IN_RBI' | 'US_NYSE' | 'EU_TARGET2' | 'NONE';
	holidayDatesIso: string[];
	businessDayOffset: 'none' | 'last_business_day_of_month' | 'next_business_day';
	catchupPolicy: 'skip_missed' | 'catchup_latest_one' | 'catchup_all';
	simulationYears: number;
	dstDoubleFiresDetected: number;
	missedFiresDetected: number;
	leaderLockKeySha256: string;
	scheduleStatus: 'active' | 'paused' | 'archived';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function isValidIanaTimezone(tz: string): boolean {
	try {
		Intl.DateTimeFormat(undefined, { timeZone: tz });
		return true;
	} catch {
		return false;
	}
}

export class DeterministicSchedulerService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch14FeatureRepository<DeterministicSchedulerPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateDeterministicSchedulerInput,
	): Promise<{
		record: FeatureStateRow<DeterministicSchedulerPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateDeterministicSchedulerSchema.parse(rawInput);

		if (!isValidIanaTimezone(input.timezone)) {
			throw new DeterministicSchedulerError(
				400,
				'SCHEDULER_INVALID_TIMEZONE',
				`Timezone "${input.timezone}" is not a valid IANA timezone.`,
			);
		}

		const cronParts = input.cronExpression.trim().split(/\s+/);
		if (cronParts.length !== 5 && cronParts.length !== 6) {
			throw new DeterministicSchedulerError(
				400,
				'SCHEDULER_INVALID_CRON',
				'cronExpression must have 5 or 6 space-separated fields.',
			);
		}

		const leaderLockKeySha256 = sha256Canonical({
			tenantId: principal.tenantId,
			scheduleName: input.scheduleName,
			cronExpression: input.cronExpression,
			timezone: input.timezone,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: DETERMINISTIC_SCHEDULER_EVENT_TYPE,
			source: 'urn:nrj8n:batch14:r03-f67',
			subject: input.scheduleName,
			tenantId: principal.tenantId,
			data: {
				scheduleName: input.scheduleName,
				timezone: input.timezone,
				holidayCalendar: input.holidayCalendar,
				dstDoubleFiresDetected: 0,
				missedFiresDetected: 0,
				leaderLockKeySha256,
			},
		});

		const payload: DeterministicSchedulerPayload = {
			scheduleName: input.scheduleName,
			cronExpression: input.cronExpression,
			timezone: input.timezone,
			holidayCalendar: input.holidayCalendar,
			holidayDatesIso: [...new Set(input.holidayDatesIso)].sort(),
			businessDayOffset: input.businessDayOffset,
			catchupPolicy: input.catchupPolicy,
			simulationYears: input.simulationYears,
			dstDoubleFiresDetected: 0,
			missedFiresDetected: 0,
			leaderLockKeySha256,
			scheduleStatus: 'active',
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
			featureId: 'R03-F67',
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
	): Promise<readonly FeatureStateRow<DeterministicSchedulerPayload>[]> {
		return await this.repo.listByTenant(principal.tenantId, limit, offset);
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<FeatureStateRow<DeterministicSchedulerPayload> | null> {
		return await this.repo.findById(principal.tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateDeterministicSchedulerInput,
	): Promise<{
		record: FeatureStateRow<DeterministicSchedulerPayload> | null;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = UpdateDeterministicSchedulerSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(0, Date.now() - startedAt) };
		}

		const current = existing.payload;
		const nextHolidays = input.holidayDatesIso
			? [...new Set(input.holidayDatesIso)].sort()
			: current.holidayDatesIso;

		const cloudEvent = buildCloudEventEnvelope({
			type: DETERMINISTIC_SCHEDULER_EVENT_TYPE,
			source: 'urn:nrj8n:batch14:r03-f67',
			subject: current.scheduleName,
			tenantId: principal.tenantId,
			data: {
				scheduleName: current.scheduleName,
				scheduleStatus: input.scheduleStatus,
				holidayCount: nextHolidays.length,
			},
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current,
				catchupPolicy: input.catchupPolicy ?? current.catchupPolicy,
				holidayDatesIso: nextHolidays,
				scheduleStatus: input.scheduleStatus,
				cloudEvent,
			},
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F67',
				entityId: id,
				action: 'update',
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
				featureId: 'R03-F67',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}
