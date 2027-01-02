import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-14/features/r03-f67-deterministic-scheduler';

import {
	parseCalendarCron,
	planCalendarFires,
} from '../../../prod-batch-14/features/r03-f67-calendar-engine';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F67 (deterministic-scheduler) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000016700-CreateNrj8nR03F67Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_deterministic_scheduler_f67');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-14/features/r03-f67-deterministic-scheduler.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F67 real calendar engine', () => {
	const base = {
		cronExpression: '30 1 * * *',
		timezone: 'America/New_York',
		businessDayOffset: 'none' as const,
		catchupPolicy: 'catchup_all' as const,
		calendar: {
			calendarId: 'NONE',
			revision: 'fixture',
			fromDate: '2000-01-01',
			throughDate: '2099-12-31',
			holidays: [],
			weekendDays: [0, 6],
		},
	};
	const ms = (d: string) => Date.parse(d);
	it('fires once on a DST fold and skips a nonexistent local minute', () => {
		const fold = planCalendarFires(base, ms('2025-11-02T00:00:00Z'), ms('2025-11-03T00:00:00Z'));
		expect(fold.fires).toEqual([
			{ localKey: '2025-11-02T01:30', scheduledAtMs: ms('2025-11-02T05:30:00Z') },
		]);
		const gap = planCalendarFires(
			{ ...base, cronExpression: '30 2 * * *' },
			ms('2025-03-09T00:00:00Z'),
			ms('2025-03-10T00:00:00Z'),
		);
		expect(gap.fires).toEqual([]);
	});
	it('supports strict cron, a last business day and shifted holidays', () => {
		expect(() => parseCalendarCron('60 * * * *')).toThrow();
		expect(() => parseCalendarCron('0- * * * *')).toThrow();
		expect(() => parseCalendarCron('0 0 * * * *')).toThrow();
		const schedule = {
			...base,
			timezone: 'Asia/Kolkata',
			cronExpression: '0 17 * * *',
			businessDayOffset: 'last_business_day_of_month' as const,
			calendar: { ...base.calendar, holidays: ['2025-01-31'] },
		};
		expect(
			planCalendarFires(schedule, ms('2025-01-01T00:00:00Z'), ms('2025-02-01T00:00:00Z')).fires,
		).toEqual([{ localKey: '2025-01-30T17:00', scheduledAtMs: ms('2025-01-30T11:30:00Z') }]);
		const shift = {
			...schedule,
			businessDayOffset: 'next_business_day' as const,
			cronExpression: '0 17 31 1 *',
		};
		expect(
			planCalendarFires(shift, ms('2025-01-30T00:00:00Z'), ms('2025-02-05T00:00:00Z')).fires[0]
				.localKey,
		).toBe('2025-02-03T17:00');
		expect(() =>
			planCalendarFires(
				{
					...schedule,
					calendar: { ...schedule.calendar, throughDate: '2025-01-29', holidays: [] },
				},
				ms('2025-01-01T00:00:00Z'),
				ms('2025-01-31T00:00:00Z'),
			),
		).toThrow();
	});
	it('distinguishes catchup modes and retains a durable cursor when capped', () => {
		const start = ms('2025-01-01T00:00:00Z'),
			end = ms('2025-01-01T01:00:00Z'),
			schedule = { ...base, timezone: 'UTC', cronExpression: '* * * * *' };
		const all = planCalendarFires(schedule, start, end, 10);
		expect(all.fires).toHaveLength(10);
		expect(all.cursor).toBe(start + 600000);
		expect(planCalendarFires(schedule, all.cursor, end).fires).toHaveLength(50);
		expect(
			planCalendarFires({ ...schedule, catchupPolicy: 'catchup_latest_one' }, start, end).fires,
		).toEqual([{ localKey: '2025-01-01T01:00', scheduledAtMs: end }]);
		expect(
			planCalendarFires({ ...schedule, catchupPolicy: 'skip_missed' }, start, end).fires,
		).toEqual([{ localKey: '2025-01-01T01:00', scheduledAtMs: end }]);
	});
	it('audits ten years of daily local minutes without duplicate folds or unexpected gaps', () => {
		for (const [timezone, hour, expectedGap] of [
			['America/New_York', 1, 0],
			['America/New_York', 2, 10],
			['Europe/Berlin', 2, 10],
			['Asia/Kolkata', 2, 0],
		] as const) {
			const schedule = { ...base, timezone, cronExpression: '30 ' + hour + ' * * *' };
			const start = ms('2020-01-01T00:00:00Z'),
				end = ms('2030-01-01T00:00:00Z');
			let cursor = start;
			const slots = [];
			while (cursor < end) {
				const next = planCalendarFires(schedule, cursor, end);
				slots.push(...next.fires);
				expect(next.cursor).toBeGreaterThan(cursor);
				cursor = next.cursor;
			}
			expect(slots).toHaveLength(3653 - expectedGap);
			expect(new Set(slots.map((f) => f.localKey)).size).toBe(slots.length);
		}
	}, 30000);
});
