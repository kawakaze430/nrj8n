import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	planCalendarFires,
	validateCalendarSchedule,
	type CalendarSnapshot,
	type CalendarSchedule,
	type FireSlot,
} from './r03-f67-calendar-engine';

export const DETERMINISTIC_SCHEDULER_EVENT_TYPE =
	'com.kestrel.r03.deterministic_cron_timezone_holiday_aware_scheduler.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,128}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Catchup = z.enum(['skip_missed', 'catchup_latest_one', 'catchup_all']);
const CalendarId = z.enum(['IN_RBI', 'US_NYSE', 'EU_TARGET2', 'NONE']);
export const CreateDeterministicSchedulerSchema = z
	.object({
		scheduleName: Ref,
		workflowId: Ref,
		cronExpression: z.string().min(9).max(128),
		timezone: z.string().min(1).max(64),
		holidayCalendar: CalendarId.default('NONE'),
		businessDayOffset: z
			.enum(['none', 'last_business_day_of_month', 'next_business_day'])
			.default('none'),
		catchupPolicy: Catchup.default('catchup_latest_one'),
		startAtMs: z.number().int().positive().max(Number.MAX_SAFE_INTEGER).optional(),
	})
	.strict();
export const UpdateDeterministicSchedulerSchema = z
	.object({
		version: z.number().int().positive(),
		scheduleStatus: z.enum(['active', 'paused', 'archived']),
		catchupPolicy: Catchup.optional(),
	})
	.strict();
export type CreateDeterministicSchedulerInput = z.input<typeof CreateDeterministicSchedulerSchema>;
export type UpdateDeterministicSchedulerInput = z.infer<typeof UpdateDeterministicSchedulerSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'configure' | 'read' | 'tick' | 'dispatch';
type SchedulePayload = CalendarSchedule & { scheduleName: string; workflowId: string };
export type DeterministicSchedulerPayload = SchedulePayload;
export type SchedulerAuthority = {
	authorize(p: Principal, workflowId: string, action: Action): Promise<boolean>;
	/** Resolve a trusted versioned bank/market calendar. NONE still declares
	 * weekend rules and a coverage interval; client holiday arrays are forbidden. */
	readCalendar(
		p: Principal,
		calendarId: string,
		timezone: string,
	): Promise<CalendarSnapshot | null>;
	/** Native workflow runner must deduplicate this stable fire ID durably. */
	startWorkflow(request: {
		tenantId: string;
		workflowId: string;
		scheduleId: string;
		fireId: string;
		localKey: string;
		scheduledAtMs: number;
	}): Promise<unknown>;
};
type State = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	workflow_id: string;
	config_json: SchedulePayload;
	version: number;
	status: 'active' | 'paused' | 'archived';
	cursor_ms: string | number;
};
type Fire = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	schedule_id: string;
	workflow_id: string;
	local_key: string;
	scheduled_ms: string | number;
	receipt_id: string | null;
};
const Receipt = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		scheduleId: Hex,
		fireId: Hex,
		localKey: z.string(),
		scheduledAtMs: z.number().int(),
		receiptId: Ref,
		started: z.literal(true),
	})
	.strict();
export class DeterministicSchedulerError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'DeterministicSchedulerError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new DeterministicSchedulerError(status, code, message);
const hash = (x: unknown) => createHash('sha256').update(canonicalNrj8nJson(x)).digest('hex');
const schedules = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_deterministic_scheduler_f67');
const fires = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_schedule_fires_f67');
function scope(p: Principal) {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
}
async function authorize(a: SchedulerAuthority, p: Principal, workflowId: string, action: Action) {
	scope(p);
	if (!(await a.authorize(p, workflowId, action)))
		throw fail('SCHEDULER_FORBIDDEN', 'Scheduler access denied.', 403);
}
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	return (
		(
			await db.query<State>(
				`SELECT * FROM ${schedules(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
}
async function time(db: SqlQueryExecutor) {
	const r = await db.query<{ ms: string | number }>(
		'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms',
	);
	const t = Number(r.rows[0]?.ms);
	if (!Number.isSafeInteger(t)) throw new Error('Database clock unavailable.');
	return t;
}
function dto(row: State) {
	return {
		id: row.id,
		workflowId: row.workflow_id,
		scheduleName: row.config_json.scheduleName,
		config: row.config_json,
		version: row.version,
		status: row.status,
		cursorMs: Number(row.cursor_ms),
	};
}
function fireId(row: State, slot: FireSlot) {
	return hash(['f67-fire-v1', row.tenant_id, row.id, slot.localKey]);
}
async function persistFire(db: SqlQueryExecutor, p: Principal, row: State, slot: FireSlot) {
	const id = fireId(row, slot);
	const inserted = await db.query(
		`INSERT INTO ${fires(db)} (id,tenant_id,schedule_id,workflow_id,local_key,scheduled_ms)
		VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO NOTHING RETURNING id`,
		[id, p.tenantId, row.id, row.workflow_id, slot.localKey, slot.scheduledAtMs],
	);
	if (inserted.rowCount !== 1)
		throw fail(
			'SCHEDULER_DUPLICATE_SLOT',
			'Logical local fire already reserved; cursor invariant violated.',
		);
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: id,
		topic: 'nrj8n.schedule.fire',
		payload: { id, scheduleId: row.id },
	});
	return { id, ...slot };
}
export class DeterministicSchedulerService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: SchedulerAuthority,
	) {}
	async create(p: Principal, key: string, raw: CreateDeterministicSchedulerInput) {
		const input = CreateDeterministicSchedulerSchema.parse(raw);
		await authorize(this.authority, p, input.workflowId, 'configure');
		const calendar = await this.authority.readCalendar(p, input.holidayCalendar, input.timezone);
		if (!calendar || calendar.calendarId !== input.holidayCalendar)
			throw fail('SCHEDULER_CALENDAR_UNAVAILABLE', 'Verified calendar unavailable.', 503);
		const config: SchedulePayload = {
			scheduleName: input.scheduleName,
			workflowId: input.workflowId,
			cronExpression: input.cronExpression,
			timezone: input.timezone,
			businessDayOffset: input.businessDayOffset,
			catchupPolicy: input.catchupPolicy,
			calendar,
		};
		validateCalendarSchedule(config);
		const id = hash(['f67-schedule', p.tenantId, input.workflowId, input.scheduleName]);
		const request = {
			...input,
			startAtMs: input.startAtMs ?? null,
			calendarRevision: calendar.revision,
			calendarDigest: hash(calendar),
		};
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f67.create',
				idempotencyKey: key,
				request,
			},
			async (db) => {
				const now = await time(db),
					start = input.startAtMs ?? now;
				if (start < now - 31 * 86400000 || start > now + 86400000)
					throw fail(
						'SCHEDULER_START_BOUNDS',
						'Start time outside permitted backfill bounds.',
						400,
					);
				const res = await db.query(
					`INSERT INTO ${schedules(db)}(id,tenant_id,workflow_id,config_json,status,cursor_ms) VALUES($1,$2,$3,$4::jsonb,'active',$5) ON CONFLICT(id) DO NOTHING RETURNING id`,
					[id, p.tenantId, input.workflowId, JSON.stringify(config), start],
				);
				if (res.rowCount !== 1) throw fail('SCHEDULER_NAME_CONFLICT', 'Schedule already exists.');
				return { id };
			},
		);
		return dto(await this.required(p, id, 'read'));
	}
	async getById(p: Principal, id: string) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) return null;
		await authorize(this.authority, p, row.workflow_id, 'read');
		return dto(row);
	}
	async update(p: Principal, id: string, key: string, raw: UpdateDeterministicSchedulerInput) {
		const input = UpdateDeterministicSchedulerSchema.parse(raw),
			visible = await this.required(p, id, 'configure');
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f67.update',
				idempotencyKey: key,
				request: { id, ...input, catchupPolicy: input.catchupPolicy ?? null },
			},
			async (db) => {
				const current = await read(db, p, id, true);
				if (!current || current.version !== input.version || current.status === 'archived')
					throw fail('SCHEDULER_VERSION_CONFLICT', 'Schedule version changed.');
				const config = {
					...current.config_json,
					catchupPolicy: input.catchupPolicy ?? current.config_json.catchupPolicy,
				};
				await db.query(
					`UPDATE ${schedules(db)} SET config_json=$3::jsonb,status=$4,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, JSON.stringify(config), input.scheduleStatus],
				);
				return { id };
			},
		);
		await authorize(this.authority, p, visible.workflow_id, 'read');
		return dto(await this.required(p, id, 'read'));
	}
	/** Distributed row lock elects exactly one transaction to advance the UTC
	 * cursor; every logical wall-minute intent and the outbox commit together. */
	async tick(p: Principal, id: string, key: string) {
		await this.required(p, id, 'tick');
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f67.tick',
				idempotencyKey: key,
				request: { id },
			},
			async (db) => {
				const row = await read(db, p, id, true);
				if (!row) throw fail('SCHEDULER_NOT_FOUND', 'Schedule missing.', 404);
				if (row.status !== 'active') return { fires: [], cursorMs: Number(row.cursor_ms) };
				const now = await time(db),
					after = Number(row.cursor_ms);
				if (now <= after) return { fires: [], cursorMs: after };
				const plan = planCalendarFires(row.config_json, after, now, 200);
				const reserved: Array<{ id: string; localKey: string; scheduledAtMs: number }> = [];
				for (const slot of plan.fires) reserved.push(await persistFire(db, p, row, slot));
				await db.query(`UPDATE ${schedules(db)} SET cursor_ms=$3 WHERE tenant_id=$1 AND id=$2`, [
					p.tenantId,
					id,
					plan.cursor,
				]);
				return { fires: reserved, cursorMs: plan.cursor };
			},
		);
	}
	async dispatch(p: Principal) {
		scope(p);
		const outbox = new PostgresNrj8nOutbox(this.db);
		const [event] = await outbox.claim(p.tenantId, 1, 30, 'nrj8n.schedule.fire');
		if (!event) return null;
		try {
			const parsed = z.object({ id: Hex, scheduleId: Hex }).strict().parse(event.payload);
			const row = (
				await this.db.query<Fire>(
					`SELECT * FROM ${fires(this.db)} WHERE tenant_id=$1 AND id=$2 AND schedule_id=$3`,
					[p.tenantId, parsed.id, parsed.scheduleId],
				)
			).rows[0];
			if (!row) throw fail('SCHEDULER_FIRE_MISSING', 'Fire reservation missing.');
			await authorize(this.authority, p, row.workflow_id, 'dispatch');
			const request = {
				tenantId: p.tenantId,
				workflowId: row.workflow_id,
				scheduleId: row.schedule_id,
				fireId: row.id,
				localKey: row.local_key,
				scheduledAtMs: Number(row.scheduled_ms),
			};
			if (!row.receipt_id) {
				const receipt = Receipt.parse(await this.authority.startWorkflow(request));
				if (Object.entries(request).some(([k, v]) => receipt[k as keyof typeof request] !== v))
					throw fail('SCHEDULER_RECEIPT_MISMATCH', 'Workflow start receipt does not match fire.');
				await this.coordinator.execute(
					{
						tenantId: p.tenantId,
						actorId: p.actorId,
						operation: 'f67.dispatch',
						idempotencyKey: row.id,
						request: { ...request, receiptId: receipt.receiptId },
					},
					async (db) => {
						const result = await db.query(
							`UPDATE ${fires(db)} SET receipt_id=$3 WHERE tenant_id=$1 AND id=$2 AND receipt_id IS NULL RETURNING id`,
							[p.tenantId, row.id, receipt.receiptId],
						);
						if (result.rowCount !== 1) {
							const saved = (
								await db.query<Fire>(`SELECT * FROM ${fires(db)} WHERE tenant_id=$1 AND id=$2`, [
									p.tenantId,
									row.id,
								])
							).rows[0];
							if (saved?.receipt_id !== receipt.receiptId)
								throw fail('SCHEDULER_RECEIPT_CONFLICT', 'Fire receipt changed.');
						}
						return { id: row.id };
					},
				);
			}
			if (!(await outbox.complete(p.tenantId, event.id, event.leaseId)))
				throw fail('SCHEDULER_LEASE_LOST', 'Worker lease expired.');
			return request;
		} catch (error) {
			await outbox.retry(p.tenantId, event.id, event.leaseId, 5);
			throw error;
		}
	}
	private async required(p: Principal, id: string, action: Action) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) throw fail('SCHEDULER_NOT_FOUND', 'Schedule missing.', 404);
		await authorize(this.authority, p, row.workflow_id, action);
		return row;
	}
}
