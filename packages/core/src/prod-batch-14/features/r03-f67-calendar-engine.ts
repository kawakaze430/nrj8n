export type CatchupPolicy = 'skip_missed' | 'catchup_latest_one' | 'catchup_all';
export type BusinessOffset = 'none' | 'last_business_day_of_month' | 'next_business_day';
export type CalendarSnapshot = {
	calendarId: string;
	revision: string;
	fromDate: string;
	throughDate: string;
	holidays: string[];
	weekendDays: number[];
};
export type CalendarSchedule = {
	cronExpression: string;
	timezone: string;
	businessDayOffset: BusinessOffset;
	catchupPolicy: CatchupPolicy;
	calendar: CalendarSnapshot;
};
export type FireSlot = { localKey: string; scheduledAtMs: number };
const DAY = 86400000,
	MINUTE = 60000;
type Field = { values: number[]; wildcard: boolean };
type Wall = { year: number; month: number; day: number; hour: number; minute: number };
function field(raw: string, min: number, max: number, weekday = false): Field {
	if (!/^[0-9*,/-]+$/.test(raw) || raw.length > 64) throw new TypeError('Invalid cron field.');
	const out = new Set<number>();
	for (const token of raw.split(',')) {
		if (!/^(?:\*|\d+(?:-\d+)?)(?:\/\d+)?$/.test(token)) throw new TypeError('Invalid cron token.');
		const [base, stepString, ...rest] = token.split('/');
		const step = stepString === undefined ? 1 : Number(stepString);
		if (
			rest.length ||
			!Number.isInteger(step) ||
			step < 1 ||
			step > max - min + 1 ||
			stepString === ''
		)
			throw new TypeError('Invalid cron step.');
		const range = base === '*' ? [min, max] : base.split('-').map(Number);
		if (range.length === 1 && stepString !== undefined) range.push(max);
		const [lo, hi = lo] = range;
		if (
			range.length > 2 ||
			!Number.isInteger(lo) ||
			!Number.isInteger(hi) ||
			lo < min ||
			hi > max ||
			lo > hi ||
			base === ''
		)
			throw new TypeError('Invalid cron bounds.');
		for (let i = lo; i <= hi; i += step) out.add(weekday && i === 7 ? 0 : i);
	}
	return { values: [...out].sort((a, b) => a - b), wildcard: raw.startsWith('*') };
}
export function parseCalendarCron(expression: string) {
	const p = expression.trim().split(/\s+/);
	if (p.length !== 5) throw new TypeError('Exactly five numeric cron fields are required.');
	return {
		minute: field(p[0], 0, 59),
		hour: field(p[1], 0, 23),
		dom: field(p[2], 1, 31),
		month: field(p[3], 1, 12),
		dow: field(p[4], 0, 7, true),
	};
}
function parseDate(value: string) {
	if (!/^20\d\d-\d\d-\d\d$/.test(value))
		throw new TypeError('Invalid calendar date; supported years 2000–2099.');
	const ms = Date.parse(value + 'T00:00:00.000Z');
	if (!Number.isFinite(ms) || iso(ms) !== value) throw new TypeError('Invalid calendar date.');
	return ms;
}
function iso(ms: number) {
	return new Date(ms).toISOString().slice(0, 10);
}
function formatter(zone: string) {
	if (!/^[A-Za-z0-9_+/-]{1,64}$/.test(zone)) throw new TypeError('Invalid IANA timezone.');
	return new Intl.DateTimeFormat('en-CA', {
		timeZone: zone,
		year: 'numeric',
		month: '2-digit',
		day: '2-digit',
		hour: '2-digit',
		minute: '2-digit',
		hourCycle: 'h23',
	});
}
function wall(fmt: Intl.DateTimeFormat, ms: number): Wall {
	const parts = Object.fromEntries(fmt.formatToParts(new Date(ms)).map((p) => [p.type, p.value]));
	return {
		year: Number(parts.year),
		month: Number(parts.month),
		day: Number(parts.day),
		hour: Number(parts.hour),
		minute: Number(parts.minute),
	};
}
function asUTC(w: Wall) {
	return Date.UTC(w.year, w.month - 1, w.day, w.hour, w.minute);
}
function wallDay(fmt: Intl.DateTimeFormat, ms: number) {
	const w = wall(fmt, ms);
	return Date.UTC(w.year, w.month - 1, w.day);
}
function offsets(fmt: Intl.DateTimeFormat, day: number) {
	const result = new Set<number>();
	for (let h = -36; h <= 60; h += 6) {
		const instant = day + h * 3600000;
		result.add(asUTC(wall(fmt, instant)) - instant);
	}
	return [...result];
}
function resolveWall(fmt: Intl.DateTimeFormat, naive: number, offsetsForDay: number[]) {
	const choices = offsetsForDay
		.map((offset) => naive - offset)
		.filter((ms) => asUTC(wall(fmt, ms)) === naive)
		.sort((a, b) => a - b);
	// A folded local minute is a single logical fire at the earliest instant;
	// nonexistent local minutes are intentionally skipped (never silently shifted).
	return choices[0] ?? null;
}
export function validateCalendar(c: CalendarSnapshot) {
	const from = parseDate(c.fromDate),
		through = parseDate(c.throughDate);
	if (
		from > through ||
		!c.calendarId ||
		!c.revision ||
		c.holidays.length > 10000 ||
		c.weekendDays.length > 7 ||
		new Set(c.weekendDays).size !== c.weekendDays.length
	)
		throw new TypeError('Invalid calendar coverage.');
	for (const d of c.weekendDays)
		if (!Number.isInteger(d) || d < 0 || d > 6) throw new TypeError('Invalid weekend day.');
	for (const h of c.holidays) {
		const ms = parseDate(h);
		if (ms < from || ms > through) throw new TypeError('Holiday outside coverage.');
	}
	if (new Set(c.holidays).size !== c.holidays.length) throw new TypeError('Duplicate holiday.');
	return { from, through, holidays: new Set(c.holidays), weekend: new Set(c.weekendDays) };
}
type CheckedCalendar = ReturnType<typeof validateCalendar>;
function ensureCovered(c: CheckedCalendar, ms: number) {
	if (ms < c.from || ms > c.through) throw new RangeError('Holiday calendar coverage unavailable.');
}
function business(c: CheckedCalendar, day: number) {
	ensureCovered(c, day);
	return !c.weekend.has(new Date(day).getUTCDay()) && !c.holidays.has(iso(day));
}
function lastBusiness(c: CheckedCalendar, day: number) {
	const d = new Date(day),
		last = Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0);
	for (let x = last; x >= Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1); x -= DAY) {
		if (business(c, x)) return x;
	}
	return null;
}
type Cron = ReturnType<typeof parseCalendarCron>;
function cronDay(cron: Cron, day: number) {
	const d = new Date(day);
	if (!cron.month.values.includes(d.getUTCMonth() + 1)) return false;
	const dom = cron.dom.values.includes(d.getUTCDate()),
		dow = cron.dow.values.includes(d.getUTCDay());
	return cron.dom.wildcard || cron.dow.wildcard ? dom && dow : dom || dow;
}
function eligibleDay(cron: Cron, c: CheckedCalendar, offset: BusinessOffset, day: number) {
	if (offset === 'last_business_day_of_month') {
		if (!cron.month.values.includes(new Date(day).getUTCMonth() + 1)) return false;
		return lastBusiness(c, day) === day;
	}
	if (offset === 'none') return cronDay(cron, day) && !c.holidays.has(iso(day));
	// A nominal cron day moves to the next business day. Multiple shifted
	// nominal days coalesce into one logical local minute.
	if (!business(c, day)) return false;
	if (cronDay(cron, day)) return true;
	for (let d = day - DAY; ; d -= DAY) {
		ensureCovered(c, d);
		if (business(c, d)) return false;
		if (cronDay(cron, d)) return true;
	}
}
function minuteKey(day: number, h: number, m: number) {
	return iso(day) + 'T' + String(h).padStart(2, '0') + ':' + String(m).padStart(2, '0');
}
export function validateCalendarSchedule(s: CalendarSchedule) {
	const cron = parseCalendarCron(s.cronExpression);
	formatter(s.timezone);
	validateCalendar(s.calendar);
	if (
		!['none', 'last_business_day_of_month', 'next_business_day'].includes(s.businessDayOffset) ||
		!['skip_missed', 'catchup_latest_one', 'catchup_all'].includes(s.catchupPolicy)
	)
		throw new TypeError('Invalid scheduling policy.');
	if (
		s.businessDayOffset === 'last_business_day_of_month' &&
		(!cron.dom.wildcard ||
			!cron.dow.wildcard ||
			cron.dom.values.length !== 31 ||
			cron.dow.values.length !== 7)
	)
		throw new TypeError('Last-business-day cron must use wildcard day fields.');
}
export function planCalendarFires(
	s: CalendarSchedule,
	afterMs: number,
	throughMs: number,
	limit = 200,
) {
	if (
		!Number.isSafeInteger(afterMs) ||
		!Number.isSafeInteger(throughMs) ||
		afterMs > throughMs ||
		throughMs - afterMs > 3661 * DAY ||
		!Number.isSafeInteger(limit) ||
		limit < 1 ||
		limit > 1000
	)
		throw new RangeError('Invalid schedule planning window.');
	validateCalendarSchedule(s);
	const cron = parseCalendarCron(s.cronExpression),
		fmt = formatter(s.timezone),
		c = validateCalendar(s.calendar);
	const begin =
		s.catchupPolicy === 'skip_missed'
			? Math.max(afterMs, Math.floor(throughMs / MINUTE) * MINUTE - 1)
			: afterMs;
	const first = wallDay(fmt, begin),
		last = wallDay(fmt, throughMs);
	ensureCovered(c, first);
	ensureCovered(c, last);
	const reverse = s.catchupPolicy === 'catchup_latest_one';
	const fires: FireSlot[] = [];
	let cursor = throughMs;
	// Bounds are per audit tick. Catchup-all advances at most 31 calendar
	// days per transaction or to the last admitted slot when capped.
	const scanEnd =
		s.catchupPolicy === 'catchup_all' ? Math.min(throughMs, begin + 31 * DAY) : throughMs;
	const endDay = wallDay(fmt, scanEnd);
	for (
		let d = reverse ? endDay : first;
		reverse ? d >= first : d <= endDay;
		d += reverse ? -DAY : DAY
	) {
		if (!eligibleDay(cron, c, s.businessDayOffset, d)) continue;
		const tzOffsets = offsets(fmt, d);
		const hours = reverse ? [...cron.hour.values].reverse() : cron.hour.values,
			minutes = reverse ? [...cron.minute.values].reverse() : cron.minute.values;
		for (const h of hours) {
			for (const m of minutes) {
				const ms = resolveWall(fmt, d + h * 3600000 + m * MINUTE, tzOffsets);
				if (ms === null || ms <= begin || ms > scanEnd) continue;
				fires.push({ localKey: minuteKey(d, h, m), scheduledAtMs: ms });
				if (reverse) return { fires, cursor: throughMs };
				if (fires.length === limit) return { fires, cursor: ms };
			}
		}
	}
	cursor = scanEnd;
	return { fires, cursor };
}
