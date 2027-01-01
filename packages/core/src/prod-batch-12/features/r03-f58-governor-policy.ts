import { createHmac } from 'node:crypto';

export type UpstreamTarget = 'stripe' | 'salesforce' | 'gmail' | 'openai' | 'custom';
export type Priority = 'critical' | 'high' | 'normal' | 'low';
export interface GlobalQuotaPolicy {
	target: UpstreamTarget;
	quotaGroupId: string;
	revision: number;
	rps: number;
	maxConcurrency: number;
	maxQueued: number;
	startSlackMs: number;
	agePriorityMs: number;
}
export interface GovernorReceipt {
	tenantId: string;
	requestId: string;
	permitId: string;
	target: UpstreamTarget;
	receiptId: string;
	httpStatus: number;
	finishedAtMs: number;
	retryAfter: string | null;
}
const rank: Record<Priority, number> = { critical: 0, high: 1, normal: 2, low: 3 };
const uid = (v: string) => typeof v === 'string' && /^[a-zA-Z0-9_.:/-]{1,255}$/.test(v);
const int = (v: number, min: number, max: number) =>
	Number.isSafeInteger(v) && v >= min && v <= max;
export function priorityRank(priority: Priority) {
	if (!Object.hasOwn(rank, priority)) throw new Error('Invalid priority.');
	return rank[priority];
}
export function effectivePriority(
	priority: Priority,
	enqueuedAtMs: number,
	nowMs: number,
	ageMs: number,
) {
	if (
		!int(enqueuedAtMs, 1, nowMs) ||
		!int(nowMs, 1, Number.MAX_SAFE_INTEGER) ||
		!int(ageMs, 100, 60_000)
	)
		throw new Error('Invalid queue age.');
	return Math.max(0, priorityRank(priority) - Math.floor((nowMs - enqueuedAtMs) / ageMs));
}
export function validateQuotaPolicy(policy: GlobalQuotaPolicy) {
	if (
		!policy ||
		!['stripe', 'salesforce', 'gmail', 'openai', 'custom'].includes(policy.target) ||
		!uid(policy.quotaGroupId) ||
		!int(policy.revision, 1, 2_147_483_646) ||
		!int(policy.rps, 1, 10_000) ||
		!int(policy.maxConcurrency, 1, 1000) ||
		!int(policy.maxQueued, 1, 50_000) ||
		!int(policy.startSlackMs, 1, 100) ||
		!int(policy.agePriorityMs, 100, 60_000)
	)
		throw new Error('Invalid authoritative global quota policy.');
}
/** A shared upstream account/key can span tenants. Canonical credential
 * broker group identity, not raw key or tenant-specific hash, drives the
 * globally locked quota. Never return this HMAC to an ordinary caller. */
export function quotaIdentity(policy: GlobalQuotaPolicy, pepper: Buffer) {
	validateQuotaPolicy(policy);
	if (!Buffer.isBuffer(pepper) || pepper.length !== 32)
		throw new Error('Quota identity pepper unavailable.');
	return createHmac('sha256', pepper)
		.update(JSON.stringify(['nrj8n-global-quota-v1', policy.target, policy.quotaGroupId]))
		.digest('hex');
}
export function decideQuotaAdmission(
	policy: GlobalQuotaPolicy,
	now: number,
	lastObservedMs: number,
	cooldownUntilMs: number,
	manualHold: boolean,
	recentStarts: number,
	oldestStartMs: number | null,
	inFlight: number,
	isQueueHead: boolean,
) {
	validateQuotaPolicy(policy);
	if (
		!int(now, 1, Number.MAX_SAFE_INTEGER) ||
		!int(lastObservedMs, 0, Number.MAX_SAFE_INTEGER) ||
		!int(cooldownUntilMs, 0, Number.MAX_SAFE_INTEGER) ||
		!int(recentStarts, 0, 1_000_000) ||
		!int(inFlight, 0, 1_000_000) ||
		(oldestStartMs !== null && !int(oldestStartMs, 1, now))
	)
		throw new Error('Invalid quota state.');
	if (now < lastObservedMs)
		return { allowed: false, reason: 'clock_regression', retryAtMs: lastObservedMs };
	if (manualHold) return { allowed: false, reason: 'manual_hold', retryAtMs: null };
	if (now < cooldownUntilMs)
		return { allowed: false, reason: 'retry_after', retryAtMs: cooldownUntilMs };
	if (!isQueueHead) return { allowed: false, reason: 'priority_wait', retryAtMs: null };
	if (inFlight >= policy.maxConcurrency)
		return { allowed: false, reason: 'concurrency_wait', retryAtMs: null };
	if (recentStarts >= policy.rps)
		return {
			allowed: false,
			reason: 'sliding_window',
			retryAtMs: oldestStartMs === null ? now + 1100 : oldestStartMs + 1100,
		};
	return { allowed: true, reason: null, retryAtMs: null };
}
/** Respect actual provider Retry-After across all workers. Invalid/missing
 * headers use bounded backoff; extremely long values trigger manual hold
 * rather than shortening a provider's requested cooldown. */
export function retryAfterCooldown(
	header: string | null,
	now: number,
	consecutive429: number,
	jitterMs: number,
) {
	if (
		!int(now, 1, Number.MAX_SAFE_INTEGER) ||
		!int(consecutive429, 1, 1_000_000) ||
		!int(jitterMs, 0, 499)
	)
		throw new Error('Invalid retry state.');
	const fallback = now + Math.min(60_000, 1000 * 2 ** Math.min(consecutive429 - 1, 6)) + jitterMs;
	let requested: number | null = null,
		manualHold = false;
	if (typeof header === 'string' && header.length <= 256) {
		const h = header.trim();
		if (/^\d+$/.test(h)) {
			const seconds = Number(h);
			if (!Number.isSafeInteger(seconds) || seconds > 30 * 86400) manualHold = true;
			else requested = now + seconds * 1000;
		} else if (
			/^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(
				h,
			)
		) {
			const parsed = Date.parse(h);
			if (Number.isFinite(parsed)) {
				if (parsed - now > 30 * 86400 * 1000) manualHold = true;
				else requested = parsed;
			}
		}
	}
	return { cooldownUntilMs: Math.max(fallback, requested ?? 0), manualHold };
}
export function verifyGovernorReceipt(
	expected: {
		tenantId: string;
		requestId: string;
		permitId: string;
		target: UpstreamTarget;
		admittedAtMs: number;
	},
	receipt: GovernorReceipt,
	now: number,
) {
	if (
		!receipt ||
		receipt.tenantId !== expected.tenantId ||
		receipt.requestId !== expected.requestId ||
		receipt.permitId !== expected.permitId ||
		receipt.target !== expected.target ||
		!uid(receipt.receiptId) ||
		!int(receipt.httpStatus, 100, 599) ||
		!int(receipt.finishedAtMs, expected.admittedAtMs, now) ||
		(receipt.retryAfter !== null &&
			(typeof receipt.retryAfter !== 'string' || receipt.retryAfter.length > 256))
	)
		throw new Error('Invalid upstream completion receipt.');
	const h = receipt.retryAfter?.trim() ?? null;
	const retryAfter =
		h &&
		(/^[0-9]+$/.test(h) ||
			/^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \\d{2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \\d{4} \\d{2}:\\d{2}:\\d{2} GMT$/.test(
				h,
			))
			? h
			: null;
	return {
		receiptId: receipt.receiptId,
		httpStatus: receipt.httpStatus,
		finishedAtMs: receipt.finishedAtMs,
		retryAfter,
	};
}
