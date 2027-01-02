export interface FairCandidate {
	tenantId: string;
	weight: number;
	deficit: number;
	queued: number;
	inFlight: number;
	maxInFlight: number;
	headCost: number | null;
}
export interface FairCursor {
	tenantId: string | null;
	burst: number;
}
function int(v: number, min: number, max: number) {
	return Number.isSafeInteger(v) && v >= min && v <= max;
}
function order(a: string, b: string) {
	return a < b ? -1 : a > b ? 1 : 0;
}
export function selectDeficitRoundRobin(
	candidates: readonly FairCandidate[],
	cursor: FairCursor,
	quantumUnits: number,
) {
	if (
		!Array.isArray(candidates) ||
		candidates.length > 1000 ||
		!int(quantumUnits, 1, 8) ||
		!int(cursor.burst, 0, 64) ||
		new Set(candidates.map((c) => c.tenantId)).size !== candidates.length
	)
		throw new Error('Invalid scheduler candidate set.');
	const rows = candidates
		.map((c) => {
			if (
				!c.tenantId ||
				c.tenantId.length > 255 ||
				!int(c.weight, 1, 8) ||
				!int(c.deficit, 0, 4096) ||
				!int(c.queued, 0, 1_000_000) ||
				!int(c.inFlight, 0, 1000) ||
				!int(c.maxInFlight, 1, 1000) ||
				(c.queued === 0 ? c.headCost !== null : !int(c.headCost ?? 0, 1, 1000))
			)
				throw new Error('Invalid observed tenant queue.');
			return { ...c, deficit: c.queued === 0 ? 0 : c.deficit };
		})
		.sort((a, b) => order(a.tenantId, b.tenantId));
	const eligible = rows.filter(
		(r) => r.queued > 0 && r.headCost !== null && r.inFlight < r.maxInFlight,
	);
	const result = (selected: FairCandidate | null, nextCursor: FairCursor) => ({
		tenantId: selected?.tenantId ?? null,
		cursor: nextCursor,
		deficits: rows.map((r) => ({ tenantId: r.tenantId, deficit: r.deficit })),
	});
	if (!eligible.length) return result(null, { tenantId: cursor.tenantId, burst: 0 });
	const current = eligible.find((r) => r.tenantId === cursor.tenantId);
	if (
		current &&
		cursor.burst > 0 &&
		cursor.burst < 64 &&
		current.deficit >= (current.headCost ?? Infinity)
	) {
		current.deficit -= current.headCost ?? 0;
		return result(current, { tenantId: current.tenantId, burst: cursor.burst + 1 });
	}
	const nextIndex = eligible.findIndex(
		(r) => cursor.tenantId === null || order(r.tenantId, cursor.tenantId) > 0,
	);
	const start = nextIndex < 0 ? 0 : nextIndex;
	const round = [...eligible.slice(start), ...eligible.slice(0, start)];
	const visit = () => {
		for (const r of round) {
			r.deficit = Math.min(4096, r.deficit + quantumUnits * r.weight);
			if (r.deficit >= (r.headCost ?? Infinity)) {
				r.deficit -= r.headCost ?? 0;
				return r;
			}
		}
		return null;
	};
	let chosen = visit();
	if (!chosen) {
		// Skip whole empty rounds without unbounded CPU loops. All candidates
		// receive identical round counts; no tenant receives credit while idle.
		const rounds = Math.min(
			...round.map((r) => Math.ceil(((r.headCost ?? 1) - r.deficit) / (quantumUnits * r.weight))),
		);
		if (!int(rounds, 1, 1000)) throw new Error('DRR credit bound invalid.');
		for (const r of round)
			r.deficit = Math.min(4096, r.deficit + (rounds - 1) * quantumUnits * r.weight);
		chosen = visit();
	}
	if (!chosen) throw new Error('DRR failed to select a funded head.');
	return result(chosen, { tenantId: chosen.tenantId, burst: 1 });
}
export interface PoolPolicy {
	poolId: string;
	lane: 'interactive' | 'batch';
	dedicatedTenantId: string | null;
	revision: number;
	maxQueued: number;
	maxInFlight: number;
	maxTenants: number;
	quantumUnits: number;
}
export interface TenantFairPolicy {
	tenantId: string;
	revision: number;
	weight: number;
	maxQueued: number;
	maxInFlight: number;
}
export function validatePoolPolicy(pool: PoolPolicy, tenant: TenantFairPolicy) {
	if (
		!pool ||
		!tenant ||
		!/^[a-zA-Z0-9_.:-]{1,128}$/.test(pool.poolId) ||
		!['interactive', 'batch'].includes(pool.lane) ||
		!int(pool.revision, 1, 2_147_483_646) ||
		!int(pool.maxQueued, 1, 1_000_000) ||
		!int(pool.maxInFlight, 1, 1000) ||
		!int(pool.maxTenants, 1, 1000) ||
		!int(pool.quantumUnits, 1, 8) ||
		!tenant.tenantId ||
		tenant.tenantId.length > 255 ||
		!int(tenant.revision, 1, 2_147_483_646) ||
		!int(tenant.weight, 1, 8) ||
		!int(tenant.maxQueued, 1, pool.maxQueued) ||
		!int(tenant.maxInFlight, 1, pool.maxInFlight) ||
		(pool.dedicatedTenantId !== null && pool.dedicatedTenantId !== tenant.tenantId) ||
		(pool.dedicatedTenantId !== null && pool.maxTenants !== 1)
	)
		throw new Error('Invalid pool or tenant entitlement.');
}
export function queueHasCapacity(
	poolQueued: number,
	tenantQueued: number,
	pool: PoolPolicy,
	tenant: TenantFairPolicy,
) {
	validatePoolPolicy(pool, tenant);
	if (!int(poolQueued, 0, 1_000_000) || !int(tenantQueued, 0, 1_000_000))
		throw new Error('Invalid durable queue counters.');
	return poolQueued < pool.maxQueued && tenantQueued < tenant.maxQueued;
}
