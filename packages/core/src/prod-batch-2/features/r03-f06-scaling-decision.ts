export interface ScalingPolicy {
	minWorkers: number;
	maxWorkers: number;
	targetJobsPerWorker: number;
	scaleUpStep: number;
	scaleDownStep: number;
	cooldownMs: number;
	telemetryMaxAgeMs: number;
	memoryCeilingMb: number;
}
export interface QueueTelemetry {
	observedAtMs: number;
	queueDepth: number;
	inFlightJobs: number;
	readyWorkers: number;
	busyWorkers: number;
	/** Additional conservative drain floor; not a measured busy-worker count. */
	protectedWorkerFloor?: number;
	/** Trusted measured per-query memory high-water mark, not a queue depth proxy. */
	observedQueryMemoryMb: number | null;
}
function int(value: number, min: number, max: number) {
	return Number.isSafeInteger(value) && value >= min && value <= max;
}

export function validateScalingPolicy(p: ScalingPolicy) {
	if (
		!int(p.minWorkers, 1, 500) ||
		!int(p.maxWorkers, p.minWorkers, 1000) ||
		!int(p.targetJobsPerWorker, 1, 1000) ||
		!int(p.scaleUpStep, 1, 100) ||
		!int(p.scaleDownStep, 1, 100) ||
		!int(p.cooldownMs, 0, 600_000) ||
		!int(p.telemetryMaxAgeMs, 100, 60_000) ||
		!int(p.memoryCeilingMb, 128, 4096)
	)
		throw new RangeError('Invalid bounded autoscaling policy.');
}
export function computeScaleDecision(
	policy: ScalingPolicy,
	telemetry: QueueTelemetry,
	nowMs: number,
	lastScaleAtMs: number | null,
	maxAuthorizedWorkers: number,
) {
	validateScalingPolicy(policy);
	if (
		!int(nowMs, 0, Number.MAX_SAFE_INTEGER) ||
		!int(telemetry.observedAtMs, 0, Number.MAX_SAFE_INTEGER) ||
		!int(telemetry.queueDepth, 0, 10_000_000) ||
		!int(telemetry.inFlightJobs, 0, 10_000_000) ||
		!int(telemetry.readyWorkers, 0, 1000) ||
		!int(telemetry.busyWorkers, 0, telemetry.readyWorkers) ||
		(telemetry.protectedWorkerFloor !== undefined &&
			!int(telemetry.protectedWorkerFloor, 0, telemetry.readyWorkers)) ||
		!int(maxAuthorizedWorkers, 0, 1000) ||
		(lastScaleAtMs !== null && !int(lastScaleAtMs, 0, nowMs)) ||
		(telemetry.observedQueryMemoryMb !== null &&
			(!Number.isFinite(telemetry.observedQueryMemoryMb) || telemetry.observedQueryMemoryMb < 0))
	)
		throw new RangeError('Invalid authoritative queue telemetry.');
	const cap = Math.min(policy.maxWorkers, maxAuthorizedWorkers);
	const memoryPressure =
		telemetry.observedQueryMemoryMb === null
			? null
			: telemetry.observedQueryMemoryMb > policy.memoryCeilingMb;
	if (telemetry.observedAtMs > nowMs || nowMs - telemetry.observedAtMs > policy.telemetryMaxAgeMs)
		return { desiredWorkers: null, reason: 'stale_telemetry' as const, memoryPressure };
	const protectedWorkers = Math.max(telemetry.busyWorkers, telemetry.protectedWorkerFloor ?? 0);
	if (cap < policy.minWorkers || protectedWorkers > cap)
		return { desiredWorkers: null, reason: 'capacity_conflict' as const, memoryPressure };
	const baseline = Math.max(
		policy.minWorkers,
		protectedWorkers,
		Math.min(
			cap,
			Math.ceil((telemetry.queueDepth + telemetry.inFlightJobs) / policy.targetJobsPerWorker),
		),
	);
	if (baseline > telemetry.readyWorkers)
		return {
			desiredWorkers: Math.min(
				cap,
				Math.max(
					policy.minWorkers,
					Math.min(baseline, telemetry.readyWorkers + policy.scaleUpStep),
				),
			),
			reason: 'scale_up' as const,
			memoryPressure,
		};
	if (baseline < telemetry.readyWorkers) {
		if (
			telemetry.readyWorkers <= cap &&
			lastScaleAtMs !== null &&
			nowMs - lastScaleAtMs < policy.cooldownMs
		)
			return { desiredWorkers: null, reason: 'cooldown' as const, memoryPressure };
		const bounded = Math.max(baseline, telemetry.readyWorkers - policy.scaleDownStep);
		return {
			desiredWorkers: Math.min(cap, bounded),
			reason: 'scale_down' as const,
			memoryPressure,
		};
	}
	return { desiredWorkers: null, reason: 'steady' as const, memoryPressure };
}
