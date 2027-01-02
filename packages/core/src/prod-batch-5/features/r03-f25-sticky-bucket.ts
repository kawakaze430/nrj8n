import { createHash } from 'node:crypto';
import { murmurFlagBucket } from 'n8n-workflow';

export type FlagBucketAlgorithm = 'sha256-v1' | 'murmur3-x86-32-v1';

export interface FlagVariant {
	key: string;
	weightPercent: number;
}
export interface StickyBucketEvaluation {
	bucketBps: number;
	inRollout: boolean;
	assignedVariant: string | null;
	evalLatencyMs: number;
}
function validateId(value: string) {
	if (
		typeof value !== 'string' ||
		!value ||
		Buffer.byteLength(value, 'utf8') > 256 ||
		value.includes('\0')
	)
		throw new RangeError('Invalid flag identity.');
}
export function validateFlagVariants(variants: readonly FlagVariant[]) {
	if (
		variants.length < 1 ||
		variants.length > 8 ||
		new Set(variants.map((v) => v.key)).size !== variants.length ||
		variants.some(
			(v) =>
				!/^[a-zA-Z0-9_.-]{1,64}$/.test(v.key) ||
				!Number.isSafeInteger(v.weightPercent) ||
				v.weightPercent < 0 ||
				v.weightPercent > 100,
		) ||
		variants.reduce((sum, v) => sum + v.weightPercent, 0) !== 100
	)
		throw new RangeError('Invalid unique variant weights.');
}
/** Independent, length-framed rollout and variant domains. Rejection sampling
 * avoids modulo bias and preserves assignment across percentage ramps. */
function bucket(parts: string[], label: string) {
	const limit = Math.floor(2 ** 32 / 10000) * 10000;
	for (let i = 0; i < 128; i++) {
		const n = createHash('sha256')
			.update(JSON.stringify(['nrj8n-flags-v1', label, ...parts, i]))
			.digest()
			.readUInt32BE(0);
		if (n < limit) return n % 10000;
	}
	throw new Error('Flag bucket rejection bound exceeded.');
}
export function evaluateStickyBucket(
	tenantId: string,
	flagKey: string,
	subjectId: string,
	salt: string,
	rolloutPercent: number,
	killSwitch: boolean,
	variants: readonly FlagVariant[],
	algorithm: FlagBucketAlgorithm = 'sha256-v1',
): StickyBucketEvaluation {
	const started = performance.now();
	for (const part of [tenantId, flagKey, subjectId, salt]) validateId(part);
	if (
		!Number.isSafeInteger(rolloutPercent) ||
		rolloutPercent < 0 ||
		rolloutPercent > 100 ||
		typeof killSwitch !== 'boolean' ||
		!['sha256-v1', 'murmur3-x86-32-v1'].includes(algorithm)
	)
		throw new RangeError('Invalid rollout percentage or kill switch.');
	validateFlagVariants(variants);
	const parts = [tenantId, flagKey, subjectId, salt],
		bucketBps =
			algorithm === 'murmur3-x86-32-v1'
				? murmurFlagBucket(parts, 'rollout')
				: bucket(parts, 'rollout');
	if (killSwitch || bucketBps >= rolloutPercent * 100)
		return {
			bucketBps,
			inRollout: false,
			assignedVariant: null,
			evalLatencyMs: performance.now() - started,
		};
	const variantBucket =
		algorithm === 'murmur3-x86-32-v1'
			? murmurFlagBucket(parts, 'variant')
			: bucket(parts, 'variant');
	let cumulative = 0;
	for (const variant of variants) {
		cumulative += variant.weightPercent * 100;
		if (variantBucket < cumulative)
			return {
				bucketBps,
				inRollout: true,
				assignedVariant: variant.key,
				evalLatencyMs: performance.now() - started,
			};
	}
	throw new Error('Validated flag variant did not cover bucket.');
}
export function matchesAudiences(required: readonly string[], trusted: readonly string[]) {
	const current = new Set(trusted);
	return required.every((audience) => current.has(audience));
}
