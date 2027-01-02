/** MurmurHash3 x86 32-bit, UTF-8 bytes, seed 0. Noncryptographic assignment
 * only; flags are never an authorization boundary. Browser and Node share bytes. */
export function murmurHash3(bytes: Uint8Array, seed = 0): number {
	let h = seed | 0,
		index = 0;
	for (; index + 4 <= bytes.length; index += 4) {
		let k =
			bytes[index] | (bytes[index + 1] << 8) | (bytes[index + 2] << 16) | (bytes[index + 3] << 24);
		k = Math.imul(k, 0xcc9e2d51);
		k = (k << 15) | (k >>> 17);
		k = Math.imul(k, 0x1b873593);
		h ^= k;
		h = (h << 13) | (h >>> 19);
		h = (Math.imul(h, 5) + 0xe6546b64) | 0;
	}
	let tail = 0;
	const remaining = bytes.length - index;
	if (remaining >= 3) tail ^= bytes[index + 2] << 16;
	if (remaining >= 2) tail ^= bytes[index + 1] << 8;
	if (remaining >= 1) {
		tail ^= bytes[index];
		tail = Math.imul(tail, 0xcc9e2d51);
		tail = (tail << 15) | (tail >>> 17);
		tail = Math.imul(tail, 0x1b873593);
		h ^= tail;
	}
	h ^= bytes.length;
	h ^= h >>> 16;
	h = Math.imul(h, 0x85ebca6b);
	h ^= h >>> 13;
	h = Math.imul(h, 0xc2b2ae35);
	h ^= h >>> 16;
	return h >>> 0;
}
export function murmurFlagBucket(parts: readonly string[], domain: 'rollout' | 'variant'): number {
	const limit = Math.floor(2 ** 32 / 10000) * 10000,
		encoder = new TextEncoder();
	for (let i = 0; i < 128; i++) {
		const n = murmurHash3(
			encoder.encode(JSON.stringify(['nrj8n-flags-murmur3-v1', domain, ...parts, i])),
		);
		if (n < limit) return n % 10000;
	}
	throw new Error('Flag bucket rejection bound exceeded.');
}

export type Nrj8nRolloutVariant = { key: string; weightPercent: number };
export type Nrj8nLocalRolloutPolicy = {
	tenantId: string;
	actorId: string;
	flagKey: string;
	salt: string;
	rolloutPercent: number;
	variants: Nrj8nRolloutVariant[];
	version: number;
	algorithm: 'murmur3-x86-32-v1';
};
/** Pure local rollout computation, only after a trusted host verifies policy.
 * Never use a feature flag as an access control decision. */
export function evaluateNrj8nLocalRollout(policy: Nrj8nLocalRolloutPolicy) {
	const encoder = new TextEncoder();
	for (const value of [policy.tenantId, policy.actorId, policy.flagKey, policy.salt])
		if (
			typeof value !== 'string' ||
			!value ||
			encoder.encode(value).length > 256 ||
			value.includes('\0')
		)
			throw new Error('Invalid rollout scope.');
	if (
		policy.algorithm !== 'murmur3-x86-32-v1' ||
		!Number.isSafeInteger(policy.version) ||
		policy.version < 1 ||
		!Number.isInteger(policy.rolloutPercent) ||
		policy.rolloutPercent < 0 ||
		policy.rolloutPercent > 100 ||
		!Array.isArray(policy.variants) ||
		policy.variants.length < 1 ||
		policy.variants.length > 8 ||
		new Set(policy.variants.map((v) => v.key)).size !== policy.variants.length ||
		policy.variants.some(
			(v) =>
				!/^[A-Za-z0-9_.-]{1,64}$/.test(v.key) ||
				!Number.isInteger(v.weightPercent) ||
				v.weightPercent < 0 ||
				v.weightPercent > 100,
		) ||
		policy.variants.reduce((total, v) => total + v.weightPercent, 0) !== 100
	)
		throw new Error('Invalid rollout policy.');
	const parts = [policy.tenantId, policy.flagKey, policy.actorId, policy.salt],
		bucket = murmurFlagBucket(parts, 'rollout');
	if (bucket >= policy.rolloutPercent * 100)
		return { enabled: false, variant: null, version: policy.version };
	const variantBucket = murmurFlagBucket(parts, 'variant');
	let cumulative = 0;
	for (const v of policy.variants) {
		cumulative += v.weightPercent * 100;
		if (variantBucket < cumulative)
			return { enabled: true, variant: v.key, version: policy.version };
	}
	throw new Error('Invalid rollout variant.');
}
