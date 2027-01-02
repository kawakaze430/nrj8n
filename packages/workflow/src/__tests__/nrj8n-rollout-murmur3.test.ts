import { murmurHash3, murmurFlagBucket, evaluateNrj8nLocalRollout } from '../nrj8n-rollout-murmur3';
describe('NRJ8N shared MurmurHash3 SDK', () => {
	it('matches x86-32 standard vectors and preserves a stable rollout cohort', () => {
		const bytes = new TextEncoder();
		expect(murmurHash3(bytes.encode(''))).toBe(0);
		expect(murmurHash3(bytes.encode('foo'))).toBe(0xf6a5c420);
		expect(murmurHash3(bytes.encode('hello'))).toBe(0x248bfa47);
		let small = 0,
			large = 0;
		for (let i = 0; i < 10000; i++) {
			const p = {
				tenantId: 't',
				actorId: 'subject-' + i,
				flagKey: 'flag',
				salt: 'salt',
				rolloutPercent: 20,
				variants: [{ key: 'candidate', weightPercent: 100 }],
				version: 1,
				algorithm: 'murmur3-x86-32-v1' as const,
			};
			const a = evaluateNrj8nLocalRollout(p),
				b = evaluateNrj8nLocalRollout({ ...p, rolloutPercent: 80 });
			if (a.enabled) {
				small++;
				expect(b.enabled).toBe(true);
				expect(b.variant).toBe(a.variant);
			}
			if (b.enabled) large++;
			expect(murmurFlagBucket(['t', 'flag', p.actorId, 'salt'], 'rollout')).toBeLessThan(10000);
		}
		expect(small).toBeGreaterThan(1850);
		expect(small).toBeLessThan(2150);
		expect(large).toBeGreaterThan(7850);
		expect(large).toBeLessThan(8150);
	});
});
