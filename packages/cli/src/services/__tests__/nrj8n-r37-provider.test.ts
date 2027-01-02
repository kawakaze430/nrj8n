import { randomBytes } from 'node:crypto';
import { r37Digest, r37Signature, SignedR37Client } from '../nrj8n-r37-provider';
describe('R37 signed request and response binding', () => {
	it('accepts only a live, authenticated exact request and typed chart', async () => {
		const key = randomBytes(32),
			scope = {
				tenantId: 't',
				actorId: 'a',
				datasetId: 'd',
				dashboardName: 'board',
				widgetSlugs: ['sale'],
				origins: ['https://analytics.example.test'],
			},
			now = Date.now();
		let mode = 'ok';
		const transport = vi.fn<typeof fetch>().mockImplementation(async (_, init) => {
			const body = String(init?.body),
				request = JSON.parse(body);
			expect(new Headers(init?.headers).get('x-nrj8n-r37-signature')).toBe(
				r37Signature(key, 'request', body),
			);
			const decision =
				request.operation === 'authorize'
					? { allowed: true }
					: { allowed: true, series: { kind: 'series', points: [{ label: 'a', value: 3 }] } };
			const raw = JSON.stringify({
				contract: request.contract,
				nonce: request.nonce,
				requestDigest: mode === 'wrong-digest' ? '0'.repeat(64) : r37Digest(body),
				issuedAtMs: now,
				expiresAtMs: mode === 'expired' ? now : now + 10000,
				decision,
			});
			return new Response(raw, {
				headers: {
					'content-type': 'application/json',
					'x-nrj8n-r37-signature':
						mode === 'bad-signature' ? '0'.repeat(64) : r37Signature(key, 'response', raw),
				},
			});
		});
		const client = new SignedR37Client('https://r37.example.test/', key, transport, () => now);
		expect(await client.authorize(scope)).toBe(true);
		expect((await client.render(scope, 'sale')).series.points).toEqual([{ label: 'a', value: 3 }]);
		for (const invalid of ['wrong-digest', 'expired', 'bad-signature']) {
			mode = invalid;
			await expect(client.authorize(scope)).rejects.toMatchObject({ code: 'R37_UNAVAILABLE' });
		}
		expect(() => new SignedR37Client('http://r37.example.test/', key, transport)).toThrow();
	});
});
