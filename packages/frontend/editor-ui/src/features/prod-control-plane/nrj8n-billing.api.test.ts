import { vi } from 'vitest';
import { NativeBillingClient, decodePortal, decodePlan } from './nrj8n-billing.api';
const plan = decodePlan({
	subscriptionId: 'sub_fixture',
	accountKey: 'fixture',
	livemode: false,
	source: 'r38-ai',
	unitKind: 'tokens',
	unitPriceMinor: 3,
	currency: 'usd',
	pricingVersion: 'plan-v1',
	portalAvailable: true,
});
describe('F20 browser billing boundary', () => {
	it('sends usage reference only, validates the returned meter evidence and restricts portal destinations', async () => {
		const transport = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({
						data: {
							schemaVersion: 1,
							id: 'a'.repeat(64),
							status: 'pending',
							previewAmountMinor: '3702',
						},
					}),
				),
			)
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({
						data: {
							schemaVersion: 1,
							livemode: false,
							url: 'https://billing.stripe.com/p/session/test_fixture',
						},
					}),
				),
			);
		const client = new NativeBillingClient(transport),
			signal = new AbortController().signal;
		expect(await client.meter('project', plan, 'event', 'key', signal)).toMatchObject({
			status: 'pending',
			previewAmountMinor: '3702',
		});
		expect(JSON.parse(String(transport.mock.calls[0][1]?.body))).toEqual({
			schemaVersion: 1,
			usage: { subscriptionId: 'sub_fixture', usageSource: 'r38-ai', usageEventId: 'event' },
		});
		expect(transport.mock.calls[0][1]).toMatchObject({
			credentials: 'same-origin',
			redirect: 'error',
			cache: 'no-store',
		});
		expect(await client.portal('project', plan, 'portal-key', signal)).toBe(
			'https://billing.stripe.com/p/session/test_fixture',
		);
		expect(JSON.parse(String(transport.mock.calls[1][1]?.body))).toEqual({
			schemaVersion: 1,
			subscriptionId: 'sub_fixture',
			accountKey: 'fixture',
			livemode: false,
		});
		for (const url of [
			'http://billing.stripe.com/p/session/x',
			'https://billing.stripe.com.evil.example/p/session/x',
			'https://user@billing.stripe.com/p/session/x',
			'https://billing.stripe.com/other',
		])
			expect(() => decodePortal({ schemaVersion: 1, livemode: false, url }, false)).toThrow();
	});
});
