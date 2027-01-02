import { httpsOrigin, NativeR37Client, parseSeries, type Grant } from './nrj8n-r37.api';
describe('R37 widget browser contract', () => {
	it('accepts bounded text/numeric series without interpreting HTML', () => {
		expect(
			parseSeries({ kind: 'series', points: [{ label: '<script>literal</script>', value: 2 }] }),
		).toEqual({ kind: 'series', points: [{ label: '<script>literal</script>', value: 2 }] });
		expect(() => parseSeries({ kind: 'html', html: '<script>x</script>' })).toThrow();
		expect(() =>
			parseSeries({ kind: 'series', points: [{ label: 'bad', value: Infinity }] }),
		).toThrow();
		expect(() => httpsOrigin('https://a.test/path')).toThrow();
	});
	it('does not send the bearer in URLs and renders only an exact grant/widget receipt', async () => {
		const grant: Grant = {
			id: '00000000-0000-4000-8000-000000000001',
			status: 'active',
			version: 1,
			dashboardName: 'board',
			datasetId: 'dataset',
			allowedOrigins: ['https://a.test'],
			widgetSlugs: ['sale'],
			embedTtlSeconds: 300,
			refreshCron: '0 */6 * * *',
			embedAvailable: true,
		};
		const transport = vi
			.fn<typeof fetch>()
			.mockResolvedValue(
				new Response(
					JSON.stringify({
						data: {
							grantId: grant.id,
							widget: 'sale',
							series: { kind: 'series', points: [{ label: 'a', value: 1 }] },
							gatewayLatencyMs: 7,
							renderP95Ms: null,
						},
					}),
					{ status: 200 },
				),
			);
		const client = new NativeR37Client(transport),
			token = {
				token: 'secret.jwt.value',
				origin: 'https://a.test',
				expiresAt: new Date(Date.now() + 60000).toISOString(),
				widgetSlugs: ['sale'],
			};
		expect(
			(await client.widget('project', grant, token, 'sale', new AbortController().signal)).series
				.points,
		).toEqual([{ label: 'a', value: 1 }]);
		expect(String(transport.mock.calls[0][0])).not.toContain(token.token);
		expect(new Headers(transport.mock.calls[0][1]?.headers).get('x-nrj8n-embed-token')).toBe(
			token.token,
		);
	});
});
