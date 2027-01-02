import nock from 'nock';
import { MockAgent, fetch as undiciFetch } from 'undici';
import { Readable } from 'node:stream';
import { invokeAxios } from '../axios/invoke';
import { configureGlobalAxiosDefaults } from '../axios/config';
import { createOutboundQuotaInterceptor } from '../undici/transport';
import {
	installOutboundQuotaGovernor,
	withOutboundQuotaCredential,
	settleQuotaBody,
	type OutboundQuotaRequest,
	type OutboundQuotaPermit,
} from '../outbound-quota';

configureGlobalAxiosDefaults();
const origin = 'https://quota.example.test';
describe('actual outbound HTTP quota seam', () => {
	afterEach(() => nock.cleanAll());
	it('gates native Axios sends using credential context and preserves actual 429 and Retry-After', async () => {
		const requests: OutboundQuotaRequest[] = [];
		const permit = {
			observeHeaders: vi.fn(async () => {}),
			complete: vi.fn(async () => {}),
			unknown: vi.fn(async () => {}),
		};
		const uninstall = installOutboundQuotaGovernor({
			matches: (o) => o === origin,
			begin: async (req) => {
				requests.push(req);
				return permit;
			},
		});
		try {
			nock(origin, { reqheaders: { authorization: 'Bearer fixture' } })
				.get('/limited')
				.reply(429, {}, { 'retry-after': '2' });
			await expect(
				withOutboundQuotaCredential(
					'credential-1',
					async () =>
						await invokeAxios({
							url: origin + '/limited',
							headers: { Authorization: 'Bearer fixture' },
						}),
				),
			).rejects.toThrow('429');
			expect(requests).toMatchObject([
				{ origin, credentialRef: 'credential-1', authorization: 'Bearer fixture' },
			]);
			expect(permit.observeHeaders).toHaveBeenCalledWith(429, '2');
			expect(permit.complete).toHaveBeenCalledWith(429, '2');
			expect(permit.unknown).not.toHaveBeenCalled();
			nock(origin).get('/ok').reply(200, { ok: true });
			expect(
				(await invokeAxios({ url: origin + '/ok', auth: { username: 'fixture', password: '' } }))
					.status,
			).toBe(200);
			expect(requests[1]).toMatchObject({ basic: { username: 'fixture', password: '' } });
			expect(permit.complete).toHaveBeenCalledWith(200, null);
		} finally {
			uninstall();
		}
	});
	it('never sends when the configured gate denies and refuses ungated automatic redirects into a governed origin', async () => {
		const forbidden = nock(origin).get('/denied').reply(200, {});
		const uninstall = installOutboundQuotaGovernor({
			matches: (o) => o === origin,
			begin: async () => {
				throw Error('Held quota');
			},
		});
		try {
			await expect(invokeAxios({ url: origin + '/denied' })).rejects.toThrow('Held quota');
			expect(forbidden.isDone()).toBe(false);
			nock('https://unconfigured.example.test')
				.get('/redirect')
				.reply(302, {}, { location: origin + '/denied' });
			await expect(
				invokeAxios({ url: 'https://unconfigured.example.test/redirect' }),
			).rejects.toThrow('configured quota origin');
			expect(forbidden.isDone()).toBe(false);
		} finally {
			uninstall();
		}
	});
	it('undici actual dispatcher receives quota decisions per dispatch and completes on the actual response end', async () => {
		const agent = new MockAgent();
		agent.disableNetConnect();
		const pool = agent.get(origin);
		pool
			.intercept({ path: '/sdk', method: 'GET' })
			.reply(429, { limited: true }, { headers: { 'retry-after': '3' } });
		const permit: OutboundQuotaPermit = {
			observeHeaders: vi.fn(async () => {}),
			complete: vi.fn(async () => {}),
			unknown: vi.fn(async () => {}),
		};
		// Compose first: native bootstrap may install the gate after SDK construction.
		const dispatcher = agent.compose(createOutboundQuotaInterceptor());
		const begin = vi.fn(async () => permit),
			uninstall = installOutboundQuotaGovernor({ matches: (o) => o === origin, begin });
		try {
			const response = await undiciFetch(origin + '/sdk', {
				headers: { Authorization: 'Bearer sdk-fixture' },
				dispatcher,
			});
			expect(response.status).toBe(429);
			expect(await response.json()).toEqual({ limited: true });
			await vi.waitFor(() => expect(permit.complete).toHaveBeenCalledWith(429, '3'));
			expect(begin).toHaveBeenCalledWith(
				expect.objectContaining({ origin, authorization: 'Bearer sdk-fixture' }),
			);
			expect(permit.unknown).not.toHaveBeenCalled();
		} finally {
			uninstall();
			await agent.close();
		}
	});
	it('gates a prebuilt pure dispatcher after installation and leaves a denied request unsent', async () => {
		const agent = new MockAgent();
		agent.disableNetConnect();
		agent.get(origin).intercept({ path: '/prebuilt', method: 'GET' }).reply(200, { ok: true });
		const dispatcher = agent.compose(createOutboundQuotaInterceptor());
		const begin = vi.fn(async () => {
			throw new Error('Held quota');
		});
		const uninstall = installOutboundQuotaGovernor({ matches: (o) => o === origin, begin });
		try {
			await expect(undiciFetch(origin + '/prebuilt', { dispatcher })).rejects.toThrow();
			expect(begin).toHaveBeenCalledTimes(1);
			// A second installation is forbidden, even when the prebuilt dispatcher is reused.
			expect(() => installOutboundQuotaGovernor({ matches: () => true, begin })).toThrow(
				'Outbound quota governor already installed',
			);
			uninstall();
			// The mock expectation still exists because the denied dispatch never reached it.
			const response = await undiciFetch(origin + '/prebuilt', { dispatcher });
			expect(response.status).toBe(200);
			expect(await response.json()).toEqual({ ok: true });
			expect(begin).toHaveBeenCalledTimes(1);
			agent.assertNoPendingInterceptors();
		} finally {
			uninstall();
			await agent.close();
		}
	});
	it('holds streaming concurrency until body end and retains an unknown error', async () => {
		const permit = {
			observeHeaders: vi.fn(async () => {}),
			complete: vi.fn(async () => {}),
			unknown: vi.fn(async () => {}),
		};
		const stream = Readable.from(['hello']);
		await settleQuotaBody(permit, 200, {}, stream);
		expect(permit.complete).not.toHaveBeenCalled();
		for await (const _chunk of stream) {
			/* consume body */
		}
		await vi.waitFor(() => expect(permit.complete).toHaveBeenCalledTimes(1));
		const destroyed = new Readable({ read() {} });
		destroyed.destroy();
		await settleQuotaBody(permit, 200, {}, destroyed);
		expect(permit.unknown).toHaveBeenCalledTimes(1);
	});
});
