import type { AxiosRequestConfig } from 'axios';
import axios from 'axios';

import { destroyRequestBody, digestAuthAxiosConfig } from './utils';
import { HttpResponseSizeLimitError } from '../response-size-limit.error';
import {
	beginOutboundQuota,
	matchesOutboundQuota,
	outboundQuotaConfigured,
	settleQuota,
	settleQuotaBody,
} from '../outbound-quota';

export async function invokeAxios(axiosConfig: AxiosRequestConfig, authSendImmediately?: boolean) {
	const body: unknown = axiosConfig.data;
	try {
		return await invokeWithChallengeAuth(axiosConfig, authSendImmediately);
	} catch (error) {
		// Axios does not destroy a stream body when the request fails.
		destroyRequestBody(body);
		throw error;
	}
}

async function invokeWithChallengeAuth(
	axiosConfig: AxiosRequestConfig,
	authSendImmediately?: boolean,
) {
	// For challenge-response schemes (sendImmediately === false, e.g. Digest), the first
	// request must go out unauthenticated so the server issues its challenge. Withhold the
	// credentials here and keep a copy to answer the challenge with.
	const challengeAuth = authSendImmediately === false ? axiosConfig.auth : undefined;
	if (challengeAuth) {
		delete axiosConfig.auth;
	}
	try {
		return await requestWithResponseLimit(axiosConfig);
	} catch (error) {
		if (authSendImmediately !== false || !(error instanceof axios.AxiosError)) {
			throw error;
		}
		// for digest-auth
		const { response } = error;
		const wwwAuthenticate: unknown = response?.headers['www-authenticate'];
		if (
			response?.status !== 401 ||
			typeof wwwAuthenticate !== 'string' ||
			!wwwAuthenticate.includes('nonce')
		) {
			throw error;
		}
		axiosConfig = digestAuthAxiosConfig(axiosConfig, response, challengeAuth);
		return await requestWithResponseLimit(axiosConfig);
	}
}

function originOf(config: AxiosRequestConfig): string | undefined {
	try {
		return config.url
			? new URL(config.url, config.baseURL).origin
			: config.baseURL
				? new URL(config.baseURL).origin
				: undefined;
	} catch {
		return undefined;
	}
}
function guardAutomaticRedirects(config: AxiosRequestConfig): AxiosRequestConfig {
	if (!outboundQuotaConfigured() || config.maxRedirects === 0) return config;
	const prior = config.beforeRedirect;
	return {
		...config,
		beforeRedirect: (...args: Parameters<NonNullable<AxiosRequestConfig['beforeRedirect']>>) => {
			const target = args[0] as Record<string, unknown>;
			let origin: string;
			try {
				if (typeof target.path === 'string' && /^https?:\/\//i.test(target.path))
					origin = new URL(target.path).origin;
				else if (typeof target.href === 'string') origin = new URL(target.href).origin;
				else if (typeof target.protocol === 'string' && typeof target.hostname === 'string') {
					const host =
						target.hostname.includes(':') && !target.hostname.startsWith('[')
							? '[' + target.hostname + ']'
							: target.hostname;
					origin = new URL(
						target.protocol +
							'//' +
							host +
							((typeof target.port === 'string' || typeof target.port === 'number') &&
							target.port !== ''
								? ':' + String(target.port)
								: ''),
					).origin;
				} else throw Error('no redirect origin');
			} catch {
				throw Error('Unable to authorize automatic redirect under outbound quota policy.');
			}
			if (matchesOutboundQuota(origin))
				throw Error(
					'Automatic redirect into a configured quota origin denied; send a separately governed request.',
				);
			prior?.(...args);
		},
	};
}
async function governedAxios(config: AxiosRequestConfig) {
	if (!outboundQuotaConfigured()) return await axios(config);
	const origin = originOf(config);
	if (!origin) throw Error('Cannot determine outbound origin for configured quota policy.');
	const signal = config.signal instanceof AbortSignal ? config.signal : undefined;
	const permit = await beginOutboundQuota(origin, config.headers, config.auth, signal);
	if (!permit) return await axios(guardAutomaticRedirects(config));
	// Native manual redirect paths re-enter this function for every hop.
	// Do not let Axios silently send another request on the same permit.
	const guarded = { ...config, maxRedirects: 0 };
	try {
		const response = await axios(guarded);
		await settleQuotaBody(permit, response.status, response.headers, response.data);
		return response;
	} catch (error) {
		const response = axios.isAxiosError(error) ? error.response : undefined;
		if (response && Number.isInteger(response.status))
			await settleQuotaBody(permit, response.status, response.headers, response.data);
		else await settleQuota(permit, undefined, undefined, false);
		throw error;
	}
}
async function requestWithResponseLimit(config: AxiosRequestConfig) {
	try {
		return await governedAxios(config);
	} catch (error) {
		const limit = config.maxContentLength;
		// Axios uses the same code for size limits and other response errors.
		if (
			error instanceof axios.AxiosError &&
			typeof limit === 'number' &&
			Number.isFinite(limit) &&
			error.code === axios.AxiosError.ERR_BAD_RESPONSE &&
			error.message === `maxContentLength size of ${limit} exceeded`
		) {
			throw new HttpResponseSizeLimitError(limit);
		}
		throw error;
	}
}
