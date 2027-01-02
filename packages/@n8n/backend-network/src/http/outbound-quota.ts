import { AsyncLocalStorage } from 'node:async_hooks';
import { Readable } from 'node:stream';
import type { Dispatcher } from 'undici';
import {
	ensureError,
	failDispatch,
	outboundQuotaDispatchBridgeKey,
	resolveTargetUrl,
} from './undici/transport';

export interface OutboundQuotaRequest {
	origin: string;
	credentialRef?: string;
	authorization?: string;
	basic?: { username: string; password?: string };
	signal?: AbortSignal;
}
export interface OutboundQuotaPermit {
	observeHeaders(status: number, retryAfter: string | null): Promise<void>;
	complete(status: number, retryAfter: string | null): Promise<void>;
	unknown(): Promise<void>;
}
export interface OutboundQuotaGovernor {
	matches(origin: string): boolean;
	begin(request: OutboundQuotaRequest): Promise<OutboundQuotaPermit | null>;
}
type QuotaProcessState = {
	installed: OutboundQuotaGovernor | undefined;
	credentialScope: AsyncLocalStorage<string | undefined>;
};
// CJS and ESM SDK transport imports on the same native process share one gate.
const processKey = Symbol.for('nrj8n.f58.outbound-quota.v1');
const processState = ((globalThis as unknown as Partial<Record<symbol, QuotaProcessState>>)[
	processKey
] ??= { installed: undefined, credentialScope: new AsyncLocalStorage<string | undefined>() });
/** Only a native process bootstrap (or test) installs the operator-owned gate. */
export function installOutboundQuotaGovernor(governor: OutboundQuotaGovernor) {
	const registry = globalThis as unknown as Partial<
		Record<symbol, Dispatcher.DispatcherComposeInterceptor>
	>;
	if (processState.installed || registry[outboundQuotaDispatchBridgeKey] !== undefined)
		throw Error('Outbound quota governor already installed.');
	const bridge = createGovernedQuotaInterceptor();
	processState.installed = governor;
	registry[outboundQuotaDispatchBridgeKey] = bridge;
	return () => {
		if (
			processState.installed === governor &&
			registry[outboundQuotaDispatchBridgeKey] === bridge
		) {
			delete registry[outboundQuotaDispatchBridgeKey];
			processState.installed = undefined;
		}
	};
}
export function withOutboundQuotaCredential<T>(
	credentialRef: string | null | undefined,
	work: () => T,
): T {
	return processState.credentialScope.run(
		typeof credentialRef === 'string' && /^[A-Za-z0-9_.:-]{1,255}$/.test(credentialRef)
			? credentialRef
			: undefined,
		work,
	);
}
export const outboundQuotaConfigured = () => processState.installed !== undefined;
export function matchesOutboundQuota(origin: string) {
	return processState.installed?.matches(origin) ?? false;
}
/** Accept native Node/Axios/undici response and request header shapes.
 * Duplicate or non-string values never become authorization material. */
export function quotaHeader(headers: unknown, name: string): string | null {
	if (!headers || typeof headers !== 'object') return null;
	const values: unknown[] = [];
	const target = name.toLowerCase();
	if (headers instanceof Headers) {
		const value = headers.get(name);
		return value === null ? null : value;
	}
	if (Array.isArray(headers)) {
		if (headers.every((item) => Array.isArray(item))) {
			for (const item of headers as unknown[][]) {
				if (typeof item[0] === 'string' && item[0].toLowerCase() === target) values.push(item[1]);
			}
		} else {
			for (let i = 0; i + 1 < headers.length; i += 2) {
				const key: unknown = headers[i],
					value: unknown = headers[i + 1];
				if (
					(typeof key === 'string'
						? key
						: Buffer.isBuffer(key)
							? key.toString('utf8')
							: ''
					).toLowerCase() === target
				)
					values.push(Buffer.isBuffer(value) ? value.toString('utf8') : value);
			}
		}
	} else {
		for (const [key, value] of Object.entries(headers))
			if (key.toLowerCase() === target) values.push(value);
	}
	if (values.length !== 1) return null;
	const value = values[0];
	return typeof value === 'string'
		? value
		: Array.isArray(value) && value.length === 1 && typeof value[0] === 'string'
			? value[0]
			: null;
}
export async function beginOutboundQuota(
	origin: string,
	headers: unknown,
	basic?: { username: string; password: string },
	signal?: AbortSignal,
) {
	const governor = processState.installed;
	if (!governor || !governor.matches(origin)) return null;
	const permit = await governor.begin({
		origin,
		credentialRef: processState.credentialScope.getStore(),
		authorization: quotaHeader(headers, 'authorization') ?? undefined,
		basic,
		signal,
	});
	if (!permit) throw Error('Configured outbound quota did not grant permission.');
	return permit;
}
export async function observeQuotaHeaders(
	permit: OutboundQuotaPermit,
	status: number,
	headers: unknown,
) {
	try {
		await permit.observeHeaders(status, quotaHeader(headers, 'retry-after'));
	} catch {
		/* maintain conservative Redis reservation; terminal settlement retries */
	}
}
export async function settleQuota(
	permit: OutboundQuotaPermit,
	status: number | undefined,
	headers: unknown,
	complete: boolean,
) {
	if (status !== undefined) await observeQuotaHeaders(permit, status, headers);
	try {
		if (complete && status !== undefined)
			await permit.complete(status, quotaHeader(headers, 'retry-after'));
		else await permit.unknown();
	} catch {
		// Never replace a successful upstream side effect with an accounting
		// error, which could cause the caller to resend. Retain unknown state.
		try {
			await permit.unknown();
		} catch {
			/* fail closed; outstanding permit stays active */
		}
	}
}
export async function settleQuotaBody(
	permit: OutboundQuotaPermit,
	status: number,
	headers: unknown,
	body: unknown,
) {
	if (!(body instanceof Readable)) {
		await settleQuota(permit, status, headers, true);
		return;
	}
	await observeQuotaHeaders(permit, status, headers);
	if (body.readableEnded) {
		await settleQuota(permit, status, headers, true);
		return;
	}
	if (body.destroyed) {
		await settleQuota(permit, status, headers, false);
		return;
	}
	let finished = false;
	const done = (complete: boolean) => {
		if (finished) return;
		finished = true;
		body.off('end', onEnd);
		body.off('error', onError);
		body.off('close', onClose);
		void settleQuota(permit, status, headers, complete);
	};
	const onEnd = () => done(true),
		onError = () => done(false),
		onClose = () => done(body.readableEnded);
	body.once('end', onEnd);
	body.once('error', onError);
	body.once('close', onClose);
}

/** A quota lease per actual dispatched HTTP hop, including SDK retries and
 * undici redirects. Preserve either undici handler ABI and backpressure callbacks. */
function createGovernedQuotaInterceptor(): Dispatcher.DispatcherComposeInterceptor {
	return (dispatch) => (opts, handler) => {
		if (!outboundQuotaConfigured()) return dispatch(opts, handler);
		let url: URL;
		try {
			url = resolveTargetUrl(opts);
		} catch (error) {
			failDispatch(handler, ensureError(error));
			return true;
		}
		if (!matchesOutboundQuota(url.origin)) return dispatch(opts, handler);
		if ('upgrade' in opts && opts.upgrade) {
			failDispatch(handler, Error('Connection upgrade is not supported on a governed origin.'));
			return true;
		}
		const signal = 'signal' in opts && opts.signal instanceof AbortSignal ? opts.signal : undefined;
		void (async () => {
			let permit: OutboundQuotaPermit | null = null;
			try {
				permit = await beginOutboundQuota(url.origin, opts.headers, undefined, signal);
				if (!permit) throw Error('Configured quota permit missing.');
				if (signal?.aborted) throw Error('Outbound request aborted before dispatch.');
				const scoped = permit;
				let status: number | undefined,
					headers: unknown,
					finished = false;
				let observed: Promise<void> = Promise.resolve();
				const finish = (complete: boolean) => {
					if (finished) return;
					finished = true;
					void observed.then(async () => await settleQuota(scoped, status, headers, complete));
				};
				const wrapped = new Proxy(handler, {
					get(target, property) {
						const original: unknown = Reflect.get(target, property, target);
						if (typeof original !== 'function') return original;
						return (...args: unknown[]) => {
							if (property === 'onResponseStart' || property === 'onHeaders') {
								const code = args[property === 'onResponseStart' ? 1 : 0];
								if (
									typeof code === 'number' &&
									Number.isInteger(code) &&
									code >= 200 &&
									code <= 599
								) {
									status = code;
									headers = args[property === 'onResponseStart' ? 2 : 1];
									if (code === 429) observed = observeQuotaHeaders(scoped, code, headers);
								}
							}
							if (property === 'onResponseEnd' || property === 'onComplete')
								finish(status !== undefined);
							if (
								property === 'onResponseError' ||
								property === 'onError' ||
								property === 'onRequestUpgrade' ||
								property === 'onUpgrade'
							)
								finish(false);
							return Reflect.apply(original, target, args) as unknown;
						};
					},
				});
				dispatch(opts, wrapped);
			} catch (error) {
				if (permit) await settleQuota(permit, undefined, undefined, false);
				failDispatch(handler, ensureError(error));
			}
		})();
		return true;
	};
}
