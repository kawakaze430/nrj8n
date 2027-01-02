import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { canonicalNrj8nJson, type Nrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export const EDGE_MAX_BYTES = 262144;
export const edgeDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
const hex = /^[a-f0-9]{64}$/;
function checkJson(value: unknown, depth = 0, counter = { nodes: 0, bytes: 0 }) {
	if (depth > 24 || ++counter.nodes > 10000) throw RangeError('Edge JSON complexity exceeded.');
	if (value === null || typeof value === 'boolean') return;
	if (
		typeof value === 'number' &&
		Number.isFinite(value) &&
		(!Number.isInteger(value) || Number.isSafeInteger(value))
	)
		return;
	if (typeof value === 'string') {
		counter.bytes += Buffer.byteLength(value);
		if (counter.bytes > EDGE_MAX_BYTES) throw RangeError('Edge JSON byte limit exceeded.');
		return;
	}
	if (Array.isArray(value)) {
		for (let i = 0; i < value.length; i++) {
			const d = Object.getOwnPropertyDescriptor(value, i);
			if (!d || !('value' in d)) throw Error('Sparse/accessor JSON array.');
			checkJson(d.value, depth + 1, counter);
		}
		return;
	}
	checkObject(value, depth, counter);
}
function checkObject(value: unknown, depth: number, counter: { nodes: number; bytes: number }) {
	if (
		!value ||
		typeof value !== 'object' ||
		(Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)
	)
		throw Error('Edge value must be plain JSON.');
	for (const key of Object.keys(value)) {
		if (['__proto__', 'constructor', 'prototype'].includes(key) || key.length > 128)
			throw Error('Unsafe JSON key.');
		const d = Object.getOwnPropertyDescriptor(value, key);
		if (!d || !('value' in d)) throw Error('JSON accessor prohibited.');
		counter.bytes += Buffer.byteLength(key);
		if (counter.bytes > EDGE_MAX_BYTES) throw RangeError('Edge JSON byte limit exceeded.');
		checkJson(d.value, depth + 1, counter);
	}
}
export function canonicalEdgeValue(value: unknown) {
	checkJson(value);
	const raw = canonicalNrj8nJson(value);
	if (Buffer.byteLength(raw) > EDGE_MAX_BYTES) throw RangeError('Edge value exceeds 256 KiB.');
	return raw;
}
type Entry = { sealed: string; size: number; expiry: number };
export class BoundedEdgeLru {
	private readonly entries = new Map<string, Entry>();
	private used = 0;
	constructor(
		private readonly maxEntries = 512,
		private readonly maxBytes = 4 * 1024 * 1024,
	) {
		if (
			!Number.isSafeInteger(maxEntries) ||
			maxEntries < 1 ||
			maxEntries > 4096 ||
			!Number.isSafeInteger(maxBytes) ||
			maxBytes < 1024 ||
			maxBytes > 64 * 1024 * 1024
		)
			throw RangeError('Invalid LRU limits.');
	}
	delete(key: string) {
		const old = this.entries.get(key);
		if (old) {
			this.used -= old.size;
			this.entries.delete(key);
		}
	}
	get(key: string, now = Date.now()) {
		const entry = this.entries.get(key);
		if (!entry) return null;
		if (entry.expiry <= now) {
			this.delete(key);
			return null;
		}
		this.entries.delete(key);
		this.entries.set(key, entry);
		return entry.sealed;
	}
	set(key: string, sealed: string, expiry: number, now = Date.now()) {
		const size = Buffer.byteLength(sealed);
		this.delete(key);
		if (size > this.maxBytes || expiry <= now) return;
		while (this.entries.size >= this.maxEntries || this.used + size > this.maxBytes) {
			const first = this.entries.keys().next().value;
			if (first === undefined) break;
			this.delete(first);
		}
		this.entries.set(key, { sealed, expiry, size });
		this.used += size;
	}
	stats() {
		return { entries: this.entries.size, bytes: this.used };
	}
}
export function sealEdgeValue(key: string, raw: string, expiresAt: number, secret: Buffer) {
	if (
		!hex.test(key) ||
		!Buffer.isBuffer(secret) ||
		secret.length !== 32 ||
		!Number.isSafeInteger(expiresAt) ||
		Buffer.byteLength(raw) > EDGE_MAX_BYTES
	)
		throw Error('Invalid cache envelope.');
	const iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', secret, iv);
	cipher.setAAD(Buffer.from(key + ':' + expiresAt));
	const ciphertext = Buffer.concat([cipher.update(raw, 'utf8'), cipher.final()]);
	return [
		'v1',
		expiresAt,
		iv.toString('hex'),
		cipher.getAuthTag().toString('hex'),
		ciphertext.toString('base64url'),
	].join('.');
}
export function openEdgeValue(key: string, sealed: string, secret: Buffer, now = Date.now()) {
	try {
		if (
			!hex.test(key) ||
			typeof sealed !== 'string' ||
			sealed.length > 350000 ||
			!Buffer.isBuffer(secret) ||
			secret.length !== 32
		)
			return null;
		const parts = sealed.split('.');
		if (
			parts.length !== 5 ||
			parts[0] !== 'v1' ||
			!/^\d{13}$/.test(parts[1]) ||
			!/^[a-f0-9]{24}$/.test(parts[2]) ||
			!/^[a-f0-9]{32}$/.test(parts[3]) ||
			!/^[A-Za-z0-9_-]+$/.test(parts[4])
		)
			return null;
		const expiry = Number(parts[1]);
		if (!Number.isSafeInteger(expiry) || expiry <= now || expiry > now + 3600000) return null;
		const encrypted = Buffer.from(parts[4], 'base64url');
		if (encrypted.toString('base64url') !== parts[4]) return null;
		const decipher = createDecipheriv('aes-256-gcm', secret, Buffer.from(parts[2], 'hex'));
		decipher.setAAD(Buffer.from(key + ':' + expiry));
		decipher.setAuthTag(Buffer.from(parts[3], 'hex'));
		const raw = new TextDecoder('utf-8', { fatal: true }).decode(
				Buffer.concat([decipher.update(encrypted), decipher.final()]),
			),
			value = JSON.parse(raw);
		if (canonicalEdgeValue(value) !== raw) return null;
		return { raw, expiry };
	} catch {
		return null;
	}
}
export interface EdgeRemoteCache {
	read(key: string): Promise<string | null>;
	write(key: string, sealed: string, ttlMs: number): Promise<void>;
}
type Result = {
	raw: string;
	source: 'local' | 'redis' | 'origin' | 'coalesced';
	remoteDegraded: boolean;
};
type Options = {
	ttlMs: number;
	authExpiresAt: number;
	cacheable: boolean;
	useRemote: boolean;
	signal?: AbortSignal;
};
function abortError() {
	return new Error('Edge request cancelled or timed out.');
}
export async function waitEdgeAbort<T>(work: Promise<T>, signal?: AbortSignal): Promise<T> {
	if (!signal) return await work;
	if (signal.aborted) throw abortError();
	let cancel: () => void = () => {};
	const aborted = new Promise<never>((_, reject) => {
		cancel = () => reject(abortError());
		signal.addEventListener('abort', cancel, { once: true });
	});
	try {
		return await Promise.race([work, aborted]);
	} finally {
		signal.removeEventListener('abort', cancel);
	}
}
async function deadline<T>(work: Promise<T>, ms: number) {
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			work,
			new Promise<never>((_, reject) => {
				timer = setTimeout(() => reject(abortError()), ms);
			}),
		]);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}
export class EdgeCacheRuntime {
	private readonly flights = new Map<string, Promise<Result>>();
	private readonly key: Buffer;
	constructor(
		secret: Buffer,
		private readonly remote?: EdgeRemoteCache,
		private readonly local = new BoundedEdgeLru(),
		private readonly timeoutMs = 5000,
		private readonly maxFlights = 128,
	) {
		if (
			!Buffer.isBuffer(secret) ||
			secret.length !== 32 ||
			!Number.isSafeInteger(timeoutMs) ||
			timeoutMs < 1 ||
			timeoutMs > 30000 ||
			!Number.isSafeInteger(maxFlights) ||
			maxFlights < 1 ||
			maxFlights > 512
		)
			throw Error('Invalid edge runtime limits.');
		this.key = Buffer.from(secret);
	}
	async read(key: string, load: (signal: AbortSignal) => Promise<unknown>, options: Options) {
		if (
			!hex.test(key) ||
			!Number.isSafeInteger(options.ttlMs) ||
			options.ttlMs < 1 ||
			options.ttlMs > 3600000 ||
			!Number.isSafeInteger(options.authExpiresAt) ||
			options.authExpiresAt <= Date.now() ||
			options.signal?.aborted
		)
			throw abortError();
		const flightKey = options.cacheable ? key : randomUUID(),
			found = this.flights.get(flightKey);
		if (found) {
			const result = await waitEdgeAbort(found, options.signal);
			if (Date.now() >= options.authExpiresAt || options.signal?.aborted) throw abortError();
			return {
				...result,
				value: JSON.parse(result.raw) as Nrj8nJson,
				source: 'coalesced' as const,
			};
		}
		if (this.flights.size >= this.maxFlights) throw Error('Edge request capacity exhausted.');
		const controller = new AbortController();
		let timer: ReturnType<typeof setTimeout> | undefined;
		const work = Promise.resolve().then(
			async () => await this.resolve(key, load, options, controller.signal),
		);
		const timed = Promise.race([
			work,
			new Promise<never>((_, reject) => {
				timer = setTimeout(() => {
					controller.abort();
					reject(abortError());
				}, this.timeoutMs);
			}),
		]);
		this.flights.set(flightKey, timed);
		void timed.catch(() => {});
		const cleanup = () => {
			if (timer !== undefined) clearTimeout(timer);
			if (this.flights.get(flightKey) === timed) this.flights.delete(flightKey);
		};
		void work.then(cleanup, cleanup); // Retain work capacity until a misbehaving origin really settles.
		const result = await waitEdgeAbort(timed, options.signal);
		if (Date.now() >= options.authExpiresAt || options.signal?.aborted) throw abortError();
		return { ...result, value: JSON.parse(result.raw) as Nrj8nJson };
	}
	private async resolve(
		key: string,
		load: (signal: AbortSignal) => Promise<unknown>,
		o: Options,
		signal: AbortSignal,
	): Promise<Result> {
		let remoteDegraded = false;
		if (o.cacheable) {
			const local = this.local.get(key);
			if (local) {
				const opened = openEdgeValue(key, local, this.key);
				if (opened) return { raw: opened.raw, source: 'local', remoteDegraded: false };
				this.local.delete(key);
			}
			if (o.useRemote) {
				if (!this.remote) remoteDegraded = true;
				else
					try {
						const value = await deadline(this.remote.read(key), 150);
						if (value) {
							const opened = openEdgeValue(key, value, this.key);
							if (opened) {
								this.local.set(key, value, Math.min(opened.expiry, o.authExpiresAt));
								return { raw: opened.raw, source: 'redis', remoteDegraded: false };
							}
							remoteDegraded = true;
						}
					} catch {
						remoteDegraded = true;
					}
			}
		}
		if (signal.aborted) throw abortError();
		const started = performance.now(),
			raw = canonicalEdgeValue(await load(signal));
		if (signal.aborted || Date.now() >= o.authExpiresAt) throw abortError();
		if (o.cacheable) {
			const elapsed = performance.now() - started,
				ttl = Math.min(
					o.ttlMs,
					Math.max(1, Math.round(o.ttlMs * (elapsed >= 50 ? 1 : 0.5))),
					o.authExpiresAt - Date.now(),
				);
			if (ttl > 0) {
				const expiry = Date.now() + ttl,
					sealed = sealEdgeValue(key, raw, expiry, this.key);
				this.local.set(key, sealed, expiry);
				if (o.useRemote && this.remote) {
					try {
						await deadline(this.remote.write(key, sealed, ttl), 150);
					} catch {
						remoteDegraded = true;
					}
				}
			}
		}
		return { raw, source: 'origin', remoteDegraded };
	}
	stats() {
		return { ...this.local.stats(), flights: this.flights.size };
	}
}
export function computeLatencyReductionPercent(baseline: number, optimized: number) {
	if (!Number.isFinite(baseline) || !Number.isFinite(optimized) || baseline <= 0 || optimized < 0)
		return 0;
	return Math.round(((baseline - optimized) / baseline) * 10000) / 100;
}
export function edgeP95(samples: readonly number[]) {
	if (!samples.length || samples.length > 1000 || samples.some((v) => !Number.isFinite(v) || v < 0))
		throw RangeError('Invalid measured sample set.');
	const sorted = [...samples].sort((a, b) => a - b);
	return sorted[Math.ceil(0.95 * sorted.length) - 1];
}
export function formatEdgeSseFrame(event: 'data' | 'done', data: unknown) {
	if (!['data', 'done'].includes(event)) throw Error('Invalid SSE event.');
	return 'event: ' + event + '\ndata: ' + canonicalEdgeValue(data) + '\n\n';
}
export async function* streamEdgeFrames(
	open: (signal: AbortSignal) => AsyncIterable<unknown>,
	signal?: AbortSignal,
) {
	const controller = new AbortController(),
		cancel = () => controller.abort();
	if (signal?.aborted) throw abortError();
	signal?.addEventListener('abort', cancel, { once: true });
	const timer = setTimeout(cancel, 15000);
	let iterator: AsyncIterator<unknown> | undefined;
	try {
		iterator = open(controller.signal)[Symbol.asyncIterator]();
		let bytes = 0,
			count = 0;
		while (true) {
			if (controller.signal.aborted) throw abortError();
			const next = await waitEdgeAbort(Promise.resolve(iterator.next()), controller.signal);
			if (next.done) break;
			const frame = formatEdgeSseFrame('data', next.value);
			bytes += Buffer.byteLength(frame);
			if (++count > 128 || bytes > 1048576) throw RangeError('Streaming response limit exceeded.');
			yield frame;
		}
		if (controller.signal.aborted) throw abortError();
		yield formatEdgeSseFrame('done', { chunks: count });
	} finally {
		clearTimeout(timer);
		signal?.removeEventListener('abort', cancel);
		controller.abort();
		if (iterator?.return)
			void Promise.resolve()
				.then(async () => await iterator?.return?.())
				.catch(() => {});
	}
}
