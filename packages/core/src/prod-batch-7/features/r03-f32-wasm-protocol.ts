import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { Worker } from 'node:worker_threads';
import { resolve } from 'node:path';
import { existsSync } from 'node:fs';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export const PLUGIN_CAPABILITIES = [
	'workflow:read',
	'workflow:emit-event',
	'kv:tenant-scoped',
	'http:allowlisted',
	'ui:panel-slot',
] as const;
export type PluginCapability = (typeof PLUGIN_CAPABILITIES)[number];
export interface SignedPluginManifest {
	abi: 'nrj8n-hook-v1';
	pluginId: string;
	pluginVersion: string;
	hookPoint: 'before-execute' | 'after-execute' | 'on-webhook' | 'ui-toolbar';
	capabilities: PluginCapability[];
	wasmDigest: string;
	wasmSize: number;
	publisherKeyId: string;
	memoryLimitMb: number;
	timeoutMs: number;
}
export const pluginDigest = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
export const pluginScopeDigest = (v: unknown) =>
	pluginDigest(Buffer.from(canonicalNrj8nJson(v), 'utf8'));
const ref = /^[A-Za-z0-9_.:/-]{1,160}$/;
export function assertAllowedCapabilities(
	caps: readonly string[],
): asserts caps is PluginCapability[] {
	if (
		!Array.isArray(caps) ||
		caps.length < 1 ||
		caps.length > PLUGIN_CAPABILITIES.length ||
		new Set(caps).size !== caps.length ||
		caps.some((c) => !PLUGIN_CAPABILITIES.includes(c as PluginCapability))
	)
		throw Error('Forbidden or duplicate plugin capability.');
}
export function validatePluginManifest(raw: unknown) {
	if (
		!raw ||
		typeof raw !== 'object' ||
		Array.isArray(raw) ||
		Object.keys(raw).sort().join(',') !==
			'abi,capabilities,hookPoint,memoryLimitMb,pluginId,pluginVersion,publisherKeyId,timeoutMs,wasmDigest,wasmSize'
	)
		throw Error('Invalid exact plugin manifest.');
	const m = raw as SignedPluginManifest;
	if (
		m.abi !== 'nrj8n-hook-v1' ||
		typeof m.pluginId !== 'string' ||
		!/^[a-z0-9][a-z0-9._-]{2,127}$/.test(m.pluginId) ||
		typeof m.pluginVersion !== 'string' ||
		!/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(m.pluginVersion) ||
		m.pluginVersion.length > 32 ||
		!['before-execute', 'after-execute', 'on-webhook', 'ui-toolbar'].includes(m.hookPoint) ||
		!ref.test(m.publisherKeyId) ||
		!/^[a-f0-9]{64}$/.test(m.wasmDigest) ||
		!Number.isSafeInteger(m.wasmSize) ||
		m.wasmSize < 8 ||
		m.wasmSize > 1048576 ||
		!Number.isSafeInteger(m.memoryLimitMb) ||
		m.memoryLimitMb < 1 ||
		m.memoryLimitMb > 64 ||
		!Number.isSafeInteger(m.timeoutMs) ||
		m.timeoutMs < 100 ||
		m.timeoutMs > 2000
	)
		throw Error('Invalid signed plugin limits or scope.');
	assertAllowedCapabilities(m.capabilities);
	if (m.capabilities.join(',') !== [...m.capabilities].sort().join(','))
		throw Error('Capabilities must be ordered.');
	return m;
}
export function signPluginManifest(raw: unknown, key: KeyObject) {
	const m = validatePluginManifest(raw);
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid publisher key.');
	return sign(null, Buffer.from(canonicalNrj8nJson(['nrj8n-plugin-v1', m])), key).toString('hex');
}
export function verifyPluginManifest(raw: unknown, signature: string, key: KeyObject) {
	const m = validatePluginManifest(raw);
	if (
		typeof signature !== 'string' ||
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(
			null,
			Buffer.from(canonicalNrj8nJson(['nrj8n-plugin-v1', m])),
			key,
			Buffer.from(signature, 'hex'),
		)
	)
		throw Error('Invalid trusted publisher signature.');
	return m;
}
function leb(bytes: Buffer, at: number, end: number) {
	let value = 0;
	for (let n = 0; n < 5; n++) {
		if (at >= end) throw Error('Truncated WASM integer.');
		const byte = bytes[at++];
		if (n === 4 && (byte & 0xf0) !== 0) throw Error('Oversized WASM integer.');
		value += (byte & 0x7f) * 2 ** (7 * n);
		if ((byte & 0x80) === 0) return { value, at };
	}
	throw Error('Oversized WASM integer.');
}
/** Native WebAssembly validation still checks actual section/type/code validity.
 * This independent preflight restricts memory limits, tables and implicit code. */
export function inspectPluginWasm(bytes: Buffer, m: SignedPluginManifest) {
	if (
		!Buffer.isBuffer(bytes) ||
		bytes.length !== m.wasmSize ||
		bytes.length > 1048576 ||
		pluginDigest(bytes) !== m.wasmDigest ||
		bytes.subarray(0, 8).toString('hex') !== '0061736d01000000'
	)
		throw Error('WASM digest, size or version mismatch.');
	let at = 8;
	const seen = new Set<number>();
	while (at < bytes.length) {
		const id = bytes[at++],
			size = leb(bytes, at, bytes.length);
		at = size.at;
		const end = at + size.value;
		if (end > bytes.length || id > 12 || (id !== 0 && seen.has(id)))
			throw Error('Invalid WASM section boundary.');
		if (id !== 0) seen.add(id);
		if (id === 4 || id === 8 || id === 9)
			throw Error('Tables, start functions and indirect element dispatch are prohibited.');
		if (id === 5) {
			const count = leb(bytes, at, end);
			if (count.value > 1) throw Error('Multiple WASM memories prohibited.');
			if (count.value === 1) {
				const flags = leb(bytes, count.at, end);
				if (flags.value !== 1) throw Error('Explicit bounded nonshared 32-bit memory required.');
				const min = leb(bytes, flags.at, end),
					max = leb(bytes, min.at, end);
				if (max.at !== end || min.value > max.value || max.value > m.memoryLimitMb * 16)
					throw Error('WASM linear memory limit exceeded.');
			} else if (count.at !== end) throw Error('Invalid memory section.');
		}
		at = end;
	}
}
function jsonCheck(v: unknown, depth = 0, state = { nodes: 0, bytes: 0 }) {
	if (depth > 16 || ++state.nodes > 4096) throw Error('Hook JSON complexity exceeded.');
	if (v === null || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) return;
	if (typeof v === 'string') {
		state.bytes += Buffer.byteLength(v);
		if (state.bytes > 65536) throw Error('Hook JSON limit exceeded.');
		return;
	}
	if (Array.isArray(v)) {
		for (let i = 0; i < v.length; i++) {
			const d = Object.getOwnPropertyDescriptor(v, i);
			if (!d || !('value' in d)) throw Error('Sparse/accessor JSON.');
			jsonCheck(d.value, depth + 1, state);
		}
		return;
	}
	if (
		!v ||
		typeof v !== 'object' ||
		(Object.getPrototypeOf(v) !== Object.prototype && Object.getPrototypeOf(v) !== null)
	)
		throw Error('Hook JSON must be plain.');
	for (const k of Object.keys(v)) {
		if (['__proto__', 'constructor', 'prototype'].includes(k) || k.length > 128)
			throw Error('Unsafe hook JSON key.');
		state.bytes += Buffer.byteLength(k);
		const d = Object.getOwnPropertyDescriptor(v, k);
		if (!d || !('value' in d) || state.bytes > 65536) throw Error('Unsafe hook JSON.');
		jsonCheck(d.value, depth + 1, state);
	}
}
export function boundedHookJson(value: unknown) {
	jsonCheck(value);
	const json = canonicalNrj8nJson(value);
	if (Buffer.byteLength(json) > 65536) throw Error('Hook JSON limit exceeded.');
	return json;
}
export async function runPluginWasm(
	bytes: Buffer,
	m: SignedPluginManifest,
	input: unknown,
	validateOnly = false,
	trustedWorkerFile?: string,
) {
	inspectPluginWasm(bytes, m);
	const inputBytes = Buffer.from(boundedHookJson(input), 'utf8');
	const readAllowed =
			m.capabilities.includes('workflow:read') || m.capabilities.includes('kv:tenant-scoped'),
		outputAllowed = m.capabilities.some((c) => c !== 'workflow:read');
	const workerFile =
		trustedWorkerFile ??
		(existsSync(resolve(__dirname, 'r03-f32-wasm-worker.js'))
			? resolve(__dirname, 'r03-f32-wasm-worker.js')
			: resolve(__dirname, 'r03-f32-wasm-worker.ts'));
	const started = performance.now();
	return await new Promise<{ output: unknown; coldStartMs: number }>((resolveResult, reject) => {
		const w = new Worker(workerFile, {
			workerData: {
				bytes: Uint8Array.from(bytes),
				input: Uint8Array.from(inputBytes),
				readAllowed,
				outputAllowed,
				validateOnly,
			},
			execArgv: workerFile.endsWith('.ts') ? ['--experimental-transform-types'] : [],
			env: {},
			resourceLimits: { maxOldGenerationSizeMb: 64, maxYoungGenerationSizeMb: 16, stackSizeMb: 2 },
		});
		let done = false;
		const finish = (error?: Error, value?: { output: unknown; coldStartMs: number }) => {
			if (done) return;
			done = true;
			clearTimeout(timer);
			void w.terminate().catch(() => {});
			if (error) reject(error);
			else if (value) resolveResult(value);
			else reject(Error('Invalid sandbox completion.'));
		};
		const timer = setTimeout(() => finish(Error('WASM hook deadline exceeded.')), m.timeoutMs);
		w.on('error', () => finish(Error('WASM worker failed.')));
		w.on('exit', () => {
			if (!done) finish(Error('WASM worker exited without result.'));
		});
		w.once('message', (msg: unknown) => {
			if (!msg || typeof msg !== 'object' || !Object.is((msg as { ok?: boolean }).ok, true)) {
				finish(Error('WASM hook/import/limits rejected.'));
				return;
			}
			try {
				const raw = (msg as { output: unknown }).output;
				if (!(raw instanceof Uint8Array) || raw.length > 65536)
					throw Error('Invalid output bytes.');
				const text = new TextDecoder('utf-8', { fatal: true }).decode(raw),
					value = raw.length ? JSON.parse(text) : { effects: [] };
				boundedHookJson(value);
				finish(undefined, {
					output: value,
					coldStartMs: Math.max(0.001, performance.now() - started),
				});
			} catch {
				finish(Error('Invalid sandbox output JSON.'));
			}
		});
	});
}
