import { createHash } from 'node:crypto';
import { readFile, mkdtemp, writeFile, rm, stat } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawn } from 'node:child_process';

export const WASMTIME_VERSION = '52.0.1';
const PAGE = 65536,
	MAX_MODULE_BYTES = 262144;
export class IsolationPolicyError extends Error {}
export class WasmProcessError extends IsolationPolicyError {
	constructor(
		message: string,
		readonly elapsedMs: number,
		readonly terminated: boolean,
	) {
		super(message);
	}
}
export interface WasmLimits {
	memoryLimitMb: number;
	fuel: number;
	wallMs: number;
}
function bounded(v: unknown, min: number, max: number): v is number {
	return typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
}
export function validateWasmLimits(l: WasmLimits) {
	if (
		!l ||
		Object.keys(l).sort().join(',') !== 'fuel,memoryLimitMb,wallMs' ||
		!bounded(l.memoryLimitMb, 16, 512) ||
		!bounded(l.fuel, 100, 50000000) ||
		!bounded(l.wallMs, 50, 30000)
	)
		throw new IsolationPolicyError('Invalid exact Wasmtime resource limits.');
	return l;
}
class Reader {
	private pos = 0;
	constructor(private readonly bytes: Uint8Array) {}
	get remaining() {
		return this.bytes.length - this.pos;
	}
	byte() {
		if (!this.remaining) throw new IsolationPolicyError('Truncated Wasm binary.');
		return this.bytes[this.pos++];
	}
	u32() {
		let value = 0;
		for (let i = 0; i < 5; i++) {
			const b = this.byte();
			if (i === 4 && (b & 0xf0) !== 0) throw new IsolationPolicyError('Wasm u32 overflow.');
			value += (b & 127) * 2 ** (7 * i);
			if ((b & 128) === 0) return value;
		}
		throw new IsolationPolicyError('Wasm u32 overflow.');
	}
	section(size: number) {
		if (!bounded(size, 0, this.remaining))
			throw new IsolationPolicyError('Malformed Wasm section length.');
		const r = new Reader(this.bytes.subarray(this.pos, this.pos + size));
		this.pos += size;
		return r;
	}
	name() {
		const size = this.u32(),
			r = this.section(size);
		if (size > 128) throw new IsolationPolicyError('Wasm export name too long.');
		let bytes = '';
		while (r.remaining) bytes += String.fromCharCode(r.byte());
		return bytes;
	}
	finish() {
		if (this.remaining !== 0) throw new IsolationPolicyError('Malformed Wasm section.');
	}
}
/** Restrict to an import-free, start-free core module with an i32 -> i32
 * scalar function. Reject WASI, host imports, shared memory and tables before
 * Wasmtime receives untrusted bytes. The engine still performs full validation. */
type WasmSignature = { params: number[]; results: number[] };
function vector(r: Reader, max: number) {
	const count = r.u32();
	if (count > max) throw new IsolationPolicyError('Wasm vector exceeds policy.');
	return count;
}
function val(r: Reader) {
	const b = r.byte();
	if (![0x7f, 0x7e, 0x7d, 0x7c].includes(b))
		throw new IsolationPolicyError('Only numeric Wasm value types supported.');
	return b;
}
function readTypes(r: Reader, signatures: WasmSignature[]) {
	for (let i = 0, n = vector(r, 1024); i < n; i++) {
		if (r.byte() !== 0x60) throw new IsolationPolicyError('Only core function types supported.');
		const params = Array.from({ length: vector(r, 32) }, () => val(r)),
			results = Array.from({ length: vector(r, 1) }, () => val(r));
		signatures.push({ params, results });
	}
	r.finish();
}
function readMemory(r: Reader, limits: WasmLimits) {
	let memoryPages = 0;
	const count = vector(r, 1);
	if (count === 1) {
		if (r.u32() !== 1)
			throw new IsolationPolicyError('Wasm memory needs an explicit non-shared 32-bit maximum.');
		const initial = r.u32(),
			max = r.u32();
		if (initial > max || max > (limits.memoryLimitMb * 1024 * 1024) / PAGE)
			throw new IsolationPolicyError('Wasm memory exceeds tenant cap.');
		memoryPages = max;
	}
	r.finish();
	return memoryPages;
}
function readExports(r: Reader) {
	let runIndex: number | undefined;
	for (let i = 0, n = vector(r, 2); i < n; i++) {
		const name = r.name(),
			kind = r.byte(),
			index = r.u32();
		if (name === 'run' && kind === 0 && runIndex === undefined) runIndex = index;
		else if (name !== 'memory' || kind !== 2 || index !== 0)
			throw new IsolationPolicyError('Unexpected Wasm export.');
	}
	r.finish();
	return runIndex;
}
function readSections(root: Reader, limits: WasmLimits) {
	const seen = new Set<number>(),
		signatures: WasmSignature[] = [],
		functions: number[] = [];
	let runIndex: number | undefined,
		memoryPages = 0,
		codes: number | undefined,
		lastRank = 0;
	while (root.remaining) {
		const id = root.byte(),
			r = root.section(root.u32());
		if (id === 0) continue;
		const rank = id === 12 ? 9.5 : id;
		if (id > 12 || seen.has(id) || rank <= lastRank)
			throw new IsolationPolicyError('Unexpected, duplicate or out-of-order core Wasm section.');
		seen.add(id);
		lastRank = rank;
		switch (id) {
			case 1:
				readTypes(r, signatures);
				break;
			case 2:
				if (vector(r, 0) !== 0) throw new IsolationPolicyError('Host imports forbidden.');
				r.finish();
				break;
			case 3:
				for (let i = 0, n = vector(r, 1024); i < n; i++) functions.push(r.u32());
				r.finish();
				break;
			case 4:
				if (vector(r, 0) !== 0) throw new IsolationPolicyError('Wasm tables forbidden.');
				r.finish();
				break;
			case 5:
				memoryPages = readMemory(r, limits);
				break;
			case 7:
				runIndex = readExports(r);
				break;
			case 8:
				throw new IsolationPolicyError('Wasm start function forbidden.');
			case 9:
				if (vector(r, 0) !== 0) throw new IsolationPolicyError('Wasm element tables forbidden.');
				r.finish();
				break;
			case 10:
				codes = vector(r, 1024);
				for (let i = 0; i < codes; i++) r.section(r.u32());
				r.finish();
				break;
			default:
				break;
		}
	}
	return { runIndex, memoryPages, codes, signatures, functions };
}
export function validatePureWasm(bytes: Uint8Array, limits: WasmLimits) {
	validateWasmLimits(limits);
	if (
		!(bytes instanceof Uint8Array) ||
		bytes.length < 8 ||
		bytes.length > MAX_MODULE_BYTES ||
		!Buffer.from(bytes.subarray(0, 8)).equals(Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]))
	)
		throw new IsolationPolicyError('Expected bounded binary core Wasm module.');
	const { runIndex, memoryPages, codes, signatures, functions } = readSections(
		new Reader(bytes.subarray(8)),
		limits,
	);
	if (
		runIndex === undefined ||
		codes !== functions.length ||
		functions.some((index) => index >= signatures.length)
	)
		throw new IsolationPolicyError('Missing or malformed Wasm run export.');
	const sig = signatures[functions[runIndex]];
	if (
		!sig ||
		sig.params.length !== 1 ||
		sig.params[0] !== 0x7f ||
		sig.results.length !== 1 ||
		sig.results[0] !== 0x7f
	)
		throw new IsolationPolicyError('Wasm run ABI must be (i32) -> i32.');
	return { moduleDigest: createHash('sha256').update(bytes).digest('hex'), memoryPages };
}
export type PureWasmResult = {
	value: number;
	elapsedMs: number;
	moduleDigest: string;
	runtimeVersion: string;
};
export interface WasmtimeBinary {
	path: string;
	sha256: string;
}
export class PureWasmtimeRunner {
	constructor(private readonly binary: WasmtimeBinary) {}
	private async verifyBinary() {
		if (!isAbsolute(this.binary.path) || !/^[a-f0-9]{64}$/.test(this.binary.sha256))
			throw new IsolationPolicyError('Pinned absolute Wasmtime binary required.');
		const info = await stat(this.binary.path);
		if (!info.isFile() || info.size > 128 * 1024 * 1024)
			throw new IsolationPolicyError('Unexpected Wasmtime binary.');
		if (
			createHash('sha256')
				.update(await readFile(this.binary.path))
				.digest('hex') !== this.binary.sha256
		)
			throw new IsolationPolicyError('Wasmtime binary checksum mismatch.');
	}
	private async command(args: string[], cwd: string, wallMs: number, signal?: AbortSignal) {
		if (signal?.aborted) throw new IsolationPolicyError('Sandbox request cancelled.');
		return await new Promise<{ stdout: string; stderr: string; elapsedMs: number }>(
			(resolve, reject) => {
				const started = performance.now(),
					proc = spawn(this.binary.path, args, {
						cwd,
						env: { HOME: cwd, TMPDIR: cwd, LANG: 'C' },
						shell: false,
						stdio: ['ignore', 'pipe', 'pipe'],
					});
				let done = false,
					stdout = '',
					stderr = '',
					size = 0,
					reason: string | null = null;
				const stop = (message: string) => {
					if (reason === null) reason = message;
					proc.kill('SIGKILL');
				};
				const aborted = () => stop('Sandbox request cancelled.');
				const timer = setTimeout(() => stop('Sandbox wall deadline exceeded.'), wallMs);
				signal?.addEventListener('abort', aborted, { once: true });
				if (signal?.aborted) aborted();
				const collect = (data: Buffer, stream: 'out' | 'err') => {
					size += data.length;
					if (size > 8192) {
						stop('Sandbox output exceeds bound.');
						return;
					}
					if (stream === 'out') stdout += data.toString('utf8');
					else stderr += data.toString('utf8');
				};
				proc.stdout.on('data', (data: Buffer) => collect(data, 'out'));
				proc.stderr.on('data', (data: Buffer) => collect(data, 'err'));
				const finish = () => {
					if (done) return false;
					done = true;
					clearTimeout(timer);
					signal?.removeEventListener('abort', aborted);
					return true;
				};
				proc.once('error', () => {
					if (finish()) reject(new IsolationPolicyError('Pinned Wasmtime process unavailable.'));
				});
				proc.once('close', (code) => {
					if (!finish()) return;
					if (reason || code !== 0)
						reject(
							new WasmProcessError(
								reason ?? 'Wasmtime trap or validation failure.',
								performance.now() - started,
								reason !== null,
							),
						);
					else resolve({ stdout, stderr, elapsedMs: performance.now() - started });
				});
			},
		);
	}
	async execute(
		bytes: Uint8Array,
		input: number,
		limits: WasmLimits,
		signal?: AbortSignal,
	): Promise<PureWasmResult> {
		if (!bounded(input, -2147483648, 2147483647))
			throw new IsolationPolicyError('Expected signed i32 scalar input.');
		const verified = validatePureWasm(bytes, limits);
		await this.verifyBinary();
		const directory = await mkdtemp(join(tmpdir(), 'nrj8n-wasm-'));
		try {
			const version = await this.command(['--version'], directory, 2000, signal).catch(() => {
				throw new IsolationPolicyError('Pinned Wasmtime version unavailable.');
			});
			if (!version.stdout.trim().startsWith('wasmtime ' + WASMTIME_VERSION + ' '))
				throw new IsolationPolicyError('Wasmtime version not approved.');
			const path = join(directory, 'module.wasm');
			await writeFile(path, bytes, { mode: 0o600, flag: 'wx' });
			const result = await this.command(
				[
					'run',
					'-C',
					'cache=n',
					'-C',
					'parallel-compilation=n',
					'-W',
					'fuel=' + limits.fuel,
					'-W',
					'max-memory-size=' + limits.memoryLimitMb * 1024 * 1024,
					'-W',
					'max-instances=1',
					'-W',
					'max-memories=1',
					'-W',
					'max-tables=0',
					'-W',
					'trap-on-grow-failure=y',
					'-W',
					'threads=n',
					'-W',
					'memory64=n',
					'-W',
					'multi-memory=n',
					'--invoke',
					'run',
					path,
					String(input),
				],
				directory,
				limits.wallMs,
				signal,
			);
			const raw = result.stdout.trim();
			if (!/^-?(0|[1-9][0-9]*)$/.test(raw) || !bounded(Number(raw), -2147483648, 2147483647))
				throw new IsolationPolicyError('Unexpected scalar Wasmtime result.');
			return {
				value: Number(raw),
				elapsedMs: result.elapsedMs,
				moduleDigest: verified.moduleDigest,
				runtimeVersion: WASMTIME_VERSION,
			};
		} finally {
			await rm(directory, { recursive: true, force: true });
		}
	}
}
