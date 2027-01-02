import { parentPort, workerData } from 'node:worker_threads';
type ImportDescriptor = { module: string; name: string; kind: string };
type ExportDescriptor = { name: string; kind: string };
type WasmNamespace = {
	Module: {
		new (bytes: Uint8Array): unknown;
		imports(module: unknown): ImportDescriptor[];
		exports(module: unknown): ExportDescriptor[];
	};
	Instance: new (
		module: unknown,
		imports: Record<string, Record<string, (...args: number[]) => number | undefined>>,
	) => { exports: Record<string, unknown> };
};
// The only executable plugin material is native WebAssembly. No WASI, JS eval,
// filesystem, network, arbitrary imports, shared memory or host callbacks.
const wasm = (globalThis as unknown as { WebAssembly: WasmNamespace }).WebAssembly;
try {
	const data = workerData as {
		bytes: Uint8Array;
		input: Uint8Array;
		readAllowed: boolean;
		outputAllowed: boolean;
		validateOnly: boolean;
	};
	const mod = new wasm.Module(data.bytes),
		output: number[] = [];
	const permitted = new Set<string>();
	if (data.readAllowed) {
		permitted.add('input_len');
		permitted.add('input_byte');
	}
	if (data.outputAllowed) permitted.add('emit_byte');
	for (const v of wasm.Module.imports(mod))
		if (v.module !== 'nrj8n' || v.kind !== 'function' || !permitted.has(v.name))
			throw Error('Forbidden WASM import.');
	const exported = wasm.Module.exports(mod);
	if (
		!exported.some((e) => e.name === 'hook' && e.kind === 'function') ||
		exported.some((e) => e.name !== 'hook' && !(e.name === 'memory' && e.kind === 'memory'))
	)
		throw Error('Invalid hook export.');
	{
		const host: Record<string, (...a: number[]) => number | undefined> = {};
		if (data.readAllowed) {
			host.input_len = () => data.input.length;
			host.input_byte = (i: number) => {
				if (!Number.isInteger(i) || i < 0 || i >= data.input.length)
					throw Error('Input index out of bounds.');
				return data.input[i];
			};
		}
		if (data.outputAllowed)
			host.emit_byte = (n: number) => {
				if (!Number.isInteger(n) || n < 0 || n > 255 || output.length >= 65536)
					throw Error('Output byte budget exceeded.');
				output.push(n);
				return undefined;
			};
		const instance = new wasm.Instance(mod, { nrj8n: host }),
			hook = instance.exports.hook;
		if (typeof hook !== 'function' || hook.length !== 0) throw Error('Invalid hook ABI.');
		if (!data.validateOnly && (hook as () => unknown)() !== 0)
			throw Error('Hook did not complete with success status.');
	}
	parentPort?.postMessage({ ok: true, output: Uint8Array.from(output) });
} catch {
	parentPort?.postMessage({ ok: false });
}
