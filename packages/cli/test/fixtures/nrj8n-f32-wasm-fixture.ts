import { pluginDigest, type SignedPluginManifest, type PluginCapability } from 'n8n-core';
const leb = (n: number) => {
	const out: number[] = [];
	do {
		const v = n & 127;
		n >>>= 7;
		out.push(v | (n ? 128 : 0));
	} while (n);
	return out;
};
const signed = (n: number) => {
	const out: number[] = [];
	while (n >= 64) {
		out.push((n & 127) | 128);
		n >>>= 7;
	}
	out.push(n);
	return out;
};
const name = (s: string) => [...leb(Buffer.byteLength(s)), ...Buffer.from(s)];
const section = (id: number, bytes: number[]) => [id, ...leb(bytes.length), ...bytes];
export function pluginWasmFixture(
	effect: unknown,
	options: { forbidden?: boolean; loop?: boolean; unbounded?: boolean } = {},
) {
	const types = section(1, [2, 0x60, 1, 0x7f, 0, 0x60, 0, 1, 0x7f]);
	const imports = section(2, [
		1,
		...name(options.forbidden ? 'wasi_snapshot_preview1' : 'nrj8n'),
		...name(options.forbidden ? 'fd_write' : 'emit_byte'),
		0,
		0,
	]);
	const funcs = section(3, [1, 1]),
		memory = section(5, options.unbounded ? [1, 0, 1] : [1, 1, 1, 1]),
		exp = section(7, [1, ...name('hook'), 0, 1]);
	const code: number[] = [0];
	if (options.loop) code.push(0x03, 0x40, 0x0c, 0, 0x0b);
	else
		for (const b of Buffer.from(JSON.stringify(effect), 'utf8'))
			code.push(0x41, ...signed(b), 0x10, 0);
	code.push(0x41, 0, 0x0b);
	return Buffer.from([
		0,
		97,
		115,
		109,
		1,
		0,
		0,
		0,
		...types,
		...imports,
		...funcs,
		...memory,
		...exp,
		...section(10, [1, ...leb(code.length), ...code]),
	]);
}
export function pluginManifestFixture(
	bytes: Buffer,
	capabilities: PluginCapability[],
): SignedPluginManifest {
	return {
		abi: 'nrj8n-hook-v1',
		pluginId: 'fixture-plugin',
		pluginVersion: '1.0.0',
		hookPoint: 'before-execute',
		capabilities: [...capabilities].sort(),
		wasmDigest: pluginDigest(bytes),
		wasmSize: bytes.length,
		publisherKeyId: 'publisher',
		memoryLimitMb: 1,
		timeoutMs: 1000,
	};
}
