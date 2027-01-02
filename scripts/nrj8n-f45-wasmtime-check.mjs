import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const {
	PureWasmtimeRunner,
	validatePureWasm,
	WasmProcessError,
} = require('../packages/core/dist/prod-batch-9/features/r03-f45-wasm-policy.js');
const [path, sha256] = process.argv.slice(2);
assert(path && sha256, 'Provide verified Wasmtime binary and SHA-256');
assert.equal(
	createHash('sha256')
		.update(await readFile(path))
		.digest('hex'),
	sha256,
);
const hex = (s) => Buffer.from(s.replaceAll(' ', ''), 'hex');
const add = hex(
	'0061736d01000000 01060160017f017f 03020100 0707010372756e0000 0a09010700200041016a0b',
);
const loop = hex(
	'0061736d01000000 01060160017f017f 03020100 0707010372756e0000 0a0b01090003400c000b41000b',
);
const grow = hex(
	'0061736d01000000 01060160017f017f 03020100 050401010101 0707010372756e0000 0a08010600410140000b',
);
const imports = hex('0061736d01000000 020101'),
	start = hex('0061736d01000000 080100'),
	unbounded = hex('0061736d01000000 0503010001');
const limits = { memoryLimitMb: 16, fuel: 10000, wallMs: 5000 },
	runner = new PureWasmtimeRunner({ path, sha256 });
for (const b of [imports, start, unbounded]) assert.throws(() => validatePureWasm(b, limits));
const elapsed = [];
for (let i = 0; i < 10; i++) {
	const r = await runner.execute(add, i, limits);
	assert.equal(r.value, i + 1);
	elapsed.push(r.elapsedMs);
}
await assert.rejects(runner.execute(loop, 0, limits), WasmProcessError);
await assert.rejects(runner.execute(grow, 0, limits), WasmProcessError);
const controller = new AbortController();
controller.abort();
await assert.rejects(runner.execute(add, 0, limits, controller.signal));
elapsed.sort((a, b) => a - b);
console.log(
	JSON.stringify({
		runtime: 'Wasmtime 52.0.1 actual pinned binary',
		successfulRuns: 10,
		deniedFixtures: 6,
		p95ProcessMs: elapsed[9],
		maxProcessMs: Math.max(...elapsed),
		notGlobalColdStartSla: true,
	}),
);
