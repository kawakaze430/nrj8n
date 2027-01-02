// Reproducible synthetic 5GB benchmark; no real customer data or external storage.
// Run with Node 24+: node packages/core/scripts/nrj8n-f62-stream-benchmark.mjs
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';

if (process.argv[2] === '--worker') {
	const { streamBatches } = await import(pathToFileURL(process.argv[3]).href);
	const row = 'x'.repeat(248) + ',\n';
	const chunk = Buffer.from(row.repeat(1000));
	const iterations = 20000;
	const expected = iterations * chunk.length;
	const h = createHash('sha256');
	for (let i = 0; i < iterations; i++) h.update(chunk);
	const hash = h.digest('hex');
	let count = 0;
	let batches = 0;
	const source = (async function* () {
		for (let i = 0; i < iterations; i++) yield chunk;
	})();
	const started = performance.now();
	const result = await streamBatches(source, 'csv', expected, hash, 256, async (batch) => {
		assert.ok(batch.rows.length <= 256);
		count += batch.rows.length;
		batches++;
	});
	assert.equal(result.bytes, 5000000000);
	assert.equal(result.rows, 20000000);
	assert.equal(count, result.rows);
	assert.equal(result.sourceDigest, hash);
	console.log(
		JSON.stringify({
			bytes: result.bytes,
			rows: result.rows,
			batches,
			peakSampledRssMiB: result.peakProcessRssBytes / 1048576,
			maxProcessRssMiB: process.resourceUsage().maxRSS / 1024,
			elapsedSeconds: (performance.now() - started) / 1000,
		}),
	);
} else {
	// Transpile in the parent so the worker RSS excludes the TypeScript parser.
	const { stripTypeScriptTypes } = await import('node:module');
	const dir = mkdtempSync(join(tmpdir(), 'nrj8n-f62-'));
	try {
		const module = join(dir, 'stream-engine.mjs');
		const source = readFileSync(
			new URL('../src/prod-batch-13/features/r03-f62-stream-engine.ts', import.meta.url),
			'utf8',
		);
		writeFileSync(module, stripTypeScriptTypes(source, { mode: 'transform' }));
		const run = spawnSync(
			process.execPath,
			[
				'--max-old-space-size=16',
				'--max-semi-space-size=1',
				'--optimize-for-size',
				fileURLToPath(import.meta.url),
				'--worker',
				module,
			],
			{ stdio: 'inherit' },
		);
		process.exitCode = run.status ?? 1;
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}
