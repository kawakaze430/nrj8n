import assert from 'node:assert/strict';
import test from 'node:test';
import { runDeclarativePreview } from './run-preview.mjs';
import {
	replayDigest,
	sealPreviewPlan,
	openPreviewPlan,
} from '../../../packages/core/src/prod-batch-2/features/r03-f08-preview-engine.ts';
const input = { user: { flag: false, unused: 1 }, secret: 'private' };
const operations = [
	{ op: 'assert', path: ['user', 'flag'], value: false },
	{ op: 'set', path: ['user', 'flag'], value: true },
	{ op: 'remove', path: ['user', 'unused'] },
];
test('real fixed worker executes deterministic preview without changing input or exposing values', async () => {
	const first = await runDeclarativePreview({
		input,
		operations,
		memoryLimitMb: 64,
		timeoutMs: 3000,
	});
	const second = await runDeclarativePreview({
		input,
		operations,
		memoryLimitMb: 64,
		timeoutMs: 3000,
	});
	assert.deepEqual(first, second);
	assert.equal(first.outputDigest, replayDigest({ user: { flag: true }, secret: 'private' }));
	assert.deepEqual(first.changedPaths, ['user/flag', 'user/unused']);
	assert.equal(input.user.flag, false);
	assert.equal(JSON.stringify(first).includes('private'), false);
});
test('rejects unsafe paths, arbitrary code, failed assertions and real worker timeout', async () => {
	for (const ops of [
		[{ op: 'set', path: ['__proto__', 'bad'], value: true }],
		[{ op: 'eval', path: ['x'], value: 'process.exit()' }],
		[{ op: 'assert', path: ['user', 'flag'], value: true }],
	]) {
		await assert.rejects(
			runDeclarativePreview({ input, operations: ops, memoryLimitMb: 64, timeoutMs: 3000 }),
		);
	}
	await assert.rejects(
		runDeclarativePreview({ input, operations, memoryLimitMb: 64, timeoutMs: 1 }),
		/deadline/,
	);
	assert.equal({}.bad, undefined);
});
test('encrypted plan is bound to tenant, job and attempt version', () => {
	const k = 'ab'.repeat(32),
		blob = sealPreviewPlan(k, 'tenant', 'job', 2, operations);
	assert.deepEqual(openPreviewPlan(k, 'tenant', 'job', 2, blob), operations);
	assert.throws(() => openPreviewPlan(k, 'other', 'job', 2, blob));
	assert.throws(() => openPreviewPlan(k, 'tenant', 'job', 3, blob));
});
