import assert from 'node:assert/strict';
import test from 'node:test';
import { runDeclarativePreview } from './run-preview.mjs';
import {
	canonicalReplayJson,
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

test('bounds decoded execution graph, rejects cycles and prototype keys before worker allocation', async () => {
	const cyclic = { value: true };
	cyclic.self = cyclic;
	assert.throws(() => canonicalReplayJson(cyclic), /acyclic/);
	let deep = {};
	for (let index = 0; index < 66; index++) deep = { next: deep };
	assert.throws(() => canonicalReplayJson(deep), /structural/);
	let expanded = { value: 'a'.repeat(1024) };
	for (let index = 0; index < 10; index++) expanded = { a: expanded, b: expanded };
	assert.throws(() => canonicalReplayJson(expanded), /limit/);
	const shared = { value: 3 };
	assert.equal(canonicalReplayJson({ b: shared, a: shared }), '{"a":{"value":3},"b":{"value":3}}');
	assert.throws(() => canonicalReplayJson(JSON.parse('{"__proto__":{"unsafe":true}}')), /Unsafe/);
	const controller = new AbortController();
	controller.abort();
	await assert.rejects(
		runDeclarativePreview({
			input,
			operations,
			memoryLimitMb: 64,
			timeoutMs: 1000,
			signal: controller.signal,
		}),
		/aborted/,
	);
});
