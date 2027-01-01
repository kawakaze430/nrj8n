import { Worker } from 'node:worker_threads';
import {
	canonicalReplayJson,
	parseReplayPlan,
} from '../../../packages/core/src/prod-batch-2/features/r03-f08-preview-engine.ts';

/** Executes a fixed, trusted JSON interpreter in a bounded worker. Not a
 * security boundary for arbitrary JavaScript, nor a hard OS-level CPU quota. */
export async function runDeclarativePreview({
	input,
	operations,
	memoryLimitMb,
	timeoutMs,
	signal,
}) {
	if (
		!Number.isSafeInteger(memoryLimitMb) ||
		memoryLimitMb < 32 ||
		memoryLimitMb > 256 ||
		!Number.isSafeInteger(timeoutMs) ||
		timeoutMs < 1 ||
		timeoutMs > 5000
	)
		throw new RangeError('Invalid preview worker limits.');
	const json = canonicalReplayJson(input);
	if (Buffer.byteLength(json, 'utf8') > 64 * 1024)
		throw new RangeError('Preview payload exceeds 64 KiB.');
	const plan = parseReplayPlan(operations);
	if (signal?.aborted) throw new Error('Preview aborted.');
	const worker = new Worker(new URL('./preview-worker.mjs', import.meta.url), {
		workerData: { input: JSON.parse(json), operations: plan },
		resourceLimits: {
			maxOldGenerationSizeMb: memoryLimitMb,
			maxYoungGenerationSizeMb: Math.min(16, memoryLimitMb / 4),
			stackSizeMb: 2,
		},
	});
	let timer, onAbort;
	try {
		return await new Promise((resolve, reject) => {
			worker.once('message', (message) =>
				message?.ok ? resolve(message.result) : reject(new Error('Preview failed.')),
			);
			worker.once('error', () => reject(new Error('Preview worker failed.')));
			worker.once('exit', () => reject(new Error('Preview worker exited before result.')));
			timer = setTimeout(() => reject(new Error('Preview worker deadline exceeded.')), timeoutMs);
			onAbort = () => reject(new Error('Preview aborted.'));
			signal?.addEventListener('abort', onAbort, { once: true });
			if (signal?.aborted) onAbort();
		});
	} finally {
		if (timer !== undefined) clearTimeout(timer);
		if (onAbort) signal?.removeEventListener('abort', onAbort);
		await worker.terminate();
	}
}
