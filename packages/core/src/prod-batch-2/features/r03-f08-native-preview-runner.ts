import { join } from 'node:path';
import { Worker } from 'node:worker_threads';

import { canonicalReplayJson, parseReplayPlan } from './r03-f08-preview-engine';
import type { ReplayPreviewRunner } from './r03-f08-replay-debugger';

/** Runs only the fixed declarative interpreter shipped with n8n-core.
 * This is not a sandbox for arbitrary user-supplied executable code. */
export const runNativeReplayPreview: ReplayPreviewRunner = async (request) => {
	const { input, operations, memoryLimitMb, timeoutMs, signal } = request;
	if (
		!Number.isSafeInteger(memoryLimitMb) ||
		memoryLimitMb < 32 ||
		memoryLimitMb > 256 ||
		!Number.isSafeInteger(timeoutMs) ||
		timeoutMs < 50 ||
		timeoutMs > 5000
	)
		throw new RangeError('Invalid preview worker limits.');
	const serialized = canonicalReplayJson(input);
	if (Buffer.byteLength(serialized, 'utf8') > 64 * 1024)
		throw new RangeError('Preview payload exceeds 64 KiB.');
	const plan = parseReplayPlan(operations);
	if (signal.aborted) throw new Error('Preview aborted.');
	const worker = new Worker(join(__dirname, 'r03-f08-native-preview-worker.js'), {
		workerData: { input: JSON.parse(serialized) as unknown, operations: plan },
		env: {},
		execArgv: [],
		resourceLimits: {
			maxOldGenerationSizeMb: memoryLimitMb,
			maxYoungGenerationSizeMb: Math.min(16, memoryLimitMb / 4),
			stackSizeMb: 2,
		},
	});
	let timeout: ReturnType<typeof setTimeout> | undefined;
	let onAbort: (() => void) | undefined;
	try {
		return await new Promise<unknown>((resolve, reject) => {
			worker.once('message', (message: unknown) => {
				if (
					message &&
					typeof message === 'object' &&
					'ok' in message &&
					message.ok === true &&
					'result' in message
				)
					resolve(message.result);
				else reject(new Error('Preview failed.'));
			});
			worker.once('error', () => reject(new Error('Preview worker failed.')));
			worker.once('exit', () => reject(new Error('Preview worker exited before result.')));
			timeout = setTimeout(() => reject(new Error('Preview deadline exceeded.')), timeoutMs);
			onAbort = () => reject(new Error('Preview aborted.'));
			signal.addEventListener('abort', onAbort, { once: true });
			if (signal.aborted) onAbort();
		});
	} finally {
		if (timeout !== undefined) clearTimeout(timeout);
		if (onAbort) signal.removeEventListener('abort', onAbort);
		await worker.terminate();
	}
};
