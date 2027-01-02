import { parentPort, workerData } from 'node:worker_threads';
import { executeReplayPreview } from '../../../packages/core/src/prod-batch-2/features/r03-f08-preview-engine.ts';
try {
	parentPort.postMessage({
		ok: true,
		result: executeReplayPreview(workerData.input, workerData.operations),
	});
} catch {
	parentPort.postMessage({ ok: false });
}
