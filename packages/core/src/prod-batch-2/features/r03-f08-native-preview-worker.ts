import { parentPort, workerData } from 'node:worker_threads';

import { executeReplayPreview } from './r03-f08-preview-engine';

const request = workerData as { input: unknown; operations: unknown };
try {
	parentPort?.postMessage({
		ok: true,
		result: executeReplayPreview(request.input, request.operations),
	});
} catch {
	parentPort?.postMessage({ ok: false });
}
