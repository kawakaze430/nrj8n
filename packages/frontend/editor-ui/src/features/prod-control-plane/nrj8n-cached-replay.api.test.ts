import { describe, expect, it } from 'vitest';
import { parseTimeline, parseReplayMetrics } from './nrj8n-cached-replay.api';
const id = '11111111-1111-4111-8111-111111111111',
	executionId = 'execution',
	wire = {
		id,
		executionId,
		version: 2,
		workflowRevision: 'a'.repeat(64),
		journalDigest: 'b'.repeat(64),
		fromStep: 1,
		patched: false,
		frames: [
			{
				stepIndex: 0,
				nodeId: 'node-a',
				kind: 'llm',
				providerId: 'model',
				request: { secret: 'private' },
			},
			{ stepIndex: 1, nodeId: 'node-b', kind: 'tool', providerId: 'tool' },
		],
	};
describe('F42 strict timeline and measured cache replay boundary', () => {
	it('retains ordered redacted metadata without raw prompts and validates exact selected scope', () => {
		const parsed = parseTimeline(wire, id, executionId, 2);
		expect(JSON.stringify(parsed)).not.toContain('private');
		expect(parsed.frames).toHaveLength(2);
		expect(() => parseTimeline(wire, id, 'different', 2)).toThrow();
		expect(() => parseTimeline(wire, id, executionId, 1)).toThrow();
		expect(() =>
			parseTimeline({ ...wire, frames: [...wire.frames].reverse() }, id, executionId, 2),
		).toThrow();
		expect(() => parseTimeline({ ...wire, fromStep: 2 }, id, executionId, 2)).toThrow();
	});
	it('does not claim a patched, incomplete, wrong-version or live-provider replay', () => {
		const current = parseTimeline(wire, id, executionId, 2),
			result = {
				id,
				version: 2,
				fromStep: 1,
				nextStep: 2,
				cachedReads: 1,
				rejectedInvocations: 0,
				complete: true,
				liveCalls: 0,
				replayMs: 0.9,
			};
		expect(parseReplayMetrics(result, current)).toMatchObject({
			cachedReads: 1,
			liveCalls: 0,
			complete: true,
		});
		for (const invalid of [
			{ ...result, liveCalls: 1 },
			{ ...result, cachedReads: 2 },
			{ ...result, version: 1 },
			{ ...result, complete: false },
			{ ...result, replayMs: Infinity },
		])
			expect(() => parseReplayMetrics(invalid, current)).toThrow();
		expect(() => parseReplayMetrics(result, { ...current, patched: true })).toThrow();
	});
});
