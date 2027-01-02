import { describe, expect, it } from 'vitest';
import { parseRun, parseCases } from './nrj8n-shadow-replay.api';
const baseline = { latencyMs: 100, costMicros: 90, tokens: 50, jsonValid: true, qualityBps: 9000 };
const measured = { latencyMs: 50, costMicros: 45, tokens: 25, jsonValid: true, qualityBps: 9500 };
describe('native shadow replay response decoding', () => {
	it('binds run to exact native workflow and rejects unmeasured counters', () => {
		const run = {
			id: 'run-1',
			workflowId: 'workflow-1',
			baselineRevision: 'a'.repeat(64),
			candidateRevision: 'b'.repeat(64),
			status: 'running',
			version: 1,
			completed: 1,
			summary: null,
		};
		expect(parseRun(run, 'workflow-1', 'run-1')).toEqual(run);
		expect(() => parseRun(run, 'workflow-2', 'run-1')).toThrow();
		expect(() => parseRun({ ...run, completed: 1001 }, 'workflow-1', 'run-1')).toThrow();
	});
	it('returns measured differences only and never exposes opaque capture refs', () => {
		const row = {
			eventId: 'event-0001',
			baseline,
			candidate: measured,
			externalWrites: 0,
			blockedWrites: 1,
			receiptDigest: 'c'.repeat(64),
			inputRef: 'private-opaque',
		};
		const decoded = parseCases([row]);
		expect(decoded).toEqual([
			{
				eventId: row.eventId,
				baseline,
				candidate: measured,
				externalWrites: 0,
				blockedWrites: 1,
				receiptDigest: row.receiptDigest,
			},
		]);
		expect(() => parseCases([{ ...row, candidate: { ...measured, qualityBps: 10001 } }])).toThrow();
		expect(() => parseCases([{ ...row, receiptDigest: 'not-a-digest' }])).toThrow();
	});
	it('does not interpret pending or forged canonical receipts as deployed', () => {
		const base = {
			id: 'r',
			workflowId: 'w',
			baselineRevision: '1'.repeat(64),
			candidateRevision: '2'.repeat(64),
			version: 2,
			completed: 1000,
			summary: null,
			promotionConfigured: true,
		};
		const identity = {
			operationRef: 'f46-promotion:x',
			promotionId: null,
			evidenceDigest: 'a'.repeat(64),
			receipt: null,
		};
		expect(
			parseRun({ ...base, status: 'promotion_requested', promotion: identity }, 'w', 'r').promotion
				?.receiptStatus,
		).toBeNull();
		expect(() =>
			parseRun(
				{ ...base, status: 'promotion_requested', promotion: { ...identity, promotionId: 'p' } },
				'w',
				'r',
			),
		).toThrow();
		const queued = { ...identity, promotionId: 'p', receipt: { status: 'queued' } };
		expect(
			parseRun({ ...base, status: 'promotion_queued', promotion: queued }, 'w', 'r').promotion
				?.receiptStatus,
		).toBe('queued');
		expect(() => parseRun({ ...base, status: 'promoted', promotion: queued }, 'w', 'r')).toThrow();
		const applied = {
			...queued,
			receipt: {
				status: 'applied',
				receiptDigest: 'b'.repeat(64),
				currentActiveDigest: '2'.repeat(64),
			},
		};
		expect(() =>
			parseRun({ ...base, status: 'promotion_queued', promotion: applied }, 'w', 'r'),
		).toThrow();
		expect(
			parseRun({ ...base, status: 'promoted', promotion: applied }, 'w', 'r').promotion
				?.currentActiveDigest,
		).toBe('2'.repeat(64));
		expect(() =>
			parseRun(
				{
					...base,
					status: 'promoted',
					promotion: { ...applied, receipt: { status: 'applied', receiptDigest: 'bad' } },
				},
				'w',
				'r',
			),
		).toThrow();
	});
});
