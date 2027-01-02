import { parseQueuePolicy, parseQueuePage, validQueuePolicy } from './nrj8n-queue-autoscaling.api';
const id = 'a5c69b72-12de-4202-a78a-72389f330a53',
	queueName = 'jobs-dedicated',
	policy = {
		queueName,
		minWorkers: 1,
		maxWorkers: 20,
		targetJobsPerWorker: 25,
		lastScaleAtMs: null,
		lastDecision: null,
	};
const snapshot = { id, queueName, version: 1, status: 'active', policy, intent: null };
describe('F06 native queue control-plane decoder', () => {
	it('preserves unknown telemetry and actual applied intent independently', () => {
		expect(parseQueuePolicy(snapshot).policy.lastDecision).toBeNull();
		const value = parseQueuePolicy({
			...snapshot,
			policy: {
				...policy,
				lastDecision: { desiredWorkers: 4, reason: 'scale_up', memoryPressure: null },
			},
			intent: { id, status: 'applied', expectedWorkers: 2, desiredWorkers: 4 },
		});
		expect(value.policy.lastDecision?.memoryPressure).toBeNull();
		expect(value.intent?.status).toBe('applied');
		expect(
			parseQueuePage({ items: [{ queueName, policy: null }], nextCursor: null }).items,
		).toHaveLength(1);
	});
	it('rejects invalid bounds, duplicate rows, mismatched scope and misleading decisions', () => {
		expect(validQueuePolicy({ ...policy, minWorkers: 30 })).toBe(false);
		expect(() => parseQueuePolicy({ ...snapshot, queueName: 'jobs-other' })).toThrow();
		expect(() =>
			parseQueuePolicy({
				...snapshot,
				policy: {
					...policy,
					lastDecision: { desiredWorkers: 4, reason: 'steady', memoryPressure: null },
				},
			}),
		).toThrow();
		expect(() =>
			parseQueuePolicy({
				...snapshot,
				intent: { id, status: 'queued', expectedWorkers: 4, desiredWorkers: 4 },
			}),
		).toThrow();
		expect(() =>
			parseQueuePage({
				items: [
					{ queueName, policy: snapshot },
					{ queueName, policy: null },
				],
				nextCursor: null,
			}),
		).toThrow();
	});
});
