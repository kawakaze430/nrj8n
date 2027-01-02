import {
	canDecide,
	handoffEndpoint,
	parseHandoff,
	parseHandoffPage,
} from './nrj8n-agent-handoffs.api';
const id = '4fd585fa-f535-4e1c-9f76-7fdcf8635d9a';
const base = {
	handoffId: id,
	version: 1,
	status: 'suspended',
	sourceSystem: 'r38_open_jarvis',
	agentSessionId: 'session-1',
	requiredApprovals: 2,
	approvals: 0,
	ownApproval: false,
	canApprove: true,
	canCancel: true,
	callbackExpiresAtMs: 2000,
	vmStoppedAtMs: 1000,
	receiptStatus: null,
	resumedAt: null,
	idleVmMinutesBurned: null,
	zeroIdleTargetMet: null,
};
describe('verified agent handoff inbox decoder', () => {
	it('reveals only assigned actions and no idle estimate before receipt', () => {
		const row = parseHandoff({
			...base,
			checkpointRef: 'private',
			callbackTokenSignature: 'private',
		});
		expect(row).not.toHaveProperty('checkpointRef');
		expect(row).not.toHaveProperty('callbackTokenSignature');
		expect(row.idleVmMinutesBurned).toBeNull();
		expect(canDecide(row, 'approve_and_resume', 1999)).toBe(true);
		expect(canDecide(row, 'cancel_checkpoint', 2000)).toBe(false);
		const voted = parseHandoff({
			...base,
			version: 2,
			approvals: 1,
			ownApproval: true,
			canApprove: false,
		});
		expect(canDecide(voted, 'approve_and_resume', 1999)).toBe(false);
		expect(canDecide(voted, 'cancel_checkpoint', 1999)).toBe(true);
	});
	it('accepts a real measured provider receipt projection and pending cancellation without one', () => {
		const resumed = parseHandoff({
			...base,
			status: 'resumed',
			version: 4,
			approvals: 2,
			ownApproval: true,
			canApprove: false,
			canCancel: false,
			receiptStatus: 'resumed',
			resumedAt: new Date(3000).toISOString(),
			idleVmMinutesBurned: 0,
			zeroIdleTargetMet: true,
		});
		expect(resumed.zeroIdleTargetMet).toBe(true);
		expect(canDecide(resumed, 'cancel_checkpoint', 1999)).toBe(false);
		expect(
			parseHandoff({ ...base, status: 'cancelled', canApprove: false, canCancel: false })
				.receiptStatus,
		).toBeNull();
	});
	it.each([
		{ idleVmMinutesBurned: 0 },
		{ zeroIdleTargetMet: true },
		{ receiptStatus: 'resumed' },
		{ ownApproval: true },
		{ canCancel: false },
		{ status: 'resume_requested' },
		{ approvals: 2 },
		{ requiredApprovals: 0 },
		{ vmStoppedAtMs: NaN },
		{ sourceSystem: 'unknown' },
		{ version: 0 },
	])('rejects contradictory or malformed projection %o', (change) => {
		expect(() => parseHandoff({ ...base, ...change })).toThrow();
	});
	it('rejects mismatched IDs, duplicate rows, invalid cursors and nonlocal route segments', () => {
		expect(() => parseHandoff(base, 'other')).toThrow();
		expect(() => parseHandoffPage({ entries: [base, base], nextCursor: null })).toThrow();
		expect(() => parseHandoffPage({ entries: [], nextCursor: 'invalid' })).toThrow();
		expect(parseHandoffPage({ entries: [base], nextCursor: id }).entries).toHaveLength(1);
		expect(() => handoffEndpoint('../private')).toThrow();
		expect(() => handoffEndpoint('project', '../private')).toThrow();
	});
});
