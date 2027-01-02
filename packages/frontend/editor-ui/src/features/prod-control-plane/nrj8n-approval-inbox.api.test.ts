import { describe, expect, it } from 'vitest';
import { parseApproval } from './nrj8n-approval-inbox.api';
const id = '11111111-1111-4111-8111-111111111111';
const wire = {
	id,
	workflowId: 'w',
	nodeId: 'n',
	title: 'Gate',
	status: 'pending',
	version: 1,
	lamportClock: 0,
	requiredQuorum: 2,
	approvals: 0,
	decisionCount: 0,
	ownDecision: null,
	canVote: true,
	expired: false,
	expiresAt: '2027-02-01T00:00:00.000Z',
	quorumMet: false,
	metadata: { private: 'secret' },
};
describe('F03 approval inbox scope and terminal vote guard', () => {
	it('retains only redacted snapshot and denies wrong workflow or future invalid versions', () => {
		expect(JSON.stringify(parseApproval(wire, 'w', id))).not.toContain('secret');
		expect(() => parseApproval(wire, 'other', id)).toThrow();
		expect(() => parseApproval({ ...wire, version: 2 }, 'w', id)).toThrow();
		expect(() => parseApproval({ ...wire, canVote: true, expired: true }, 'w', id)).toThrow();
	});
	it('never renders eligible voting for terminal or already-voted snapshots', () => {
		const done = {
			...wire,
			status: 'approved',
			version: 3,
			decisionCount: 2,
			approvals: 2,
			lamportClock: 2,
			quorumMet: true,
			canVote: false,
			ownDecision: 'approve',
		};
		expect(parseApproval(done, 'w', id)).toMatchObject({
			status: 'approved',
			canVote: false,
			quorumMet: true,
		});
		for (const bad of [
			{ ...done, canVote: true },
			{ ...done, approvals: 1 },
			{ ...done, quorumMet: false },
			{ ...wire, ownDecision: 'reject' },
		])
			expect(() => parseApproval(bad, 'w', id)).toThrow();
	});
});
