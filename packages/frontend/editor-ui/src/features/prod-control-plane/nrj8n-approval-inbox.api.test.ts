import { describe, expect, it } from 'vitest';
import { parseApproval, parseApprovalFrame } from './nrj8n-approval-inbox.api';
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

describe('F03 binary frames and deterministic reconnect', () => {
	const encode = (v: unknown) => new TextEncoder().encode(JSON.stringify(v)).buffer;
	const first = parseApproval(wire, 'w', id);
	const delta = {
		schemaVersion: 1, kind: 'delta', id, baseVersion: 1, version: 2, lamportClock: 1,
		delta: {
			status: 'pending', version: 2, lamportClock: 1, approvals: 1, decisionCount: 1,
			ownDecision: 'approve', canVote: false, expired: false, quorumMet: false,
		},
	};
	it('applies one exact ordered delta and rejects swapped, stale and private fields', () => {
		const next = parseApprovalFrame(encode(delta), first);
		expect(next).toMatchObject({ version: 2, approvals: 1, canVote: false });
		for (const bad of [
			{ ...delta, id: 'other' },
			{ ...delta, baseVersion: 0 },
			{ ...delta, lamportClock: 0 },
			{ ...delta, delta: { ...delta.delta, metadata: { private: 'secret' } } },
			{ ...delta, delta: { ...delta.delta, version: 3 } },
		]) expect(() => parseApprovalFrame(encode(bad), first)).toThrow();
		expect(() => parseApprovalFrame(encode(delta), next)).toThrow();
		expect(() => parseApprovalFrame(JSON.stringify(delta), first)).toThrow();
	});
	it('compacts missed versions into a redacted full snapshot', () => {
		const compacted = { ...wire, status: 'approved', version: 3, lamportClock: 2,
			approvals: 2, decisionCount: 2, ownDecision: 'approve', canVote: false, quorumMet: true };
		const result = parseApprovalFrame(encode({ schemaVersion: 1, kind: 'snapshot', id,
			baseVersion: 1, version: 3, lamportClock: 2, snapshot: compacted }), first);
		expect(result).toMatchObject({ version: 3, status: 'approved', quorumMet: true });
		expect(JSON.stringify(result)).not.toContain('secret');
	});
});
