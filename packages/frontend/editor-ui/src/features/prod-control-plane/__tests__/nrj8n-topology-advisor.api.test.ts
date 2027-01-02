import { describe, expect, it } from 'vitest';
import { formatProjectedUsd, parseTopologyProposal } from '../nrj8n-topology-advisor.api';
const scope = { projectId: 'project', workflowId: 'workflow' },
	id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const summary = {
	passes: true,
	sampleCount: 1000,
	costReductionBps: 2500,
	latencyReductionBps: 2500,
	baseP95: 100,
	candidateP95: 75,
	projectedBaselineMonthlyMicros: '100000000',
	projectedCandidateMonthlyMicros: '75000000',
	projectedMonthlySavingsMicros: '25000000',
	nonParity: 0,
	writes: 0,
	blockedWrites: 0,
	qualityRegressions: 0,
	invalidJson: 0,
	baselineFailures: 0,
};
const proposal = {
	id,
	scope: { tenantId: 'project', workspaceId: 'project', workflowId: 'workflow' },
	status: 'preview_open',
	version: 7,
	summary,
	candidate: { changes: [{ kind: 'parallelize_branches', from: 'a', to: 'b' }] },
	telemetry: { observedExecutions: 10000, hotspots: [{ nodeId: 'a', p95Ms: 100, failures: 0 }] },
	preview: {
		status: 'preview_open',
		repository: 'team/workflows',
		pullNumber: 9,
		pullUrl: 'https://github.com/team/workflows/pull/9',
	},
};
describe('F78 topology advisor UI scope and measured money', () => {
	it('renders only exact scoped native evidence and valid Git URLs', () => {
		expect(parseTopologyProposal(proposal, scope)).toMatchObject({
			id,
			status: 'preview_open',
			pullUrl: 'https://github.com/team/workflows/pull/9',
			summary: { sampleCount: 1000 },
		});
		expect(() => parseTopologyProposal(proposal, { ...scope, projectId: 'other' })).toThrow();
		expect(() =>
			parseTopologyProposal(
				{ ...proposal, preview: { ...proposal.preview, pullUrl: 'https://evil.example.test' } },
				scope,
			),
		).toThrow();
		expect(() =>
			parseTopologyProposal({ ...proposal, summary: { ...summary, passes: false } }, scope),
		).toThrow();
		expect(() =>
			parseTopologyProposal(
				{ ...proposal, summary: { ...summary, projectedMonthlySavingsMicros: 'NaN' } },
				scope,
			),
		).toThrow();
	});
	it('formats integer microdollars without floating-point rounding', () => {
		expect(formatProjectedUsd('25000000')).toBe('$25.000000');
		expect(formatProjectedUsd('1000001')).toBe('$1.000001');
		expect(formatProjectedUsd('9007199254740993123456')).toBe('$9,007,199,254,740,993.123456');
	});
});
