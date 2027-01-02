import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-14/features/r03-f69-multi-agent-consensus';

import {
	assertConsensusOutput,
	selectConsensus,
} from '../../../prod-batch-14/features/r03-f69-consensus-engine';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F69 (multi-agent-consensus) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000016900-CreateNrj8nR03F69Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_multi_agent_consensus_f69');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-14/features/r03-f69-multi-agent-consensus.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F69 strict contracts and deterministic voting', () => {
	const schema = {
		type: 'object',
		properties: {
			amount: { type: 'integer', minimum: 0 },
			items: { type: 'array', items: { type: 'string' }, minItems: 1 },
		},
		required: ['amount', 'items'],
		additionalProperties: false,
	};
	const agents = [
		{ agentId: 'a', role: 'extractor' as const },
		{ agentId: 'b', role: 'verifier' as const },
		{ agentId: 'c', role: 'specialist' as const },
	];
	it('validates nested types, bounds, extra properties and unsupported keywords', () => {
		expect(assertConsensusOutput(schema, { amount: 1, items: ['x'] })).toMatch(/^[a-f0-9]{64}$/);
		for (const output of [
			{ amount: '1', items: ['x'] },
			{ amount: -1, items: ['x'] },
			{ amount: 1, items: [1] },
			{ amount: 1, items: [] },
			{ amount: 1, items: ['x'], extra: true },
		])
			expect(() => assertConsensusOutput(schema, output)).toThrow();
		expect(() =>
			assertConsensusOutput({ ...schema, anyOf: [] }, { amount: 1, items: ['x'] }),
		).toThrow();
		expect(() => assertConsensusOutput(schema, JSON.parse('{"__proto__":{}}'))).toThrow();
	});
	it('requires exact output majority, complete unique branch set and deterministic winner', () => {
		const votes = agents.map((a) => ({
			agentId: a.agentId,
			verdict: 'accept',
			outputDigest: 'a'.repeat(64),
			outputRef: 'ref-' + a.agentId,
		}));
		expect(
			selectConsensus('majority_vote', agents, [...votes].reverse(), ['accept']).winner?.agentId,
		).toBe('a');
		const conflicting = votes.map((v, i) => ({ ...v, outputDigest: String(i).repeat(64) }));
		expect(selectConsensus('majority_vote', agents, conflicting, ['accept']).winner).toBeNull();
		expect(() =>
			selectConsensus('unanimous', agents, [votes[0], votes[0], votes[1]], ['accept']),
		).toThrow();
	});
});
