import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
	heuristicStructuredExtract,
	validateGroundedInference,
} from '../../../prod-batch-1/features/r03-f04-grounding';
import {
	agentRequestDigest,
	openAgentData,
	sealAgentData,
} from '../../../prod-batch-1/features/r03-f04-sealed-data';
import * as FeatureModule from '../../../prod-batch-1/features/r03-f04-langchain-mcp';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F04 (langchain-mcp) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000010400-CreateNrj8nR03F04Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_core_f04_state_f04');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-1/features/r03-f04-langchain-mcp.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F04 exact grounding, encryption and strict request rules', () => {
	it('extracts exact source spans and measures coverage instead of fixed confidence', () => {
		const prompt = 'price: 42, city: "New Delhi", missing: \nname: Alice';
		const result = heuristicStructuredExtract(prompt, [
			'price',
			'city',
			'missing',
			'name',
			'absent',
		]);
		expect(result.fields).toEqual({ price: '42', city: 'New Delhi', name: 'Alice' });
		expect(result.confidence).toBe(0.6);
		for (const span of result.spans)
			expect(prompt.slice(span.start, span.end)).toBe(result.fields[span.key]);
		expect(heuristicStructuredExtract('a: "unclosed', ['a']).fields).toEqual({});
		expect(heuristicStructuredExtract('no evidence', ['city']).confidence).toBe(0);
	});
	it('matches literal punctuation and preserves offsets after non-ASCII text', () => {
		const prompt = 'İ 🤖 fooXbar: fake, "Foo.Bar": "exact"; key-1= 7; key-10: 8';
		const result = heuristicStructuredExtract(prompt, ['foo.bar', 'key-1', 'key-10']);
		expect(result.fields).toEqual({ 'foo.bar': 'exact', 'key-1': '7', 'key-10': '8' });
		for (const span of result.spans)
			expect(prompt.slice(span.start, span.end)).toBe(result.fields[span.key]);
	});
	it('rejects hallucinations, output schema violations and prototype keys', () => {
		expect(() =>
			validateGroundedInference('city: Delhi', ['city'], {
				fields: { city: 'Paris' },
				confidence: 0.9,
			}),
		).toThrow();
		expect(() =>
			validateGroundedInference('city: Delhi', ['city'], {
				fields: { extra: 'Delhi' },
				confidence: 0.9,
			}),
		).toThrow();
		expect(() => heuristicStructuredExtract('x', ['__proto__'])).toThrow();
		expect(() => heuristicStructuredExtract('x', ['x', 'x'])).toThrow();
		expect(
			validateGroundedInference('city: Delhi', ['city', 'price'], {
				fields: { city: 'Delhi' },
				confidence: 0.99,
			}).confidence,
		).toBe(0.5);
	});
	it('binds ciphertext to tenant, actor, request identity and purpose', () => {
		const key = 'ab'.repeat(32);
		const scope = { tenantId: 'tenant', actorId: 'actor', idempotencyKey: 'key' };
		const data = sealAgentData(key, scope, 'prompt', 'secret');
		expect(openAgentData(key, scope, 'prompt', data)).toBe('secret');
		expect(data.ciphertext).not.toBe(sealAgentData(key, scope, 'prompt', 'secret').ciphertext);
		for (const change of [
			{ tenantId: 'other' },
			{ actorId: 'other' },
			{ idempotencyKey: 'other' },
		]) {
			expect(() => openAgentData(key, { ...scope, ...change }, 'prompt', data)).toThrow();
		}
		expect(() => openAgentData(key, scope, 'result', data)).toThrow();
		expect(() => openAgentData('cd'.repeat(32), scope, 'prompt', data)).toThrow();
		expect(agentRequestDigest(key, 'one')).not.toBe(agentRequestDigest(key, 'two'));
	});
	it('does not allow callers to forge terminal results or traces', () => {
		expect(
			FeatureModule.UpdateAgentRunSchema.safeParse({ version: 1, status: 'completed' }).success,
		).toBe(false);
		expect(
			FeatureModule.UpdateAgentRunSchema.safeParse({
				version: 1,
				status: 'cancelled',
				toolTrace: [],
			}).success,
		).toBe(false);
		expect(
			FeatureModule.CreateAgentRunSchema.safeParse({
				agentName: 'a',
				prompt: 'p',
				actorId: 'spoof',
			}).success,
		).toBe(false);
	});
});
