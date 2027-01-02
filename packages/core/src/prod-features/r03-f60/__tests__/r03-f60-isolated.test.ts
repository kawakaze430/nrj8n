import { selectR15TenantWorkers } from '../../../prod-batch-12/features/r03-f60-configured-authority';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { R15HttpProvider } from '../../../prod-batch-12/features/r03-f60-configured-authority';
import {
	initialR15State,
	r15Digest,
	r15BytesDigest,
	signR15Event,
	verifyR15Event,
	advanceR15State,
	validatePortal,
	verifyR15Artifact,
	type R15Event,
	type R15Artifact,
} from '../../../prod-batch-12/features/r03-f60-r15-protocol';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-12/features/r03-f60-browser-actuation';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F60 (browser-actuation) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000016000-CreateNrj8nR03F60Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_browser_actuation_r15_f60');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-12/features/r03-f60-browser-actuation.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F60 exact R15 signature, ordered checkpoint and bounded browser artifact', () => {
	const key = generateKeyPairSync('ed25519'),
		wrong = generateKeyPairSync('ed25519'),
		scope = {
			tenantId: 'tenant',
			workspaceId: 'project',
			actorId: 'actor',
			workflowId: 'workflow',
			executionId: 'execution',
			nodeId: 'node',
		},
		operationId = r15Digest('operation');
	const original = initialR15State(),
		e: R15Event = {
			specversion: '1.0',
			id: randomUUID(),
			type: 'kestrel.r15.task.accepted',
			source: 'urn:kestrel:r15:browser-actuation',
			scope,
			operationId,
			providerTaskId: 'r15-task',
			sequence: 1,
			previousEventDigest: original.eventDigest,
			previousCheckpointDigest: original.checkpointDigest,
			checkpointDigest: r15Digest('first'),
			observedAtMs: Date.now(),
			artifacts: [],
			artifactManifestDigest: r15Digest([]),
			keyId: 'key',
			data: { kind: 'accepted' },
		};
	it('rejects stale or forged signatures and out-of-order event lineage', () => {
		const signed = signR15Event(e, key.privateKey);
		expect(verifyR15Event(signed, scope, operationId, key.publicKey)).toEqual(e);
		expect(() =>
			verifyR15Event(signed, { ...scope, tenantId: 'other' }, operationId, key.publicKey),
		).toThrow();
		expect(() => verifyR15Event(signed, scope, operationId, wrong.publicKey)).toThrow();
		expect(() =>
			verifyR15Event(
				{ ...signed, event: { ...e, sequence: 2 } },
				scope,
				operationId,
				key.publicKey,
			),
		).toThrow();
		const running = advanceR15State(original, e);
		expect(running.status).toBe('running');
		expect(() => advanceR15State(running, e)).toThrow();
		expect(() =>
			advanceR15State(running, {
				...e,
				sequence: 3,
				previousEventDigest: running.eventDigest,
				previousCheckpointDigest: running.checkpointDigest,
			}),
		).toThrow();
	});
	it('restricts portal origin and paths and verifies exact artifact bytes', () => {
		const origin = 'https://legacy.example.test';
		expect(validatePortal(origin + '/portal/order', origin, '/portal/')).toBe(
			origin + '/portal/order',
		);
		for (const url of [
			'http://legacy.example.test/portal/order',
			'https://127.0.0.1/portal/order',
			'https://legacy.example.test.evil/portal/order',
			'https://user:secret@legacy.example.test/portal/order',
			'https://legacy.example.test/portal/%2fetc',
			'https://legacy.example.test/portal/../admin',
			'https://legacy.example.test/portal/order#fragment',
		])
			expect(() => validatePortal(url, origin, '/portal/')).toThrow();
		const bytes = Buffer.from('{"order":"one"}'),
			ref: R15Artifact = {
				id: 'artifact',
				ordinal: 1,
				kind: 'json',
				mime: 'application/json',
				size: bytes.length,
				sha256: r15BytesDigest(bytes),
			};
		expect(verifyR15Artifact(ref, bytes)).toEqual({ kind: 'json', json: { order: 'one' } });
		expect(() => verifyR15Artifact(ref, Buffer.from('{"order":"two"}'))).toThrow();
	});
	it('sends actual POST r15/v1/actuate and uses only pinned provider artifact paths', async () => {
		const signed = signR15Event(e, key.privateKey),
			bytes = Buffer.from('{"verified":true}'),
			ref: R15Artifact = {
				id: 'artifact',
				ordinal: 1,
				kind: 'json',
				mime: 'application/json',
				size: bytes.length,
				sha256: r15BytesDigest(bytes),
			};
		const calls: string[] = [];
		const request: typeof fetch = async (input, init) => {
			const u = new URL(
				typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
			);
			expect(u.origin).toBe('https://r15.example.test');
			expect(init?.redirect).toBe('error');
			calls.push(init?.method + ' ' + u.pathname);
			if (u.pathname === '/r15/v1/actuate') {
				if (typeof init?.body !== 'string') throw Error('Expected JSON request body.');
				expect(JSON.parse(init.body)).toMatchObject({
					operationId,
					scope,
					mode: 'read-only',
				});
				return await Promise.resolve(new Response(JSON.stringify(signed)));
			}
			if (u.pathname.startsWith('/r15/v1/tasks/by-operation/'))
				return await Promise.resolve(new Response('not found', { status: 404 }));
			if (u.pathname === '/r15/v1/tasks/r15-task/artifacts/artifact')
				return await Promise.resolve(
					new Response(bytes, { headers: { 'content-type': 'application/json' } }),
				);
			throw Error('Unexpected R15 URL');
		};
		const provider = new R15HttpProvider('https://r15.example.test', () => 'test-token', request);
		expect(await provider.lookup(operationId)).toBeNull();
		expect(
			await provider.start({
				scope,
				operationId,
				callbackRef: randomUUID(),
				targetPortalUrl: 'https://legacy.example.test/portal/order',
				actuationGoal: 'Read order',
				mode: 'read-only',
				policyRef: 'policy',
				inputDigest: r15Digest([]),
			}),
		).toEqual(signed);
		expect(await provider.artifact('r15-task', ref)).toEqual(bytes);
		await expect(provider.artifact('..', ref)).rejects.toThrow();
		expect(calls).toHaveLength(3);
	});
});


describe('F60 native worker tenant selection', () => {
	it('uses a worker granted on every binding and holds disjoint or foreign workspaces', () => {
		expect(selectR15TenantWorkers([
			{tenantId:'a',workspaceId:'a',workerActorIds:['worker-b','worker-a']},
			{tenantId:'a',workspaceId:'a',workerActorIds:['worker-a']},
			{tenantId:'b',workspaceId:'b',workerActorIds:['one']},
			{tenantId:'b',workspaceId:'b',workerActorIds:['two']},
			{tenantId:'c',workspaceId:'foreign',workerActorIds:['worker-a']},
			{tenantId:'d',workspaceId:'d',workerActorIds:['d-worker']},
		])).toEqual({workers:[{tenantId:'a',actorId:'worker-a'},{tenantId:'d',actorId:'d-worker'}],heldTenants:['b','c']});
	});
});
