import { generateKeyPairSync } from 'node:crypto';
import {
	assertAllowedCapabilities,
	pluginDigest,
	signPluginManifest,
	verifyPluginManifest,
	inspectPluginWasm,
	boundedHookJson,
	type SignedPluginManifest,
} from '../../../prod-batch-7/features/r03-f32-wasm-protocol';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-7/features/r03-f32-plugin-runtime';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F32 (plugin-runtime) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000013200-CreateNrj8nR03F32Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_installed_extensions_f32');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-7/features/r03-f32-plugin-runtime.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F32 mandatory publisher signature and WASM binary preflight', () => {
	it('rejects unsigned or mutated manifest, unknown capabilities and unbounded memory', () => {
		const wasm = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0, 5, 4, 1, 1, 1, 1]),
			manifest: SignedPluginManifest = {
				abi: 'nrj8n-hook-v1',
				pluginId: 'fixture-plugin',
				pluginVersion: '1.0.0',
				hookPoint: 'before-execute',
				capabilities: ['workflow:emit-event'],
				wasmDigest: pluginDigest(wasm),
				wasmSize: wasm.length,
				publisherKeyId: 'publisher',
				memoryLimitMb: 1,
				timeoutMs: 1000,
			},
			keys = generateKeyPairSync('ed25519');
		const signature = signPluginManifest(manifest, keys.privateKey);
		expect(() => verifyPluginManifest(manifest, signature, keys.publicKey)).not.toThrow();
		expect(() =>
			verifyPluginManifest({ ...manifest, memoryLimitMb: 2 }, signature, keys.publicKey),
		).toThrow();
		expect(() => verifyPluginManifest(manifest, '0'.repeat(128), keys.publicKey)).toThrow();
		expect(() => assertAllowedCapabilities(['filesystem:read'])).toThrow();
		expect(() => assertAllowedCapabilities(['workflow:read', 'workflow:read'])).toThrow();
		expect(() => inspectPluginWasm(wasm, manifest)).not.toThrow();
		const unbounded = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0, 5, 3, 1, 0, 1]);
		expect(() =>
			inspectPluginWasm(unbounded, {
				...manifest,
				wasmDigest: pluginDigest(unbounded),
				wasmSize: unbounded.length,
			}),
		).toThrow();
		const start = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0, 8, 1, 0]);
		expect(() =>
			inspectPluginWasm(start, {
				...manifest,
				wasmDigest: pluginDigest(start),
				wasmSize: start.length,
			}),
		).toThrow();
		expect(() => boundedHookJson(JSON.parse('{"__proto__":{"bad":1}}'))).toThrow();
		expect(() => boundedHookJson('x'.repeat(65537))).toThrow();
	});
});
