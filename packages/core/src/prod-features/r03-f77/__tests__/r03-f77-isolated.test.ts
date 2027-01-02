import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-16/features/r03-f77-live-canvas-crdt';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F77 (live-canvas-crdt) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000017700-CreateNrj8nR03F77Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_live_canvas_crdt_f77');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-16/features/r03-f77-live-canvas-crdt.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F77 trusted canvas projection and review controls', () => {
	const p = { tenantId: 'tenant', actorId: 'actor', clientId: 'client' },
		now = Date.now();
	const snapshot: FeatureModule.CanvasSnapshot = {
		tenantId: 'tenant',
		workflowId: 'work',
		documentId: 'doc',
		revision: 3,
		stateDigest: 'a'.repeat(64),
		nodeIds: ['node-a'],
		cursors: [
			{
				actorId: 'actor',
				clientId: 'client',
				x: 0,
				y: 0,
				nodeId: 'node-a',
				expiresAtMs: now + 10_000,
			},
			{ actorId: 'other', clientId: 'other', x: 0, y: 0, nodeId: null, expiresAtMs: now - 1 },
		],
	};
	it('does not accept caller clocks/editor IDs and filters expired presence', () => {
		expect(
			FeatureModule.CreateLiveCanvasCrdtSchema.safeParse({
				workflowId: 'work',
				activeEditorIds: ['fake'],
			}).success,
		).toBe(false);
		expect(
			FeatureModule.validateCanvasSnapshot(p, 'work', snapshot, now, 'doc').cursors,
		).toHaveLength(1);
		expect(() =>
			FeatureModule.validateCanvasSnapshot(
				p,
				'work',
				{ ...snapshot, tenantId: 'other' },
				now,
				'doc',
			),
		).toThrow();
	});
	it('binds lease to actor and client, validates parent root and resolved thread', () => {
		const lease = {
			actorId: 'actor',
			clientId: 'client',
			leaseToken: 'token',
			expiresAtMs: now + 1000,
		};
		expect(FeatureModule.canUseCanvasLock(p, lease, 'token', now)).toBe(true);
		expect(FeatureModule.canUseCanvasLock({ ...p, clientId: 'other' }, lease, 'token', now)).toBe(
			false,
		);
		expect(FeatureModule.canUseCanvasLock(p, lease, 'token', now + 1000)).toBe(false);
		const root = { id: 'r', rootId: 'r', nodeId: 'node-a', parentId: null, resolved: false };
		const reply = { id: 'reply', rootId: 'r', nodeId: 'node-a', parentId: 'r', resolved: false };
		expect(FeatureModule.resolveThreadParent('node-a', reply, root)).toBe('r');
		expect(() => FeatureModule.resolveThreadParent('node-b', reply, root)).toThrow();
		expect(() =>
			FeatureModule.resolveThreadParent('node-a', reply, { ...root, resolved: true }),
		).toThrow();
	});
});
