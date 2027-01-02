import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PluginRuntimeService,
	signPluginManifest,
	type PluginRuntimeAuthority,
	type SignedPluginManifest,
	type VerifiedPluginGrant,
	type PluginCapability,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { pluginWasmFixture, pluginManifestFixture } from '../fixtures/nrj8n-f32-wasm-fixture';
describe('F32 actual restricted WASM worker and PostgreSQL capability effects', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('requires publisher/grant scope, runs native Wasm, persists scoped effects once, and fails closed', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			peer = { tenantId, actorId: 'peer' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			prefix,
		);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const keys = generateKeyPairSync('ed25519'),
			caps: PluginCapability[] = [
				'workflow:emit-event',
				'kv:tenant-scoped',
				'http:allowlisted',
				'ui:panel-slot',
			];
		const effects = {
			effects: [
				{ kind: 'emit-event', eventType: 'plugin.fixture-plugin.audit', payload: { ok: true } },
				{ kind: 'kv-put', key: 'settings/item', value: { count: 1 } },
				{ kind: 'http-request', endpointRef: 'approved-endpoint', method: 'GET', bodyRef: null },
				{ kind: 'ui-panel', slotRef: 'toolbar', text: 'Fixture panel' },
			],
		};
		const bundles = new Map<
			string,
			{ manifest: SignedPluginManifest; signature: string; bytes: Buffer }
		>();
		const add = (name: string, bytes: Buffer) => {
			const manifest = pluginManifestFixture(bytes, caps);
			bundles.set(name, {
				manifest,
				signature: signPluginManifest(manifest, keys.privateKey),
				bytes,
			});
		};
		add('valid', pluginWasmFixture(effects));
		add(
			'bad-effect',
			pluginWasmFixture({
				effects: [
					{ kind: 'http-request', endpointRef: 'other-endpoint', method: 'GET', bodyRef: null },
				],
			}),
		);
		add('forbidden', pluginWasmFixture(effects, { forbidden: true }));
		add('unbounded', pluginWasmFixture(effects, { unbounded: true }));
		add('loop', pluginWasmFixture(effects, { loop: true }));
		add('unsigned', pluginWasmFixture(effects));
		add('tampered', pluginWasmFixture(effects));
		let changedGrant = false,
			wrongInput = false;
		const authority: PluginRuntimeAuthority = {
			authorize: async (p, w, ref) =>
				await Promise.resolve(
					p.tenantId === tenantId && p.actorId === 'owner' && w === 'workspace' && bundles.has(ref),
				),
			readBundle: async (p, w, ref) => {
				const b = bundles.get(ref)!;
				return await Promise.resolve({
					...b,
					signature: ref === 'unsigned' ? '0'.repeat(128) : b.signature,
					bytes: ref === 'tampered' ? Buffer.concat([b.bytes, Buffer.from([1])]) : b.bytes,
				});
			},
			publisherKey: async (p, k) =>
				await Promise.resolve(p.tenantId === tenantId && k === 'publisher' ? keys.publicKey : null),
			resolveGrant: async (p, w, ref, digest) =>
				await Promise.resolve<VerifiedPluginGrant>({
					tenantId: p.tenantId,
					workspaceId: w,
					pluginRef: ref,
					manifestDigest: digest,
					grantRevision: changedGrant ? 'v2' : 'v1',
					capabilities: [...caps].sort(),
					eventTypes: ['plugin.fixture-plugin.audit'],
					kvPrefixes: ['settings/'],
					endpoints: [{ ref: 'approved-endpoint', methods: ['GET'] }],
					uiSlots: ['toolbar'],
				}),
			readHookContext: async (p, w, ref, hookRef, grantDigest, manifestDigest) =>
				await Promise.resolve({
					tenantId: p.tenantId,
					actorId: wrongInput ? 'other' : p.actorId,
					workspaceId: w,
					hookRef,
					grantDigest,
					manifestDigest,
					value: { fixture: hookRef },
				}),
		};
		const svc = new PluginRuntimeService(db, coordinator, authority),
			input = { workspaceId: 'workspace', pluginRef: 'valid' };
		await expect(
			svc.create(owner, 'fake', { ...input, simulatedColdStartMs: 1 }),
		).rejects.toThrow();
		await expect(svc.create(other, 'cross', input)).rejects.toMatchObject({
			code: 'PLUGIN_ACCESS_DENIED',
		});
		await expect(
			svc.create(owner, 'unsigned', { ...input, pluginRef: 'unsigned' }),
		).rejects.toThrow('signature');
		await expect(
			svc.create(owner, 'tampered', { ...input, pluginRef: 'tampered' }),
		).rejects.toThrow('digest');
		await expect(
			svc.create(owner, 'forbidden', { ...input, pluginRef: 'forbidden' }),
		).rejects.toThrow('WASM');
		await expect(
			svc.create(owner, 'unbounded', { ...input, pluginRef: 'unbounded' }),
		).rejects.toThrow('memory');
		const id = (await svc.create(owner, 'create', input)).result.id;
		expect((await svc.create(owner, 'create', input)).deduplicated).toBe(true);
		await expect(svc.getById(other, id)).rejects.toMatchObject({ code: 'PLUGIN_NOT_FOUND' });
		await expect(svc.getById(peer, id)).rejects.toMatchObject({ code: 'PLUGIN_ACCESS_DENIED' });
		expect(await svc.getById(owner, id)).toMatchObject({ enabled: true, version: 1 });
		wrongInput = true;
		await expect(svc.invoke(owner, id, 'wrong', { hookRef: 'hook' })).rejects.toMatchObject({
			code: 'PLUGIN_INPUT_SCOPE',
		});
		wrongInput = false;
		changedGrant = true;
		await expect(svc.invoke(owner, id, 'grant-change', { hookRef: 'hook' })).rejects.toMatchObject({
			code: 'PLUGIN_GRANT_CHANGED',
		});
		changedGrant = false;
		const executed = await svc.invoke(owner, id, 'hook', { hookRef: 'hook' });
		expect(executed).toMatchObject({ deduplicated: false, effectCount: 4 });
		expect(executed.coldStartMs).toBeGreaterThan(0);
		expect(await svc.readKv(owner, id, 'settings/item')).toMatchObject({
			value_json: { count: 1 },
			version: 1,
		});
		expect(await svc.invoke(owner, id, 'hook', { hookRef: 'hook' })).toMatchObject({
			id: executed.id,
			deduplicated: true,
		});
		expect(await svc.readKv(owner, id, 'settings/item')).toMatchObject({ version: 1 });
		await expect(svc.invoke(owner, id, 'hook', { hookRef: 'changed' })).rejects.toMatchObject({
			code: 'PLUGIN_IDEMPOTENCY_CONFLICT',
		});
		const parallel = await Promise.all([
			svc.invoke(owner, id, 'race', { hookRef: 'hook' }),
			svc.invoke(owner, id, 'race', { hookRef: 'hook' }),
		]);
		expect(parallel.filter((r) => !r.deduplicated)).toHaveLength(1);
		expect(await svc.readKv(owner, id, 'settings/item')).toMatchObject({ version: 2 });
		await expect(svc.readKv(owner, id, 'other/key')).rejects.toMatchObject({
			code: 'PLUGIN_CAPABILITY_DENIED',
		});
		const named = (n: string) => '"' + (prefix + n).replaceAll('"', '""') + '"';
		const topics = (
			await db.query<{ topic: string }>(
				`SELECT topic FROM ${named('nrj8n_mutation_outbox')} WHERE tenant_id=$1 AND event_key LIKE $2`,
				[tenantId, executed.id + '%'],
			)
		).rows.map((r) => r.topic);
		expect(topics).toEqual(
			expect.arrayContaining([
				'plugin.fixture-plugin.audit',
				'nrj8n.f32.http-intent',
				'nrj8n.f32.ui-intent',
				'com.kestrel.r03.sandboxed_plugin_marketplace_hook_runtime.v1',
			]),
		);
		await expect(
			db.query(
				`INSERT INTO ${named('nrj8n_f32_kv')}(tenant_id,installation_id,key,value_json,version) VALUES($1,$2,'other/key','{}'::jsonb,1)`,
				[tenantId, id],
			),
		).rejects.toThrow();
		await expect(
			db.query(
				`UPDATE ${named('nrj8n_f32_invocations')} SET effect_count=0 WHERE tenant_id=$1 AND id=$2`,
				[tenantId, executed.id],
			),
		).rejects.toThrow();
		const bad = (await svc.create(owner, 'bad-effect', { ...input, pluginRef: 'bad-effect' }))
			.result.id;
		await expect(svc.invoke(owner, bad, 'bad', { hookRef: 'hook' })).rejects.toMatchObject({
			code: 'PLUGIN_CAPABILITY_DENIED',
		});
		const loop = (await svc.create(owner, 'loop', { ...input, pluginRef: 'loop' })).result.id;
		await expect(svc.invoke(owner, loop, 'loop', { hookRef: 'hook' })).rejects.toThrow('deadline');
		expect(
			(
				await db.query<{ count: string }>(
					`SELECT count(*)::text AS count FROM ${named('nrj8n_f32_invocations')} WHERE tenant_id=$1 AND installation_id IN($2,$3)`,
					[tenantId, bad, loop],
				)
			).rows[0].count,
		).toBe('0');
		await expect(
			svc.update(owner, id, 'escalate', {
				version: 1,
				enabled: true,
				capabilities: ['http:allowlisted'],
			}),
		).rejects.toThrow();
		await svc.update(owner, id, 'disable', { version: 1, enabled: false });
		await expect(svc.invoke(owner, id, 'disabled', { hookRef: 'hook' })).rejects.toMatchObject({
			code: 'PLUGIN_DISABLED',
		});
		changedGrant = true;
		await expect(
			svc.update(owner, id, 'enable', { version: 2, enabled: true }),
		).rejects.toMatchObject({ code: 'PLUGIN_GRANT_CHANGED' });
		changedGrant = false;
	});
});
