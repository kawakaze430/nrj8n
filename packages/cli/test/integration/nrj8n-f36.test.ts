import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	GeoReplicationService,
	geoDigest,
	signRegionalHealth,
	signRegionalFence,
	signRegionalVersion,
	type RegionalAuthority,
	type RegionalTopology,
	type RegionalHealth,
	type RegionalFence,
	type RegionalVersion,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';

describe('F36 migrated PostgreSQL regional directory and signed metadata', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('uses trusted topology, actual signed measurements and home fence; rejects unavailable or forbidden regions and tenants', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			peer = { tenantId, actorId: 'peer' },
			s = { workspaceId: 'workspace', directoryId: 'directory' },
			edge = { ...s, edgeRef: 'edge-1' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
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
		const tx = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const a = generateKeyPairSync('ed25519'),
			b = generateKeyPairSync('ed25519'),
			f = generateKeyPairSync('ed25519');
		const topology: RegionalTopology = {
			tenantId,
			...s,
			epoch: 1,
			homeRegion: 'us-east-1',
			activeRegions: ['eu-central-1', 'us-east-1'],
			residencyRegions: ['eu-central-1', 'us-east-1'],
			endpoints: { 'us-east-1': 'home-opaque-ref', 'eu-central-1': 'eu-opaque-ref' },
			maxLagMs: 100,
			policy: 'crdt-lww',
			metadataMultiwriter: true,
		};
		const initial = geoDigest(topology);
		const authority: RegionalAuthority = {
			authorize: async (principal, scope, action, target) =>
				await Promise.resolve(
					principal.tenantId === tenantId &&
						principal.actorId === 'owner' &&
						scope.workspaceId === s.workspaceId &&
						scope.directoryId === s.directoryId &&
						(target === undefined || target === 'edge-1' || target === 'item'),
				),
			resolveTopology: async (principal, scope, ref, epoch) =>
				await Promise.resolve(ref === 'profile' ? { ...topology, epoch } : null),
			resolveSigner: async (principal, scope, region, keyId, purpose, edgeRef) =>
				await Promise.resolve(
					purpose === 'fence' && region === 'us-east-1' && keyId === 'fence'
						? f.publicKey
						: purpose !== 'fence' &&
								(purpose !== 'health' || edgeRef === 'edge-1') &&
								keyId === region
							? region === 'us-east-1'
								? a.publicKey
								: b.publicKey
							: null,
				),
		};
		const svc = new GeoReplicationService(db, tx, authority);
		await expect(
			svc.create(p, 'fake', { ...s, profileRef: 'profile', simulatedEdgeTtfbMs: 1 }),
		).rejects.toThrow();
		await expect(svc.create(other, 'cross', { ...s, profileRef: 'profile' })).rejects.toMatchObject(
			{ code: 'REGIONAL_SCOPE_DENIED' },
		);
		expect(
			(await svc.create(p, 'create', { ...s, profileRef: 'profile' })).result.topologyDigest,
		).toBe(initial);
		expect((await svc.create(p, 'create', { ...s, profileRef: 'profile' })).deduplicated).toBe(
			true,
		);
		await expect(svc.getById(other, s)).rejects.toMatchObject({ code: 'REGIONAL_SCOPE_DENIED' });
		await expect(svc.getById(peer, s)).rejects.toMatchObject({ code: 'REGIONAL_SCOPE_DENIED' });
		await expect(svc.routeRead(p, edge)).rejects.toThrow('No residency-compliant');
		const now = Date.now();
		const health = (
			region: RegionalHealth['region'],
			ms: number,
			lag = 0,
			at = now,
		): RegionalHealth => ({
			topologyDigest: initial,
			epoch: 1,
			region,
			endpointRef: topology.endpoints[region] ?? '',
			edgeRef: 'edge-1',
			observedAtMs: at,
			healthy: true,
			replicationLagMs: lag,
			ttfbSamplesMs: Array.from({ length: 20 }, (_, index) => ms + index),
			keyId: region,
		});
		const home = health('us-east-1', 30),
			eu = health('eu-central-1', 10);
		await expect(
			svc.recordHealth(p, 'bad-signature', s, {
				observation: home,
				signature: signRegionalHealth(home, b.privateKey),
			}),
		).rejects.toThrow('signature');
		const stale = health('us-east-1', 1, 0, now - 120000);
		await expect(
			svc.recordHealth(p, 'stale', s, {
				observation: stale,
				signature: signRegionalHealth(stale, a.privateKey),
			}),
		).rejects.toThrow('Stale');
		await svc.recordHealth(p, 'home', s, {
			observation: home,
			signature: signRegionalHealth(home, a.privateKey),
		});
		expect(await svc.routeRead(p, edge)).toMatchObject({
			region: 'us-east-1',
			p95Ms: 48,
			degradedFallbackUsed: true,
		});
		await svc.recordHealth(p, 'eu', s, {
			observation: eu,
			signature: signRegionalHealth(eu, b.privateKey),
		});
		expect(await svc.routeRead(p, edge)).toMatchObject({
			region: 'eu-central-1',
			p95Ms: 28,
			edgeTargetMet: true,
			degradedFallbackUsed: false,
		});
		const equivocation = { ...eu, ttfbSamplesMs: Array(20).fill(4) as number[] };
		await expect(
			svc.recordHealth(p, 'equivocation', s, {
				observation: equivocation,
				signature: signRegionalHealth(equivocation, b.privateKey),
			}),
		).rejects.toThrow('equivocation');
		const lease: RegionalFence = {
			topologyDigest: initial,
			epoch: 1,
			holderRegion: 'us-east-1',
			leaseId: 'lease',
			validFromMs: now - 1000,
			expiresAtMs: now + 55000,
			keyId: 'fence',
		};
		const fence = { lease, signature: signRegionalFence(lease, f.privateKey) };
		expect(await svc.routeWrite(p, edge, fence)).toMatchObject({
			region: 'us-east-1',
			epoch: 1,
			leaseId: 'lease',
		});
		const expired = { ...lease, validFromMs: now - 2000, expiresAtMs: now - 1000 };
		await expect(
			svc.routeWrite(p, edge, {
				lease: expired,
				signature: signRegionalFence(expired, f.privateKey),
			}),
		).rejects.toThrow('fencing');
		const v = (
			origin: RegionalVersion['origin'],
			seq: number,
			clock: RegionalVersion['clock'],
			logical: number,
			deleted = false,
		): RegionalVersion => ({
			topologyDigest: initial,
			epoch: 1,
			keyRef: 'item',
			origin,
			sequence: seq,
			clock,
			hlcMs: now,
			hlcLogical: logical,
			deleted,
			valueRef: deleted ? null : 'opaque-' + origin + '-' + seq,
			valueDigest: deleted ? null : geoDigest([origin, seq]),
			keyId: origin,
		});
		const one = v('us-east-1', 1, { 'us-east-1': 1 }, 1),
			two = v('eu-central-1', 1, { 'eu-central-1': 1 }, 2),
			three = v('us-east-1', 2, { 'us-east-1': 2, 'eu-central-1': 1 }, 3, true);
		const item = { ...s, keyRef: 'item' },
			signed = (body: RegionalVersion) => ({
				body,
				signature: signRegionalVersion(
					body,
					body.origin === 'us-east-1' ? a.privateKey : b.privateKey,
				),
			});
		await expect(
			svc.recordLocalVersion(p, 'no-fence', item, signed(one), 'edge-1'),
		).rejects.toThrow('fencing');
		const first = await svc.recordLocalVersion(p, 'local', item, signed(one), 'edge-1', fence);
		expect(first.result.winnerDigest).toBe(geoDigest(one));
		await svc.recordLocalVersion(p, 'eu-local', item, signed(two), 'edge-1');
		expect((await svc.readMetadata(p, item)).frontier).toHaveLength(2);
		expect((await svc.readMetadata(p, item)).winner).toEqual(two);
		const copies = await Promise.all(
			Array.from(
				{ length: 3 },
				async (_, index) => await svc.recordReplica(p, 'copy-' + index, item, signed(three)),
			),
		);
		expect(copies.every((x) => x.result.winnerDigest === geoDigest(three))).toBe(true);
		expect(await svc.readMetadata(p, item)).toEqual({ frontier: [three], winner: three });
		await svc.recordReplica(p, 'late-old', item, signed(one));
		expect((await svc.readMetadata(p, item)).frontier).toEqual([three]);
		await expect(
			svc.recordReplica(
				p,
				'old-equivocation',
				item,
				signed({ ...one, valueDigest: geoDigest('other') }),
			),
		).rejects.toThrow('equivocation');
		await expect(
			svc.recordReplica(other, 'unauthorized', item, signed(three)),
		).rejects.toMatchObject({ code: 'REGIONAL_SCOPE_DENIED' });
		await expect(
			svc.update(p, 'occupied', { ...s, profileRef: 'profile', version: 1 }),
		).rejects.toThrow('migration');
		const lagging = health('eu-central-1', 1, 101, now + 1000);
		await svc.recordHealth(p, 'lagging', s, {
			observation: lagging,
			signature: signRegionalHealth(lagging, b.privateKey),
		});
		expect(await svc.routeRead(p, edge)).toMatchObject({
			region: 'us-east-1',
			degradedFallbackUsed: true,
		});
		const down = { ...health('us-east-1', 1, 0, now + 1000), healthy: false };
		await svc.recordHealth(p, 'down', s, {
			observation: down,
			signature: signRegionalHealth(down, a.privateKey),
		});
		await expect(svc.routeRead(p, edge)).rejects.toThrow('No residency-compliant');
		await expect(svc.routeWrite(p, edge, fence)).rejects.toThrow('home region');
		const named = (name: string) => '"' + (prefix + name).replaceAll('"', '""') + '"';
		await expect(
			db.query(`UPDATE ${named('nrj8n_f36_versions')} SET signature=$2 WHERE tenant_id=$1`, [
				tenantId,
				'0'.repeat(128),
			]),
		).rejects.toThrow('append only');
		const outbox = await db.query<{ count: string }>(
			`SELECT count(*)::text AS count FROM ${named('nrj8n_mutation_outbox')} WHERE tenant_id=$1 AND topic=$2`,
			[tenantId, 'com.kestrel.r03.active_active_multi_region_geo_replication.v1'],
		);
		expect(outbox.rows[0]?.count).toBe('4');
	});
});
