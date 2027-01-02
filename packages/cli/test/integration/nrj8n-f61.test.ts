import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	RegionPinningService,
	type ResidencyAuthority,
	type Region,
	type RegionalPlacement,
	type ResidencyAuditReceipt,
	signResidencyAudit,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';

describe('F61 real PostgreSQL regional execution pinning and signed egress evidence', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('pins three regional data planes, denies cross-region worker/resource and records only signed measured bytes', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			eu = { tenantId, actorId: 'eu-worker' },
			us = { tenantId, actorId: 'us-worker' },
			india = { tenantId, actorId: 'in-worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' };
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
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const keys = generateKeyPairSync('ed25519');
		let badPlacement = false,
			badInput = false,
			crossResource = false,
			missingResource = false,
			badSignature = false,
			generation = 1;
		function regionOf(w: string): Region {
			return w === 'eu-space' ? 'eu' : w === 'us-space' ? 'us' : 'in';
		}
		function placement(w: string, r: Region): RegionalPlacement {
			return {
				tenantId,
				workspaceId: w,
				region: r,
				inventoryRevision: 'inventory-1',
				workerPoolRef: r + '-pool',
				workerRegion: r,
				journalRef: r + '-journal',
				journalRegion: r,
				temporaryStoreRef: r + '-temp',
				temporaryRegion: badPlacement ? 'us' : r,
				kmsKeyRef: r + '-key',
				kmsRegion: r,
				queueRef: r + '-queue',
				queueRegion: r,
				networkPolicy: 'deny-cross-region',
			};
		}
		const authority: ResidencyAuthority = {
			authorize: async (p, w, action) =>
				p.tenantId === tenantId &&
				['eu-space', 'us-space', 'in-space'].includes(w) &&
				(action === 'execute' ? p.actorId === regionOf(w) + '-worker' : p.actorId === 'owner'),
			readPolicy: async (p, w) => ({
				tenantId: p.tenantId,
				workspaceId: w,
				region: regionOf(w),
				generation,
				policyRevision: 'policy-' + generation,
				active: true,
			}),
			readPlacement: async (_p, w, r) => placement(w, r),
			readExecution: async (p, w, id) => ({
				tenantId: p.tenantId,
				workspaceId: w,
				executionId: id,
				workflowId: 'workflow',
				inputRef: 'input:' + id,
				inputDigest: 'a'.repeat(64),
				inputRegion: badInput ? 'us' : regionOf(w),
			}),
			readWorker: async (p) => {
				const r = p.actorId.split('-')[0] as Region;
				return ['eu', 'us', 'in'].includes(r)
					? {
							tenantId: p.tenantId,
							workerId: p.actorId,
							region: r,
							poolRef: r + '-pool',
							attested: true,
						}
					: null;
			},
			resolveResource: async (_p, id, kind, resourceRef) => {
				if (missingResource) return null;
				const w = id === 'eu-run' ? 'eu-space' : id === 'us-run' ? 'us-space' : 'in-space';
				return {
					tenantId,
					workspaceId: w,
					region: crossResource ? 'us' : regionOf(w),
					kind,
					resourceRef,
					allowed: true,
				};
			},
			readAudit: async (_p, b) => {
				const counts =
					b.region === 'eu'
						? { us: 0, eu: 1000, in: 0, unknown: 0 }
						: b.region === 'us'
							? { us: 999, eu: 1, in: 0, unknown: 0 }
							: { us: 0, eu: 0, in: 900, unknown: 100 };
				const receipt: ResidencyAuditReceipt = {
					...b,
					keyId: 'monitor',
					receiptId: 'audit-' + b.executionId,
					finished: true,
					completeCoverage: b.region !== 'in',
					bytesByRegion: counts,
					observedBytes: 1000,
				};
				return {
					receipt,
					signature: signResidencyAudit(
						badSignature ? { ...receipt, receiptId: 'different' } : receipt,
						keys.privateKey,
					),
				};
			},
			resolveSigner: async (_p, id) => (id === 'monitor' ? keys.publicKey : null),
		};
		const service = new RegionPinningService(db, coordinator, authority);
		await expect(
			service.create(owner, 'wrong', { workspaceId: 'eu-space', pinnedRegion: 'us' }),
		).rejects.toMatchObject({ code: 'RESIDENCY_POLICY_SCOPE' });
		await expect(
			service.create(other, 'foreign', { workspaceId: 'eu-space', pinnedRegion: 'eu' }),
		).rejects.toMatchObject({ code: 'RESIDENCY_ACCESS_DENIED' });
		await expect(
			service.create(owner, 'fake', {
				workspaceId: 'eu-space',
				pinnedRegion: 'eu',
				crossBorderBytes: 0,
			}),
		).rejects.toThrow();
		badPlacement = true;
		await expect(
			service.create(owner, 'mixed', { workspaceId: 'eu-space', pinnedRegion: 'eu' }),
		).rejects.toMatchObject({ code: 'RESIDENCY_PLACEMENT_DENIED' });
		badPlacement = false;
		for (const r of ['eu', 'us', 'in'] as const)
			await service.create(owner, 'pin-' + r, { workspaceId: r + '-space', pinnedRegion: r });
		badInput = true;
		await expect(
			service.reserveExecution(owner, 'foreign-input', {
				workspaceId: 'eu-space',
				executionId: 'eu-run',
			}),
		).rejects.toMatchObject({ code: 'RESIDENCY_INPUT_DENIED' });
		badInput = false;
		const ids = new Map<Region, string>();
		for (const r of ['eu', 'us', 'in'] as const) {
			const result = await service.reserveExecution(owner, 'reserve-' + r, {
				workspaceId: r + '-space',
				executionId: r + '-run',
			});
			ids.set(r, result.result.id);
			expect(result.result.region).toBe(r);
		}
		const euId = ids.get('eu');
		if (!euId) throw Error('EU run missing.');
		expect(await service.getById(owner, euId)).toMatchObject({
			status: 'reserved',
			crossBorderBytes: null,
			observedBytes: null,
		});
		await expect(service.claimRegional(us, 'eu')).rejects.toMatchObject({
			code: 'RESIDENCY_WORKER_DENIED',
		});
		await expect(
			service.update(owner, 'eu-space', 'archive-active', { version: 1, action: 'archive' }),
		).rejects.toMatchObject({ code: 'RESIDENCY_ACTIVE_EXECUTIONS' });
		for (const [r, p] of [
			['eu', eu],
			['us', us],
			['in', india],
		] as const) {
			const claim = await service.claimRegional(p, r);
			if (!claim) throw Error('Regional dispatch claim missing.');
			expect(claim.runId).toBe(ids.get(r));
			expect(
				(await service.acceptRegional(p, claim.runId, claim.outboxId, claim.leaseId)).result.region,
			).toBe(r);
			expect(await service.guardAccess(p, claim.runId, 'journal', r + '-journal')).toEqual({
				resourceRef: r + '-journal',
				region: r,
				kind: 'journal',
			});
		}
		crossResource = true;
		await expect(service.guardAccess(eu, euId, 'egress', 'foreign-endpoint')).rejects.toMatchObject(
			{ code: 'RESIDENCY_EGRESS_DENIED' },
		);
		crossResource = false;
		missingResource = true;
		await expect(service.guardAccess(eu, euId, 'egress', 'unknown-endpoint')).rejects.toMatchObject(
			{ code: 'RESIDENCY_EGRESS_DENIED' },
		);
		missingResource = false;
		await expect(service.guardAccess(eu, euId, 'journal', 'other-journal')).rejects.toMatchObject({
			code: 'RESIDENCY_EGRESS_DENIED',
		});
		await expect(service.guardAccess(us, euId, 'journal', 'eu-journal')).rejects.toMatchObject({
			code: 'RESIDENCY_ACCESS_DENIED',
		});
		badSignature = true;
		await expect(service.recordAudit(owner, euId, 'tampered')).rejects.toThrow();
		badSignature = false;
		expect((await service.recordAudit(owner, euId, 'eu-audit')).result).toMatchObject({
			status: 'audited',
			observedBytes: 1000,
			crossBorderBytes: 0,
			unknownBytes: 0,
			verifiedPinned: true,
		});
		const usId = ids.get('us'),
			inId = ids.get('in');
		if (!usId || !inId) throw Error('Regional run missing.');
		expect((await service.recordAudit(owner, usId, 'us-audit')).result).toMatchObject({
			status: 'breach',
			crossBorderBytes: 1,
			verifiedPinned: false,
		});
		expect((await service.recordAudit(owner, inId, 'in-audit')).result).toMatchObject({
			status: 'unverified',
			unknownBytes: 100,
			verifiedPinned: false,
		});
		await expect(service.recordAudit(owner, euId, 'rewrite')).rejects.toMatchObject({
			code: 'RESIDENCY_AUDIT_IMMUTABLE',
		});
		generation = 2;
		expect(
			(await service.update(owner, 'eu-space', 'refresh', { version: 1, action: 'refresh' }))
				.result,
		).toMatchObject({ version: 2, status: 'active' });
		expect(
			(await service.update(owner, 'eu-space', 'archive', { version: 2, action: 'archive' }))
				.result,
		).toMatchObject({ version: 3, status: 'archived' });
		await expect(
			service.reserveExecution(owner, 'archived', { workspaceId: 'eu-space', executionId: 'new' }),
		).rejects.toMatchObject({ code: 'RESIDENCY_POLICY_CHANGED' });
		const table = '"' + (prefix + 'nrj8n_residency_executions_f61').replace(/"/g, '""') + '"';
		await expect(
			db.query(`UPDATE ${table} SET cross_border_bytes=0 WHERE id=$1`, [usId]),
		).rejects.toThrow('Residency execution evidence is immutable');
		const events = await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30);
		expect(events).toHaveLength(3);
		expect(JSON.stringify(events)).not.toContain('input:');
	}, 90_000);
});
