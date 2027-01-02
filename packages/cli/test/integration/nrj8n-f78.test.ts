import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	TopologyAdvisorService,
	topologyDigest,
	telemetryCohortDigest,
	f78F46OperationId,
	signF78F46Fixture,
	type TopologyAdvisorAuthority,
	type TopologyScope,
	type TopologyProfile,
	type TopologyTelemetry,
	type TopologyCandidate,
	type TopologyShadowQueue,
	type F46Receipt,
} from 'n8n-core';

describe('F78 real PostgreSQL continuous topology proposals and canonical measured shadow evidence', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('runs trusted R07 → R38/F05 → F46 → F53 pipeline, rejects fake savings and keeps human merge outside advisor', async () => {
		const ds = Container.get(DataSource);
		if (ds.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(ds.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			workspaceId = 'workspace',
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
				{
					async query(sql, params, useStructuredResult) {
						const runner = ds.createQueryRunner();
						try {
							return await runner.query(sql, params, useStructuredResult);
						} finally {
							await runner.release();
						}
					},
				},
				prefix,
			),
			tx = new Nrj8nMutationCoordinator({
				databaseType: ds.options.type,
				createRunner: () => ds.createQueryRunner(),
				tablePrefix: prefix,
			});
		const keys = generateKeyPairSync('ed25519'),
			profile: TopologyProfile = {
				profileRef: 'profile',
				allowedKinds: ['parallelize_branches'],
				gitProfileRef: 'git-profile',
				gitRepository: 'test/workflows',
				optimizerModelRef: 'native-r38-model',
			},
			baselineDigest = topologyDigest('baseline'),
			candidateDigest = topologyDigest('candidate');
		const node = (id: string) => ({
			id,
			nodeType: 'native.read',
			effect: 'read' as const,
			credentialScopeDigest: topologyDigest('credential-scope'),
			configDigest: topologyDigest(['config', id]),
			modelRef: null,
			batchSize: 1,
			cacheTtlSeconds: 0,
			cacheScope: 'none' as const,
		});
		const graph = {
				revisionDigest: baselineDigest,
				nodes: [node('a'), node('b')],
				edges: [{ from: 'a', to: 'b' }],
			},
			telemetryByWorkflow = new Map<string, TopologyTelemetry>(),
			runs = new Map<string, TopologyShadowQueue>();
		const metric = {
			latencyMs: 100,
			costMicros: 10000,
			tokens: 100,
			jsonValid: true,
			qualityBps: 10000,
		};
		let previewCalls = 0,
			shadowCalls = 0,
			telemetryCalls = 0,
			candidateCalls = 0,
			pendingOnce = true;
		const authority: TopologyAdvisorAuthority = {
			authorize: async (p, s, a) =>
				await Promise.resolve(
					p.tenantId === tenantId &&
						s.tenantId === tenantId &&
						s.workspaceId === workspaceId &&
						((p.actorId === 'owner' && a !== 'worker') ||
							(p.actorId === 'worker' && a === 'worker')),
				),
			profile: async (s, ref) =>
				await Promise.resolve(
					s.tenantId === tenantId && s.actorId === 'owner' && ref === 'profile' ? profile : null,
				),
			telemetry: async (s) => {
				telemetryCalls++;
				const now = Date.now(),
					t: TopologyTelemetry = {
						telemetryRef: 'telemetry-' + s.workflowId,
						scope: s,
						activeRevisionDigest: baselineDigest,
						windowStartMs: now - 30 * 86400000,
						windowEndMs: now,
						observedExecutions: 10000,
						traceDigest: topologyDigest('traces'),
						graph,
						cases: Array.from({ length: 1000 }, (_, i) => ({
							eventId: 'event-' + i,
							captureDigest: topologyDigest(['capture', i]),
							outputDigest: topologyDigest(['output', i]),
							status: 'success',
							metrics: metric,
						})),
						hotspots: [
							{
								nodeId: 'a',
								traceSpanCount: 1000,
								p95Ms: 100,
								failures: 0,
								costMicros: '10000000',
							},
						],
					};
				telemetryByWorkflow.set(s.workflowId, t);
				return await Promise.resolve(t);
			},
			candidate: async (s, p, op, t, kinds) => {
				candidateCalls++;
				expect(p.optimizerModelRef).toBe('native-r38-model');
				expect(kinds).toEqual(['parallelize_branches']);
				expect(t.scope).toEqual(s);
				const cand: TopologyCandidate = {
					proposalRef: 'optimizer-proposal',
					scope: s,
					operationRef: op,
					telemetryDigest: topologyDigest(t),
					baselineRevisionDigest: baselineDigest,
					candidateRevisionDigest: candidateDigest,
					canonicalRevisionId: 'canonical-f05-id',
					canonicalManifestDigest: topologyDigest('manifest'),
					canonicalPolicyEvidenceDigest: topologyDigest('policy'),
					optimizerModelRef: p.optimizerModelRef,
					policyReasonDigest: topologyDigest('reason'),
					graph: { ...t.graph, revisionDigest: candidateDigest, edges: [] },
					changes: [
						{
							kind: 'parallelize_branches',
							from: 'a',
							to: 'b',
							independenceEvidenceDigest: topologyDigest('independence'),
						},
					],
				};
				return await Promise.resolve(cand);
			},
			queueShadow: async (s, op, t, c) => {
				const q: TopologyShadowQueue = {
					scope: s,
					operationRef: op,
					baselineRevisionDigest: c.baselineRevisionDigest,
					candidateRevisionDigest: c.candidateRevisionDigest,
					cohortDigest: telemetryCohortDigest(t),
					snapshotDigest: topologyDigest('snapshot-' + s.workflowId),
					runId: 'shadow-' + s.workflowId,
					status: 'queued',
				};
				runs.set(s.workflowId, q);
				return await Promise.resolve(q);
			},
			shadow: async (s, q) => {
				shadowCalls++;
				expect(q).toEqual(runs.get(s.workflowId));
				if (pendingOnce) {
					pendingOnce = false;
					return await Promise.resolve({ status: 'pending' as const, runId: q.runId });
				}
				const t = telemetryByWorkflow.get(s.workflowId) as TopologyTelemetry,
					cases = t.cases.map((b, i) => {
						const seed = {
								tenantId: s.tenantId,
								workflowId: s.workflowId,
								baselineRevision: q.baselineRevisionDigest,
								candidateRevision: q.candidateRevisionDigest,
								runId: q.runId,
								eventId: b.eventId,
								captureDigest: b.captureDigest,
							},
							receipt: F46Receipt = {
								...seed,
								operationId: f78F46OperationId(seed),
								signerKeyId: 'f46-case',
								outputDigest:
									s.workflowId === 'bad' && i === 0 ? topologyDigest('changed') : b.outputDigest,
								metrics: { ...b.metrics, costMicros: 7500, latencyMs: 75 },
								policy: 'deny-external-writes',
								credentials: 'stub-only',
								externalWrites: 0,
								blockedWrites: 0,
							};
						return { receipt, signature: signF78F46Fixture(receipt, keys.privateKey) };
					});
				const nativeEvidenceDigest = createHash('sha256')
					.update(
						JSON.stringify(
							cases
								.map((c) => [c.receipt.eventId, topologyDigest(c)])
								.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)),
						),
					)
					.digest('hex');
				return await Promise.resolve({
					scope: s,
					runId: q.runId,
					baselineRevisionDigest: q.baselineRevisionDigest,
					candidateRevisionDigest: q.candidateRevisionDigest,
					cohortDigest: q.cohortDigest,
					snapshotDigest: q.snapshotDigest,
					status: 'complete' as const,
					nativeEvidenceDigest,
					nativePromotionEligible: true,
					cases,
				});
			},
			f46Signer: async (_s, id) => await Promise.resolve(id === 'f46-case' ? keys.publicKey : null),
			preview: async (s, p, op, q, summary) => {
				previewCalls++;
				expect(s.workflowId).toBe('good');
				expect(p.gitRepository).toBe('test/workflows');
				expect(summary).toMatchObject({
					passes: true,
					costReductionBps: 2500,
					latencyReductionBps: 2500,
					projectedMonthlySavingsMicros: '25000000',
				});
				const opened = previewCalls > 1;
				return await Promise.resolve({
					scope: s,
					operationRef: op,
					baselineRevisionDigest: q.baselineRevisionDigest,
					candidateRevisionDigest: q.candidateRevisionDigest,
					shadowEvidenceDigest: summary.evidenceDigest,
					previewId: 'f53-preview',
					status: opened ? ('preview_open' as const) : ('queued' as const),
					repository: opened ? 'test/workflows' : null,
					pullNumber: opened ? 12 : null,
					pullUrl: opened ? 'https://github.com/test/workflows/pull/12' : null,
					headCommit: opened ? 'a'.repeat(40) : null,
				});
			},
		};
		const svc = new TopologyAdvisorService(db, tx, authority),
			input = { workspaceId, workflowId: 'good', profileRef: 'profile' };
		await expect(
			svc.create(owner, 'fake', {
				...input,
				baselineMonthlyCostCents: 100000,
				shadowReplayVerified: true,
			}),
		).rejects.toThrow();
		await expect(svc.create(other, 'other', input)).rejects.toMatchObject({
			code: 'TOPOLOGY_SCOPE_DENIED',
		});
		const good = (await svc.create(owner, 'good', input)).result.id;
		expect((await svc.create(owner, 'good', input)).deduplicated).toBe(true);
		await expect(svc.create(owner, 'duplicate', input)).rejects.toMatchObject({
			code: 'TOPOLOGY_STATE_CONFLICT',
		});
		await expect(svc.getById(other, good)).rejects.toMatchObject({ code: 'TOPOLOGY_SCOPE_DENIED' });
		expect(telemetryCalls).toBe(0);
		expect(candidateCalls).toBe(0);
		expect(await svc.advanceNext(worker)).toMatchObject({ id: good, status: 'telemetry_verified' });
		expect(await svc.advanceNext(worker)).toMatchObject({
			id: good,
			status: 'candidate_registered',
		});
		expect(await svc.advanceNext(worker)).toMatchObject({ id: good, status: 'shadow_queued' });
		expect(await svc.advanceNext(worker)).toMatchObject({ id: good, status: 'shadow_queued' });
		expect(previewCalls).toBe(0);
		const outbox = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${outbox} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND topic='nrj8n.f78.advance' AND delivered_at IS NULL`,
			[tenantId],
		);
		expect(await svc.advanceNext(worker)).toMatchObject({ id: good, status: 'shadow_verified' });
		expect(await svc.getById(owner, good)).toMatchObject({
			summary: { passes: true, sampleCount: 1000, projectedMonthlySavingsMicros: '25000000' },
			preview: null,
		});
		expect(await svc.advanceNext(worker)).toMatchObject({ id: good, status: 'git_preview_queued' });
		expect(await svc.advanceNext(worker)).toMatchObject({ id: good, status: 'preview_open' });
		expect(await svc.getById(owner, good)).toMatchObject({
			status: 'preview_open',
			preview: { pullUrl: 'https://github.com/test/workflows/pull/12' },
		});
		expect(await svc.advanceNext(worker)).toBeNull();
		expect(shadowCalls).toBe(2);
		await expect(
			svc.update(owner, 'fake-merged', good, { version: 7, proposalStatus: 'merged' }),
		).rejects.toThrow();
		const table = '"' + (prefix + 'nrj8n_topology_advisor_f78').replace(/"/g, '""') + '"';
		await expect(
			db.query(
				`UPDATE ${table} SET summary_json='{}'::jsonb,version=version+1 WHERE tenant_id=$1 AND id=$2`,
				[tenantId, good],
			),
		).rejects.toThrow();
		const bad = (await svc.create(owner, 'bad', { ...input, workflowId: 'bad' })).result.id;
		for (const status of [
			'telemetry_verified',
			'candidate_registered',
			'shadow_queued',
			'shadow_rejected',
		])
			expect(await svc.advanceNext(worker)).toMatchObject({ id: bad, status });
		expect(await svc.getById(owner, bad)).toMatchObject({
			status: 'shadow_rejected',
			summary: { passes: false, nonParity: 1 },
			preview: null,
		});
		expect(previewCalls).toBe(2);
		const scheduled = (
			await svc.createSchedule(owner, 'schedule', { ...input, cadenceMinutes: 60 })
		).result;
		expect(await svc.listSchedules(owner, workspaceId, 'good')).toMatchObject([
			{ id: scheduled.id, enabled: true },
		]);
		expect(
			(await svc.updateSchedule(owner, 'pause', scheduled.id, { version: 1, enabled: false }))
				.result.enabled,
		).toBe(false);
		expect(
			(await svc.updateSchedule(owner, 'resume', scheduled.id, { version: 2, enabled: true }))
				.result.enabled,
		).toBe(true);
		const scheduleTable = '"' + (prefix + 'nrj8n_f78_schedules').replace(/"/g, '""') + '"',
			scope: TopologyScope = { tenantId, workspaceId, workflowId: 'repeat', actorId: 'owner' },
			scheduleId = randomUUID();
		await db.query(
			`INSERT INTO ${scheduleTable}(tenant_id,id,scope_json,profile_json,profile_digest,kinds_json,cadence_minutes,next_due_at,enabled,version) VALUES($1,$2,$3::jsonb,$4::jsonb,$5,'["parallelize_branches"]'::jsonb,60,clock_timestamp()-interval '1 minute',true,1)`,
			[
				tenantId,
				scheduleId,
				JSON.stringify(scope),
				JSON.stringify(profile),
				topologyDigest(profile),
			],
		);
		const tick = await svc.runDue(worker);
		expect(tick?.result).toMatchObject({ scheduleId, skippedExisting: false });
		expect(tick?.result.proposalId).toBeTruthy();
		expect(await svc.runDue(worker)).toBeNull();
	}, 120000);
});
