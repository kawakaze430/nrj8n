import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { canonicalNrj8nJson } from '../../../prod-batch-1/db/nrj8n-mutation';
import { ConfiguredTopologyAdvisorAuthority } from '../../../prod-batch-16/features/r03-f78-configured-authority';
import {
	validateTopologyGraph,
	validateTopologyTelemetry,
	validateTopologyCandidate,
	telemetryCohortDigest,
	validateShadowQueue,
	evaluateTopologyShadow,
	validateTopologyPreview,
	topologyDigest,
	f78F46OperationId,
	signF78F46Fixture,
	type F46Receipt,
	type TopologyGraph,
	type TopologyTelemetry,
	type TopologyCandidate,
	type TopologyShadowQueue,
	type CompletedTopologyShadow,
	type TopologyScope,
	type TopologyProfile,
} from '../../../prod-batch-16/features/r03-f78-topology-evidence';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-16/features/r03-f78-topology-advisor';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F78 (topology-advisor) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000017800-CreateNrj8nR03F78Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_topology_advisor_f78');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-16/features/r03-f78-topology-advisor.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F78 exact native evidence and safe transformation policy', () => {
	const scope: TopologyScope = {
			tenantId: 'tenant',
			workspaceId: 'workspace',
			workflowId: 'workflow',
			actorId: 'owner',
		},
		base = topologyDigest('base'),
		candidateRev = topologyDigest('candidate'),
		op = topologyDigest('operation');
	const profile: TopologyProfile = {
		profileRef: 'profile',
		allowedKinds: [
			'parallelize_branches',
			'batch_requests',
			'prefix_cache',
			'llm_to_slm_downgrade',
		],
		gitProfileRef: 'git',
		gitRepository: 'team/workflows',
		optimizerModelRef: 'r38-model',
	};
	const node = (id: string, effect: 'pure' | 'read' | 'write' = 'read') => ({
		id,
		nodeType: 'native.node',
		effect,
		credentialScopeDigest: topologyDigest('scope'),
		configDigest: topologyDigest(['config', id]),
		modelRef: null,
		batchSize: 1,
		cacheTtlSeconds: 0,
		cacheScope: 'none' as const,
	});
	const graph: TopologyGraph = {
		revisionDigest: base,
		nodes: [node('a'), node('b'), node('c', 'write')],
		edges: [
			{ from: 'a', to: 'b' },
			{ from: 'a', to: 'c' },
			{ from: 'b', to: 'c' },
		],
	};
	function telemetry(): TopologyTelemetry {
		const now = Date.now();
		return {
			scope,
			telemetryRef: 'r07-capture',
			activeRevisionDigest: base,
			windowStartMs: now - 30 * 86400000,
			windowEndMs: now,
			observedExecutions: 12345,
			traceDigest: topologyDigest('trace'),
			graph,
			cases: Array.from({ length: 1000 }, (_, i) => ({
				eventId: 'run-' + i,
				captureDigest: topologyDigest(['input', i]),
				outputDigest: topologyDigest(['output', i]),
				status: 'success',
				metrics: {
					latencyMs: 100,
					costMicros: 10000,
					tokens: 10,
					jsonValid: true,
					qualityBps: 10000,
				},
			})),
			hotspots: [
				{ nodeId: 'a', traceSpanCount: 1000, p95Ms: 100, failures: 0, costMicros: '10000000' },
			],
		};
	}
	function candidate(t: TopologyTelemetry): TopologyCandidate {
		return {
			scope,
			proposalRef: 'proposal',
			operationRef: op,
			telemetryDigest: topologyDigest(t),
			baselineRevisionDigest: base,
			candidateRevisionDigest: candidateRev,
			canonicalRevisionId: 'f05-revision',
			canonicalManifestDigest: topologyDigest('manifest'),
			canonicalPolicyEvidenceDigest: topologyDigest('policy'),
			graph: {
				...graph,
				revisionDigest: candidateRev,
				edges: [
					{ from: 'a', to: 'c' },
					{ from: 'b', to: 'c' },
				],
			},
			changes: [
				{
					kind: 'parallelize_branches',
					from: 'a',
					to: 'b',
					independenceEvidenceDigest: topologyDigest('proof'),
				},
			],
			optimizerModelRef: profile.optimizerModelRef,
			policyReasonDigest: topologyDigest('reason'),
		};
	}
	it('validates actual topology change against immutable source graph and write causal ancestry', () => {
		const t = validateTopologyTelemetry(telemetry(), scope),
			c = candidate(t);
		expect(validateTopologyCandidate(c, t, op, profile.allowedKinds)).toEqual(c);
		expect(() =>
			validateTopologyGraph({ ...graph, edges: [...graph.edges, { from: 'c', to: 'a' }] }),
		).toThrow();
		expect(() =>
			validateTopologyTelemetry({ ...t, cases: [t.cases[0], ...t.cases.slice(0, 999)] }, scope),
		).toThrow();
		expect(() =>
			validateTopologyCandidate(
				{ ...c, telemetryDigest: topologyDigest('fake') },
				t,
				op,
				profile.allowedKinds,
			),
		).toThrow();
		expect(() =>
			validateTopologyCandidate(
				{
					...c,
					graph: {
						...c.graph,
						nodes: c.graph.nodes.map((n) =>
							n.id === 'c' ? { ...n, configDigest: topologyDigest('changed-write') } : n,
						),
					},
				},
				t,
				op,
				profile.allowedKinds,
			),
		).toThrow();
		expect(() =>
			validateTopologyCandidate(
				{
					...c,
					graph: {
						...c.graph,
						nodes: c.graph.nodes.map((n) =>
							n.id === 'a' ? { ...n, credentialScopeDigest: topologyDigest('escalated') } : n,
						),
					},
				},
				t,
				op,
				profile.allowedKinds,
			),
		).toThrow();
		expect(() =>
			validateTopologyCandidate(
				{
					...c,
					graph: { ...c.graph, edges: [{ from: 'b', to: 'c' }] },
					changes: [
						...c.changes,
						{
							kind: 'parallelize_branches',
							from: 'a',
							to: 'c',
							independenceEvidenceDigest: topologyDigest('fake'),
						},
					],
				},
				t,
				op,
				profile.allowedKinds,
			),
		).toThrow();
	});
	it('independently checks all 1,000 canonical F46 signatures, exact captures and integer savings', () => {
		const keys = generateKeyPairSync('ed25519'),
			t = telemetry(),
			c = candidate(t);
		const q: TopologyShadowQueue = {
			scope,
			operationRef: op,
			baselineRevisionDigest: base,
			candidateRevisionDigest: candidateRev,
			cohortDigest: telemetryCohortDigest(t),
			snapshotDigest: topologyDigest('snapshot'),
			runId: 'f46-run',
			status: 'queued',
		};
		expect(validateShadowQueue(q, t, c, op)).toEqual(q);
		const cases = t.cases.map((b) => {
			const seed = {
					tenantId: scope.tenantId,
					workflowId: scope.workflowId,
					baselineRevision: base,
					candidateRevision: candidateRev,
					runId: q.runId,
					eventId: b.eventId,
					captureDigest: b.captureDigest,
				},
				receipt: F46Receipt = {
					...seed,
					operationId: f78F46OperationId(seed),
					signerKeyId: 'signer',
					outputDigest: b.outputDigest,
					metrics: { ...b.metrics, latencyMs: 75, costMicros: 7500 },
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
						.map((x) => [x.receipt.eventId, topologyDigest(x)])
						.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)),
				),
			)
			.digest('hex');
		const completed: CompletedTopologyShadow = {
			scope,
			runId: q.runId,
			baselineRevisionDigest: base,
			candidateRevisionDigest: candidateRev,
			cohortDigest: q.cohortDigest,
			snapshotDigest: q.snapshotDigest,
			status: 'complete',
			nativeEvidenceDigest,
			nativePromotionEligible: true,
			cases,
		};
		const keyFor = (id: string) => (id === 'signer' ? keys.publicKey : undefined),
			summary = evaluateTopologyShadow(completed, t, q, keyFor);
		expect(summary).toMatchObject({
			passes: true,
			sampleCount: 1000,
			costReductionBps: 2500,
			latencyReductionBps: 2500,
			projectedMonthlySavingsMicros: '30862500',
		});
		expect(() =>
			evaluateTopologyShadow({ ...completed, cases: cases.slice(1) }, t, q, keyFor),
		).toThrow();
		expect(() =>
			evaluateTopologyShadow({ ...completed, cases: [cases[1], ...cases.slice(1)] }, t, q, keyFor),
		).toThrow();
		expect(() =>
			evaluateTopologyShadow(
				{ ...completed, nativeEvidenceDigest: topologyDigest('fake') },
				t,
				q,
				keyFor,
			),
		).toThrow();
		expect(() =>
			evaluateTopologyShadow(
				{
					...completed,
					cases: [
						{
							...cases[0],
							receipt: {
								...cases[0].receipt,
								metrics: { ...cases[0].receipt.metrics, costMicros: 1 },
							},
						},
						...cases.slice(1),
					],
				},
				t,
				q,
				keyFor,
			),
		).toThrow();
		const preview = {
			scope,
			operationRef: op,
			baselineRevisionDigest: base,
			candidateRevisionDigest: candidateRev,
			shadowEvidenceDigest: summary.evidenceDigest,
			previewId: 'f53-id',
			status: 'preview_open',
			repository: 'team/workflows',
			pullNumber: 9,
			pullUrl: 'https://github.com/team/workflows/pull/9',
			headCommit: 'a'.repeat(40),
		};
		expect(validateTopologyPreview(preview, q, summary, op)).toMatchObject({ pullNumber: 9 });
		expect(() =>
			validateTopologyPreview(
				{ ...preview, pullUrl: 'https://github.com.evil/team/workflows/pull/9' },
				q,
				summary,
				op,
			),
		).toThrow();
		expect(() => validateTopologyPreview(preview, q, { ...summary, passes: false }, op)).toThrow();
	});
	it('uses distinct trusted native service identities and exact scoped signed transport receipts', async () => {
		const names = ['native', 'r07', 'r38', 'f46', 'f53'] as const,
			keys = new Map(names.map((n) => [n, generateKeyPairSync('ed25519')])),
			caseKey = generateKeyPairSync('ed25519');
		const publicRecord = (key: typeof caseKey.publicKey, id: string) => ({
			keyId: id,
			pem: key.export({ type: 'spki', format: 'pem' }).toString(),
			expiresAtMs: Date.now() + 3600000,
		});
		const config = {
			...Object.fromEntries(
				names.map((n) => [
					n,
					{
						base: 'https://' + n + '.example.test',
						tokenEnv: n.toUpperCase() + '_TOKEN',
						keys: [publicRecord(keys.get(n)!.publicKey, n)],
					},
				]),
			),
			f46CaseKeys: [publicRecord(caseKey.publicKey, 'case')],
			bindings: [
				{
					tenantId: scope.tenantId,
					workspaceId: scope.workspaceId,
					workflowId: scope.workflowId,
					profile,
					configureActors: ['owner'],
					readActors: ['owner'],
					workerActors: ['worker'],
					f46CaseKeyIds: ['case'],
				},
			],
		};
		let wrongScope = false,
			calls = 0;
		const transport: typeof fetch = async (input, init) => {
			calls++;
			const url = new URL(
					typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
				),
				service = url.hostname.split('.')[0] as (typeof names)[number],
				purpose = url.pathname.slice(1);
			expect(init?.redirect).toBe('error');
			expect(init?.method).toBe('POST');
			if (typeof init?.body !== 'string') throw Error('Expected native JSON request.');
			const req = JSON.parse(init.body) as { request: unknown };
			const body = {
				service,
				purpose,
				scope: wrongScope ? { ...scope, tenantId: 'other' } : scope,
				requestDigest: topologyDigest(req.request),
				keyId: service,
				expiresAtMs: Date.now() + 60000,
				result: service === 'native' ? { allowed: true } : telemetry(),
			};
			const signature = sign(
				null,
				Buffer.from(canonicalNrj8nJson(['nrj8n-f78-provider-v1', body])),
				keys.get(service)!.privateKey,
			).toString('hex');
			return await Promise.resolve(new Response(JSON.stringify({ body, signature })));
		};
		const auth = new ConfiguredTopologyAdvisorAuthority(
			JSON.stringify(config),
			() => 'test-token',
			async () => await Promise.resolve(true),
			transport,
		);
		expect(await auth.authorize({ tenantId: 'tenant', actorId: 'owner' }, scope, 'configure')).toBe(
			true,
		);
		expect(await auth.profile(scope, 'profile')).toEqual(profile);
		expect((await auth.telemetry(scope, profile, op)).cases).toHaveLength(1000);
		expect(calls).toBe(2);
		expect(await auth.authorize({ tenantId: 'other', actorId: 'owner' }, scope, 'configure')).toBe(
			false,
		);
		expect(calls).toBe(2);
		wrongScope = true;
		await expect(auth.telemetry(scope, profile, op)).rejects.toMatchObject({
			code: 'TOPOLOGY_SCOPE_DENIED',
		});
	});
});
