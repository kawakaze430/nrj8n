import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	Tier1ConnectorService,
	PROPOSED_TIER1_MATRIX,
	connectorDigest,
	signConnectorObservation,
	type ConnectorAuthority,
	type ConnectorContract,
	type ConnectorObservation,
	type Tier1Id,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';

describe('F49 real PostgreSQL signed connector certification and conservative upstream rate reservations', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('counts exact 30-connector cohort, isolates tenants, prevents rate replenishment and spoofed health', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			certifier = { tenantId, actorId: 'certifier' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			workspaceId = 'workspace',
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
			),
			tx = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
		const key = generateKeyPairSync('ed25519'),
			wrong = generateKeyPairSync('ed25519');
		const contracts = new Map<Tier1Id, ConnectorContract>(
			PROPOSED_TIER1_MATRIX.map((x) => [
				x.id,
				{
					tenantId,
					workspaceId,
					connectionRef: x.id + ':credential-' + x.id,
					connectorId: x.id,
					apiVersion: 'api-v1',
					contractRevision: 'contract-v1',
					suiteDigest: connectorDigest([x.id, 'suite-v1']),
					caseIds: ['auth', 'read', 'schema'],
					credentialRef: 'credential-' + x.id,
					keyScope: 'native-certifier',
				},
			]),
		);
		let signerRevoked = false,
			credentialRevoked = false;
		const authority: ConnectorAuthority = {
			authorize: async (p, s, action) =>
				await Promise.resolve(
					p.tenantId === tenantId &&
						s.workspaceId === workspaceId &&
						((p.actorId === 'owner' && action !== 'observe') ||
							(p.actorId === 'certifier' && action === 'observe')) &&
						(s.connectionRef === 'nightly-cohort' ||
							[...contracts.values()].some((c) => c.connectionRef === s.connectionRef)),
				),
			resolveContract: async (p, s, id, profile) =>
				await Promise.resolve(
					profile === 'profile' && p.tenantId === tenantId ? (contracts.get(id) ?? null) : null,
				),
			resolveSigner: async (p, c, id) =>
				await Promise.resolve(
					!signerRevoked && p.tenantId === c.tenantId && id === 'key' ? key.publicKey : null,
				),
			authorizeCredential: async (p, c) =>
				await Promise.resolve(!credentialRevoked && p.tenantId === c.tenantId),
			resolveNightlyCohort: async () =>
				await Promise.resolve(
					[...contracts.values()].map((c) => ({
						connectorId: c.connectorId,
						connectionRef: c.connectionRef,
					})),
				),
		};
		const svc = new Tier1ConnectorService(db, tx, authority),
			slack = contracts.get('slack') as ConnectorContract,
			s = { workspaceId, connectionRef: slack.connectionRef },
			register = { ...s, connectorId: 'slack', profileRef: 'profile', version: 0 };
		await expect(
			svc.create(owner, 'fake', { ...register, contractPassRate: 1, rateLimitRemaining: 1000000 }),
		).rejects.toThrow();
		await expect(svc.create(other, 'cross', register)).rejects.toMatchObject({
			code: 'CONNECTOR_SCOPE_DENIED',
		});
		expect((await svc.create(owner, 'register', register)).result.revision).toBe(1);
		expect((await svc.create(owner, 'register', register)).deduplicated).toBe(true);
		expect(await svc.health(owner, s)).toMatchObject({
			health: 'unavailable',
			rateLimit: null,
			nightlyTargetMet: false,
		});
		await expect(svc.health(other, s)).rejects.toMatchObject({ code: 'CONNECTOR_SCOPE_DENIED' });
		const now = Date.now(),
			observation = (
				c: ConnectorContract,
				runId: string,
				at = Date.now(),
				rateLimit: ConnectorObservation['rateLimit'] = {
					windowId: 'window-1',
					limit: 10,
					remaining: 5,
					resetAtMs: now + 60000,
				},
			): ConnectorObservation => ({
				contractDigest: connectorDigest(c),
				tenantId,
				workspaceId,
				connectionRef: c.connectionRef,
				connectorId: c.connectorId,
				suiteDigest: c.suiteDigest,
				caseResults: c.caseIds.map((caseId, index) => ({
					caseId,
					outcome: 'pass',
					latencyMs: 10 + index,
				})),
				rateLimit,
				observedAtMs: at,
				runId,
				keyId: 'key',
			});
		const signed = (body: ConnectorObservation) => ({
			body,
			signature: signConnectorObservation(body, key.privateKey),
		});
		const first = observation(slack, 'nightly-1', now);
		await expect(
			svc.recordObservation(owner, 'not-certifier', s, signed(first)),
		).rejects.toMatchObject({ code: 'CONNECTOR_SCOPE_DENIED' });
		await expect(
			svc.recordObservation(certifier, 'bad-signer', s, {
				body: first,
				signature: signConnectorObservation(first, wrong.privateKey),
			}),
		).rejects.toThrow('signature');
		const missing = { ...first, caseResults: first.caseResults.slice(0, 2) };
		await expect(
			svc.recordObservation(certifier, 'missing-case', s, signed(missing)),
		).rejects.toThrow();
		await svc.recordObservation(certifier, 'first', s, signed(first));
		expect(await svc.health(owner, s)).toMatchObject({
			health: 'observed-healthy',
			passRate: 1,
			p95Ms: 12,
			rateLimit: { remaining: 5, limit: 10 },
		});
		expect(await svc.nightly(owner, workspaceId, 'nightly-1')).toMatchObject({
			expected: 30,
			observed: 1,
			nightlyTargetMet: false,
			total: 3,
		});
		const op = (id: string, units: number) => ({
			operationId: id,
			requestDigest: connectorDigest(id),
			units,
		});
		const race = await Promise.allSettled([
			svc.reserve(owner, 'reserve-a', s, op('a', 3)),
			svc.reserve(owner, 'reserve-b', s, op('b', 3)),
		]);
		expect(race.filter((x) => x.status === 'fulfilled')).toHaveLength(1);
		const winner = race[0].status === 'fulfilled' ? 'a' : 'b';
		expect(await svc.health(owner, s)).toMatchObject({ rateLimit: { remaining: 2 } });
		expect((await svc.reserve(owner, 'replay-' + winner, s, op(winner, 3))).result).toMatchObject({
			replayed: true,
			remaining: 2,
		});
		await expect(
			svc.reserve(owner, 'changed-' + winner, s, {
				...op(winner, 3),
				requestDigest: connectorDigest('other'),
			}),
		).rejects.toThrow('already used');
		const refresh = observation(slack, 'refresh', now + 1000);
		await svc.recordObservation(certifier, 'refresh', s, signed(refresh));
		expect(await svc.health(owner, s)).toMatchObject({ rateLimit: { remaining: 2 } });
		const equiv = {
			...refresh,
			caseResults: refresh.caseResults.map((x) => ({ ...x, latencyMs: 1 })),
		};
		await expect(
			svc.recordObservation(certifier, 'equivocation', s, signed(equiv)),
		).rejects.toThrow('equivocation');
		await expect(svc.reserve(owner, 'exhaust', s, op('exhaust', 3))).rejects.toMatchObject({
			code: 'CONNECTOR_RATE_EXHAUSTED',
		});
		await svc.reserve(owner, 'rest', s, op('rest', 2));
		expect(await svc.health(owner, s)).toMatchObject({
			health: 'rate-limited',
			rateLimit: { remaining: 0 },
		});
		const contradictory = observation(slack, 'wrong-window', now + 2000, {
			windowId: 'window-2',
			limit: 100,
			remaining: 100,
			resetAtMs: now + 120000,
		});
		await svc.recordObservation(certifier, 'window', s, signed(contradictory));
		expect(await svc.health(owner, s)).toMatchObject({ rateLimit: null });
		await expect(
			svc.reserve(owner, 'no-replenish', s, op('no-replenish', 1)),
		).rejects.toMatchObject({ code: 'CONNECTOR_RATE_EXHAUSTED' });
		signerRevoked = true;
		expect(await svc.health(owner, s)).toMatchObject({ health: 'unavailable' });
		signerRevoked = false;
		credentialRevoked = true;
		await expect(svc.health(owner, s)).rejects.toMatchObject({ code: 'CONNECTOR_SCOPE_DENIED' });
		credentialRevoked = false;
		for (const [id, c] of contracts) {
			if (id === 'slack') continue;
			const scope = { workspaceId, connectionRef: c.connectionRef };
			await svc.create(owner, 'register-' + id, {
				...scope,
				connectorId: id,
				profileRef: 'profile',
				version: 0,
			});
			await svc.recordObservation(
				certifier,
				'obs-' + id,
				scope,
				signed(observation(c, 'nightly-1', Date.now(), null)),
			);
		}
		expect(await svc.nightly(owner, workspaceId, 'nightly-1')).toMatchObject({
			expected: 30,
			observed: 30,
			passed: 90,
			total: 90,
			nightlyTargetMet: true,
			missing: [],
		});
		expect(await svc.nightly(owner, workspaceId, 'different-run')).toMatchObject({
			observed: 0,
			nightlyTargetMet: false,
		});
		const named = (v: string) => '"' + (prefix + v).replaceAll('"', '""') + '"';
		await expect(
			db.query(
				`UPDATE ${named('nrj8n_f49_rate_budgets')} SET remaining=rate_limit WHERE tenant_id=$1 AND connection_ref=$2`,
				[tenantId, s.connectionRef],
			),
		).rejects.toThrow('replenishment');
		await expect(
			db.query(
				`UPDATE ${named('nrj8n_f49_observations')} SET signature=$3 WHERE tenant_id=$1 AND connection_ref=$2`,
				[tenantId, s.connectionRef, '0'.repeat(128)],
			),
		).rejects.toThrow('immutable');
		const revised = {
			...slack,
			contractRevision: 'contract-v2',
			suiteDigest: connectorDigest('suite-v2'),
		};
		contracts.set('slack', revised);
		await svc.create(owner, 'revision-2', { ...register, version: 1 });
		expect(await svc.health(owner, s)).toMatchObject({ revision: 2, health: 'unavailable' });
		await svc.recordObservation(
			certifier,
			'new-revision',
			s,
			signed(observation(revised, 'nightly-2', now + 3000)),
		);
		expect(await svc.health(owner, s)).toMatchObject({
			revision: 2,
			rateLimit: { remaining: 0 },
			health: 'rate-limited',
		});
		await svc.update(owner, 'deprecate', s, { version: 2, action: 'deprecate-to-mcp' });
		expect(await svc.health(owner, s)).toMatchObject({
			tier: 'mcp-http',
			health: 'deprecated-to-mcp',
			nightlyTargetMet: false,
		});
		await expect(
			svc.reserve(owner, 'after-deprecate', s, op('after-deprecate', 1)),
		).rejects.toMatchObject({ code: 'CONNECTOR_SCOPE_DENIED' });
	});
});
