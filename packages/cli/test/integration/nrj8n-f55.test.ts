import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { generateKeyPairSync, randomBytes, randomUUID, createHash } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	EmbeddedIpaasService,
	embedKeyId,
	embedSha256,
	type EmbedAuthority,
	type EmbedOAuthProvider,
	type EmbedConnectionReceipt,
	type EmbedScope,
} from 'n8n-core';

describe('F55 real PostgreSQL embedded tenant/customer capability, OAuth and quota isolation', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('round trips scoped OAuth consent, recovers native vault receipt, reserves quota atomically and dispatches real compiler proof', async () => {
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
			origin = 'https://app.example.test',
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
			}),
			keys = generateKeyPairSync('ed25519');
		const allowedScopes: EmbedScope[] = [
			'workflow:read',
			'workflow:compile',
			'workflow:execute',
			'connection:read',
			'connection:authorize',
			'connection:revoke',
		];
		const provider: EmbedOAuthProvider = {
			providerRef: 'example',
			authorizationUrl: 'https://oauth.example.test/authorize',
			clientId: 'test-app',
			redirectUri: origin + '/callback',
			scopes: ['read'],
			pkceRequired: true,
		};
		const receipts = new Map<string, EmbedConnectionReceipt>(),
			dispatches = new Map<
				string,
				{
					executionId: string;
					compileId: string;
					compilerDigest: string;
					operationRef: string;
					status: 'accepted';
				}
			>();
		let exchanges = 0,
			revocations = 0,
			expectedChallenge = '',
			actorAllowed = true;
		const authority: EmbedAuthority = {
			resolveProfile: async (p, i) =>
				await Promise.resolve(
					p.tenantId === tenantId &&
						p.actorId === 'owner' &&
						i.workspaceId === workspaceId &&
						['one', 'two'].includes(i.customerId) &&
						i.profileRef === 'profile'
						? {
								tenantId,
								workspaceId,
								customerId: i.customerId,
								hostApp: i.hostApp,
								profileRef: 'profile',
								brandName: 'OEM',
								allowedOrigins: [origin],
								allowedScopes,
								monthlyQuota: 2,
							}
						: null,
				),
			admin: async (p, r) =>
				await Promise.resolve(
					p.tenantId === tenantId && r.tenantId === tenantId && p.actorId === 'owner',
				),
			allowActor: async (r, actorId, actualOrigin, scopes) =>
				await Promise.resolve(
					actorAllowed &&
						r.tenantId === tenantId &&
						actorId === 'guest-' + r.customerId &&
						actualOrigin === origin &&
						scopes.every((s) => allowedScopes.includes(s)),
				),
			oauthProvider: async (_r, _actor, ref) =>
				await Promise.resolve(ref === provider.providerRef ? provider : null),
			exchangeOAuth: async (r, actor, p, i) => {
				expect(r.customerId).toBe('one');
				expect(actor).toBe('guest-one');
				expect(p.redirectUri).toBe(origin + '/callback');
				expect(i.code).toBe('test-authorization-code');
				expect(createHash('sha256').update(i.verifier).digest('base64url')).toBe(expectedChallenge);
				exchanges++;
				receipts.set(i.operationRef, {
					providerRef: p.providerRef,
					credentialRef: 'native-vault-customer-one',
					accountRef: 'opaque-account',
					operationRef: i.operationRef,
				});
				throw Error('Lost native vault acknowledgement');
			},
			lookupOAuth: async (_r, _a, _p, operationRef) =>
				await Promise.resolve(receipts.get(operationRef) ?? null),
			compile: async (r, actor, i) => {
				expect(actor).toBe('guest-' + r.customerId);
				expect(i.connections).toHaveLength(1);
				expect(i.connections[0].credentialRef).toBe('native-vault-customer-one');
				return await Promise.resolve({
					compileId: 'compile-' + i.operationRef,
					compilerDigest: embedSha256(i.dagDigest),
					dagDigest: i.dagDigest,
					cost: 1,
					expiresAtMs: Date.now() + 120000,
				});
			},
			dispatch: async (r, actor, i) => {
				expect(r.customerId).toBe('one');
				expect(actor).toBe('guest-one');
				const value = dispatches.get(i.operationRef) ?? {
					executionId: 'execution-' + i.operationRef,
					compileId: i.compileId,
					compilerDigest: i.compilerDigest,
					operationRef: i.operationRef,
					status: 'accepted' as const,
				};
				dispatches.set(i.operationRef, value);
				return await Promise.resolve(value);
			},
			revokeCredential: async (r, actor, ref) => {
				expect(r.customerId).toBe('one');
				expect(actor).toBe('guest-one');
				expect(ref).toBe('native-vault-customer-one');
				revocations++;
				return await Promise.resolve(true);
			},
			worker: async (p, r) =>
				await Promise.resolve(
					p.tenantId === tenantId && r.tenantId === tenantId && p.actorId === 'worker',
				),
		};
		const svc = new EmbeddedIpaasService(
			db,
			tx,
			authority,
			'nrj8n-test-issuer',
			keys.privateKey,
			(id) => (id === embedKeyId(keys.publicKey) ? keys.publicKey : undefined),
			randomBytes(32),
		);
		const input = { workspaceId, customerId: 'one', hostApp: 'isv_custom', profileRef: 'profile' };
		await expect(
			svc.create(owner, 'forged', { ...input, monthlyQuota: 1000000, oauthAccessToken: 'secret' }),
		).rejects.toThrow();
		await expect(svc.create(other, 'cross', input)).rejects.toMatchObject({
			code: 'EMBED_SCOPE_DENIED',
		});
		const one = (await svc.create(owner, 'one', input)).result.id,
			two = (await svc.create(owner, 'two', { ...input, customerId: 'two' })).result.id;
		expect((await svc.create(owner, 'one', input)).deduplicated).toBe(true);
		await expect(
			svc.issue(owner, one, { actorId: 'guest-two', origin, scopes: allowedScopes }),
		).rejects.toMatchObject({ code: 'EMBED_SCOPE_DENIED' });
		await expect(
			svc.issue(owner, one, {
				actorId: 'guest-one',
				origin: 'https://untrusted.example.test',
				scopes: allowedScopes,
			}),
		).rejects.toMatchObject({ code: 'EMBED_SCOPE_DENIED' });
		const a = await svc.issue(owner, one, { actorId: 'guest-one', origin, scopes: allowedScopes }),
			b = await svc.issue(owner, two, { actorId: 'guest-two', origin, scopes: allowedScopes });
		await expect(svc.listConnections(tenantId, two, origin, a.token)).rejects.toMatchObject({
			code: 'EMBED_SCOPE_DENIED',
		});
		await expect(svc.listConnections(other.tenantId, one, origin, a.token)).rejects.toMatchObject({
			code: 'EMBED_SCOPE_DENIED',
		});
		await expect(
			svc.listConnections(tenantId, one, 'https://wrong.example.test', a.token),
		).rejects.toMatchObject({ code: 'EMBED_SCOPE_DENIED' });
		const start = await svc.beginOAuth(tenantId, one, origin, a.token, { providerRef: 'example' }),
			url = new URL(start.authorizationUrl),
			state = url.searchParams.get('state') as string;
		expectedChallenge = url.searchParams.get('code_challenge') as string;
		expect(url.origin).toBe('https://oauth.example.test');
		expect(url.searchParams.get('code_challenge_method')).toBe('S256');
		expect(state).toHaveLength(43);
		await expect(
			svc.finishOAuth(tenantId, two, origin, b.token, { state, code: 'test-authorization-code' }),
		).rejects.toMatchObject({ code: 'EMBED_SCOPE_DENIED' });
		await expect(
			svc.finishOAuth(tenantId, one, origin, a.token, { state, code: 'test-authorization-code' }),
		).rejects.toThrow('Lost native vault acknowledgement');
		const conn = await svc.finishOAuth(tenantId, one, origin, a.token, {
			state,
			code: 'test-authorization-code',
		});
		expect(conn).toMatchObject({
			providerRef: 'example',
			accountRef: 'opaque-account',
			status: 'active',
		});
		expect(conn).not.toHaveProperty('credentialRef');
		expect(exchanges).toBe(1);
		expect(
			(
				await svc.finishOAuth(tenantId, one, origin, a.token, {
					state,
					code: 'test-authorization-code',
				})
			).id,
		).toBe(conn.id);
		expect(exchanges).toBe(1);
		expect((await svc.listConnections(tenantId, two, origin, b.token)).connections).toEqual([]);
		const dag = {
			nodes: [
				{ id: 'one', type: 'native.trigger', parameters: {} },
				{ id: 'two', type: 'native.action', parameters: { value: 1 }, connectionRef: conn.id },
			],
			edges: [{ from: 'one', to: 'two' }],
		};
		await expect(
			svc.compile(tenantId, two, origin, b.token, 'cross-credential', dag),
		).rejects.toMatchObject({ code: 'EMBED_SCOPE_DENIED' });
		expect(await svc.compile(tenantId, one, origin, a.token, 'compile', dag)).toMatchObject({
			cost: 1,
		});
		const result = await Promise.allSettled(
			['a', 'b', 'c'].map(
				async (key) => await svc.execute(tenantId, one, origin, a.token, key, dag),
			),
		);
		const accepted = result.flatMap((r, index) =>
			r.status === 'fulfilled' ? [{ key: ['a', 'b', 'c'][index], result: r.value.result }] : [],
		);
		expect(accepted).toHaveLength(2);
		expect(
			result.filter((r) => r.status === 'rejected' && r.reason?.code === 'EMBED_QUOTA_EXCEEDED'),
		).toHaveLength(1);
		expect(
			(await svc.execute(tenantId, one, origin, a.token, accepted[0].key, dag)).deduplicated,
		).toBe(true);
		expect(dispatches.size).toBe(0);
		expect(await svc.dispatchNext(worker)).toMatchObject({ status: 'accepted' });
		expect(await svc.dispatchNext(worker)).toMatchObject({ status: 'accepted' });
		expect(await svc.dispatchNext(worker)).toBeNull();
		expect(dispatches.size).toBe(2);
		expect(
			await svc.invocation(tenantId, one, origin, a.token, accepted[0].result.id),
		).toMatchObject({ status: 'accepted' });
		await expect(
			svc.invocation(tenantId, two, origin, b.token, accepted[0].result.id),
		).rejects.toMatchObject({ code: 'EMBED_SCOPE_DENIED' });
		await expect(
			svc.revoke(tenantId, two, origin, b.token, 'bad-revoke', conn.id),
		).rejects.toMatchObject({ code: 'EMBED_SCOPE_DENIED' });
		expect(
			(await svc.revoke(tenantId, one, origin, a.token, 'revoke', conn.id)).result.status,
		).toBe('revoked');
		expect((await svc.listConnections(tenantId, one, origin, a.token)).connections).toEqual([]);
		await expect(svc.compile(tenantId, one, origin, a.token, 'revoked', dag)).rejects.toMatchObject(
			{ code: 'EMBED_SCOPE_DENIED' },
		);
		expect(await svc.revokeNext(worker)).toMatchObject({ status: 'revoked' });
		expect(revocations).toBe(1);
		actorAllowed = false;
		await expect(svc.listConnections(tenantId, one, origin, a.token)).rejects.toMatchObject({
			code: 'EMBED_SCOPE_DENIED',
		});
		actorAllowed = true;
		await svc.update(owner, 'suspend', one, { version: 1, status: 'suspended' });
		await expect(svc.listConnections(tenantId, one, origin, a.token)).rejects.toMatchObject({
			code: 'EMBED_SCOPE_DENIED',
		});
	}, 60000);
});
