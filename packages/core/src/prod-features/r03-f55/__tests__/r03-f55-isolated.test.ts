import { generateKeyPairSync, randomBytes, randomUUID, sign, createHash } from 'node:crypto';
import {
	issueEmbedJwt,
	verifyEmbedJwt,
	embedKeyId,
	oauthProofKey,
	validateEmbedDag,
	embedSha256,
	type EmbedBinding,
} from '../../../prod-batch-11/features/r03-f55-embed-protocol';
import { ConfiguredEmbedAuthority } from '../../../prod-batch-11/features/r03-f55-configured-authority';
import { canonicalNrj8nJson } from '../../../prod-batch-1/db/nrj8n-mutation';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-11/features/r03-f55-embedded-ipaas';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F55 (embedded-ipaas) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000015500-CreateNrj8nR03F55Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_embedded_ipaas_sdks_f55');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-11/features/r03-f55-embedded-ipaas.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F55 real scoped Ed25519 capability and configured OAuth transport', () => {
	const keys = generateKeyPairSync('ed25519'),
		wrong = generateKeyPairSync('ed25519');
	const origin = 'https://host.example.test',
		binding: EmbedBinding = {
			tenantId: 'tenant',
			workspaceId: 'workspace',
			customerId: 'customer-one',
			actorId: 'actor',
			hostApp: 'isv_custom',
			registrationId: randomUUID(),
			origin,
			scopes: ['workflow:read', 'workflow:compile', 'connection:authorize'],
		};
	const kid = embedKeyId(keys.publicKey),
		keyFor = (id: string) => (id === kid ? keys.publicKey : undefined);
	const expected = { ...binding, issuer: 'issuer', requiredScope: 'workflow:compile' as const };
	it('rejects cross-tenant, origin, customer, registration, actor, scope, expiry and signature tampering', () => {
		for (let n = 0; n < 200; n++) {
			const { token, claims } = issueEmbedJwt(binding, 'issuer', keys.privateKey, 300, 1000 + n);
			expect(verifyEmbedJwt(token, expected, keyFor, 1000 + n)).toEqual(claims);
			for (const change of [
				{ tenantId: 'other' },
				{ workspaceId: 'other' },
				{ customerId: 'other' },
				{ actorId: 'other' },
				{ registrationId: randomUUID() },
				{ origin: 'https://evil.example.test' },
				{ hostApp: 'r21_chatwoot' as const },
				{ requiredScope: 'workflow:execute' as const },
				{ issuer: 'wrong' },
			])
				expect(() => verifyEmbedJwt(token, { ...expected, ...change }, keyFor, 1000 + n)).toThrow();
			expect(() => verifyEmbedJwt(token, expected, keyFor, 1300 + n)).toThrow();
			expect(() => verifyEmbedJwt(token, expected, () => wrong.publicKey, 1000 + n)).toThrow();
			const [h, p, s] = token.split('.');
			const body = JSON.parse(Buffer.from(p, 'base64url').toString()) as Record<string, unknown>;
			body.customerId = 'other';
			expect(() =>
				verifyEmbedJwt(
					h + '.' + Buffer.from(JSON.stringify(body)).toString('base64url') + '.' + s,
					expected,
					keyFor,
					1000 + n,
				),
			).toThrow();
		}
	});
	it('uses unique cryptographic one-time state and S256 PKCE, rejects graph cycles and missing endpoints', () => {
		const states = new Set<string>();
		for (let i = 0; i < 100; i++) {
			const p = oauthProofKey();
			expect(p.stateDigest).toBe(embedSha256(p.state));
			expect(p.challenge).toBe(createHash('sha256').update(p.verifier).digest('base64url'));
			expect(p.challengeMethod).toBe('S256');
			states.add(p.state);
		}
		expect(states.size).toBe(100);
		const graph = {
			nodes: [
				{ id: 'b', type: 'test', parameters: {} },
				{ id: 'a', type: 'test', parameters: {} },
			],
			edges: [{ from: 'a', to: 'b' }],
		};
		expect(validateEmbedDag(graph).order).toEqual(['a', 'b']);
		for (const edges of [
			[{ from: 'a', to: 'ghost' }],
			[
				{ from: 'a', to: 'b' },
				{ from: 'b', to: 'a' },
			],
			[
				{ from: 'a', to: 'b' },
				{ from: 'a', to: 'b' },
			],
			[{ from: 'a', to: 'a' }],
		])
			expect(() => validateEmbedDag({ ...graph, edges })).toThrow();
	});
	it('exchanges authorization code only at pinned endpoint and verifies scoped signed vault proof', async () => {
		const reg = {
				tenantId: binding.tenantId,
				workspaceId: binding.workspaceId,
				customerId: binding.customerId,
				hostApp: binding.hostApp,
				registrationId: binding.registrationId,
				profileRef: 'profile',
				brandName: 'OEM',
				allowedOrigins: [origin],
				allowedScopes: binding.scopes,
				monthlyQuota: 100,
			},
			provider = {
				providerRef: 'provider',
				authorizationUrl: 'https://provider.example.test/auth',
				tokenUrl: 'https://provider.example.test/token',
				clientId: 'client-id',
				clientSecretEnv: 'CLIENT_SECRET',
				redirectUri: origin + '/callback',
				scopes: ['read'],
				pkceRequired: true as const,
			};
		const trusted = {
			keyId: kid,
			pem: keys.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
			expiresAtMs: Date.now() + 3600000,
		};
		const { registrationId: _registration, ...profile } = reg;
		const config = {
			issuer: 'issuer',
			signKeyEnv: 'SIGN_KEY',
			pkceEncryptionKeyEnv: 'PKCE_KEY',
			bridgeBase: 'https://bridge.example.test/native',
			bridgeSecretEnv: 'BRIDGE_SECRET',
			bridgeKeys: [trusted],
			verifyKeys: [trusted],
			profiles: [
				{
					...profile,
					adminActorIds: ['admin'],
					workerActorIds: ['worker'],
					actorGrants: [{ actorId: binding.actorId, origins: [origin], scopes: binding.scopes }],
					providers: [provider],
				},
			],
		};
		const secrets: Record<string, string> = {
			SIGN_KEY: keys.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
			PKCE_KEY: randomBytes(32).toString('hex'),
			BRIDGE_SECRET: 'bridge-test-secret',
			CLIENT_SECRET: 'provider-test-secret',
		};
		const proof = oauthProofKey();
		let providerRequests = 0,
			stored = 0,
			badBinding = false;
		const nativeFetch: typeof fetch = async (input, init) => {
			const url = new URL(
				typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
			);
			expect(init?.redirect).toBe('error');
			if (url.href === provider.tokenUrl) {
				providerRequests++;
				if (!(init?.body instanceof URLSearchParams)) throw new Error('Missing OAuth form.');
				const body = new URLSearchParams(init.body);
				expect(body.get('grant_type')).toBe('authorization_code');
				expect(body.get('code')).toBe('code');
				expect(body.get('code_verifier')).toBe(proof.verifier);
				expect(body.get('client_secret')).toBe(secrets.CLIENT_SECRET);
				expect(body.get('redirect_uri')).toBe(provider.redirectUri);
				return await Promise.resolve(
					new Response(
						JSON.stringify({
							access_token: 'native-access-token',
							refresh_token: 'native-refresh-token',
							token_type: 'Bearer',
							scope: 'read',
						}),
					),
				);
			}
			expect(url.origin).toBe('https://bridge.example.test');
			if (typeof init?.body !== 'string') throw new Error('Missing signed bridge JSON.');
			const request = JSON.parse(init.body) as { request: Record<string, unknown> },
				purpose = url.pathname.split('/').at(-1) as string;
			let result: unknown = { allowed: true };
			if (purpose === 'oauth-store') {
				stored++;
				expect(request.request.tokens).toMatchObject({
					access_token: 'native-access-token',
					refresh_token: 'native-refresh-token',
				});
				result = {
					credentialRef: 'vault-ref',
					accountRef: 'account-ref',
					providerRef: 'provider',
					operationRef: 'oauth:test',
				};
			}
			const body = {
				tenantId: reg.tenantId,
				workspaceId: reg.workspaceId,
				customerId: badBinding ? 'other' : reg.customerId,
				hostApp: reg.hostApp,
				registrationId: reg.registrationId,
				actorId: binding.actorId,
				purpose,
				requestDigest: embedSha256(canonicalNrj8nJson(request.request)),
				keyId: kid,
				expiresAtMs: Date.now() + 60000,
				result,
			};
			const signature = sign(
				null,
				Buffer.from(canonicalNrj8nJson(['nrj8n-embed-bridge-v1', body])),
				keys.privateKey,
			).toString('hex');
			return await Promise.resolve(new Response(JSON.stringify({ body, signature })));
		};
		const authority = new ConfiguredEmbedAuthority(
			JSON.stringify(config),
			(key) => secrets[key],
			async () => await Promise.resolve(true),
			nativeFetch,
		);
		expect(await authority.allowActor(reg, binding.actorId, origin, ['connection:authorize'])).toBe(
			true,
		);
		const native = await authority.oauthProvider(reg, binding.actorId, 'provider');
		expect(native).not.toBeNull();
		if (!native) throw Error('Provider missing.');
		const receipt = await authority.exchangeOAuth(reg, binding.actorId, native, {
			operationRef: 'oauth:test',
			code: 'code',
			verifier: proof.verifier,
		});
		expect(receipt).toEqual({
			credentialRef: 'vault-ref',
			accountRef: 'account-ref',
			providerRef: 'provider',
			operationRef: 'oauth:test',
		});
		expect(JSON.stringify(receipt)).not.toContain('native-access-token');
		expect(providerRequests).toBe(1);
		expect(stored).toBe(1);
		await expect(
			authority.exchangeOAuth(
				reg,
				binding.actorId,
				{ ...native, redirectUri: 'https://evil.example.test' },
				{ operationRef: 'oauth:test', code: 'code', verifier: proof.verifier },
			),
		).rejects.toMatchObject({ code: 'EMBED_SCOPE_DENIED' });
		expect(providerRequests).toBe(1);
		badBinding = true;
		await expect(
			authority.allowActor(reg, binding.actorId, origin, ['connection:authorize']),
		).rejects.toMatchObject({ code: 'EMBED_SCOPE_DENIED' });
	});
});
