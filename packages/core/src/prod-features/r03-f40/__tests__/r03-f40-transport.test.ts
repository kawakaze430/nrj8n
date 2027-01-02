import { generateKeyPairSync, sign } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { ConfiguredPlatformAuthority } from '../../../prod-batch-8/features/r03-f40-configured-authority';
import { PlatformAdapter } from '../../../prod-batch-8/features/r03-f40-platform-integration';
import {
	platformDigest,
	signPlatformAuthorization,
	signPlatformReceipt,
	type PlatformAuthorizationReceipt,
	type PlatformBindingReceipt,
	type PlatformStage,
} from '../../../prod-batch-8/features/r03-f40-platform-protocol';
describe('F40 configured transport boundary', () => {
	it('uses only deployment HTTPS endpoints, sends OIDC token only to R22, verifies signed peer responses and treats missing provider as degraded', async () => {
		const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }),
			r22 = generateKeyPairSync('ed25519'),
			peer = generateKeyPairSync('ed25519'),
			issuer = 'https://issuer.example.invalid',
			now = Date.now(),
			sec = Math.floor(now / 1000),
			tenantId = 'tenant',
			workspaceId = 'workspace',
			actorId = 'actor',
			traceparent = '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01';
		const body = {
			iss: issuer,
			aud: 'P3-KESTREL-AGENTIC-OS',
			sub: actorId,
			tenantId,
			workspaceId,
			scope: 'r03:bootstrap',
			iat: sec,
			nbf: sec,
			exp: sec + 180,
			jti: 'test',
		};
		const bytes =
				Buffer.from(JSON.stringify({ typ: 'at+jwt', alg: 'RS256', kid: 'oidc' })).toString(
					'base64url',
				) +
				'.' +
				Buffer.from(JSON.stringify(body)).toString('base64url'),
			token =
				bytes +
				'.' +
				sign('RSA-SHA256', Buffer.from(bytes, 'ascii'), rsa.privateKey).toString('base64url');
		const stages: PlatformStage[] = [
			{ repo: 'R40', dependsOn: [], contractRef: 'intake' },
			{ repo: 'R11', dependsOn: ['R40'], contractRef: 'spec' },
			{ repo: 'R38', dependsOn: ['R11'], contractRef: 'router' },
			{ repo: 'R08', dependsOn: [], contractRef: 'credentials' },
			{ repo: 'R03', dependsOn: ['R38', 'R08'], contractRef: 'workflow' },
			{ repo: 'R15', dependsOn: ['R03'], contractRef: 'browser' },
			{ repo: 'R25', dependsOn: ['R15'], contractRef: 'email' },
			{ repo: 'R07', dependsOn: ['R25'], contractRef: 'telemetry' },
		];
		const pem = (pair: typeof rsa, keyId: string) => ({
			keyId,
			pem: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
			expiresAtMs: now + 300000,
		});
		const endpoint = (name: string) => ({
			url: 'https://platform.example.invalid/' + name,
			credentialEnv: 'NATIVE_BRIDGE_TOKEN',
		});
		const config = {
			issuer,
			oidcKeys: [pem(rsa, 'oidc')],
			rebacKeys: [pem(r22, 'r22')],
			authorizeUrl: 'https://platform.example.invalid/authorize',
			grantCheck: endpoint('grant'),
			providers: stages.map((s) => ({
				repo: s.repo,
				probe: endpoint('probe/' + s.repo),
				keys: [pem(peer, 'peer')],
			})),
			profiles: [{ tenantId, workspaceId, profileRef: 'profile', stages }],
			workers: [],
			dispatch: {
				lookup: endpoint('lookup'),
				idempotency: endpoint('idempotency'),
				accept: endpoint('accept'),
			},
		};
		let unavailable = false;
		const request = vi.fn<typeof fetch>(async (url, init) => {
			expect(init?.redirect).toBe('error');
			expect(init?.signal).toBeDefined();
			if (typeof init?.body !== 'string') throw Error('Expected native JSON body.');
			const path = new URL(typeof url === 'string' ? url : url instanceof URL ? url.href : url.url)
					.pathname,
				input = JSON.parse(init.body) as {
					tenantId: string;
					workspaceId: string;
					actorId: string;
					requestDigest: string;
					principal: {
						tenantId: string;
						workspaceId: string;
						actorId: string;
						expiresAtMs: number;
					};
					stage: PlatformStage;
					planDigest: string;
					traceparent: string;
				};
			if (path === '/authorize') {
				expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer ' + token);
				const { createHash } = await import('node:crypto');
				const receipt: PlatformAuthorizationReceipt = {
					tenantId,
					workspaceId,
					actorId,
					tokenDigest: createHash('sha256').update(token).digest('hex'),
					action: 'bootstrap',
					requestDigest: input.requestDigest,
					decisionId: 'decision',
					policyRevision: 'policy',
					issuedAtMs: Date.now(),
					expiresAtMs: Date.now() + 60000,
					grantRef: 'grant-opaque',
					keyId: 'r22',
				};
				return Response.json({
					body: receipt,
					signature: signPlatformAuthorization(receipt, r22.privateKey),
				});
			}
			expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer bridge-secret');
			expect(init.body).not.toContain(token);
			expect(path).toBe('/probe/' + input.stage.repo);
			if (unavailable && input.stage.repo === 'R15')
				return new Response('offline', { status: 503 });
			const receipt: PlatformBindingReceipt = {
				tenantId,
				workspaceId,
				actorId,
				planDigest: input.planDigest,
				authorizationDigest: platformDigest(input.principal),
				repo: input.stage.repo,
				contractRef: input.stage.contractRef,
				status: 'available',
				traceparent: input.traceparent,
				issuedAtMs: Date.now(),
				expiresAtMs: input.principal.expiresAtMs,
				keyId: 'peer',
			};
			return Response.json({
				body: receipt,
				signature: signPlatformReceipt(receipt, peer.privateKey),
			});
		});
		const authority = new ConfiguredPlatformAuthority(
			JSON.stringify(config),
			(name) => (name === 'NATIVE_BRIDGE_TOKEN' ? 'bridge-secret' : undefined),
			async () => await Promise.resolve(true),
			request,
		);
		const adapter = new PlatformAdapter(authority),
			input = { profileRef: 'profile', traceparent };
		expect(await adapter.bootstrap(token, input, { tenantId, actorId, workspaceId })).toMatchObject(
			{ status: 'bound', missing: [], localReady: true },
		);
		unavailable = true;
		expect(await adapter.bootstrap(token, input, { tenantId, actorId, workspaceId })).toMatchObject(
			{ status: 'standalone-local-fallback', missing: ['R15'] },
		);
		expect(
			() =>
				new ConfiguredPlatformAuthority(
					JSON.stringify({ ...config, authorizeUrl: 'http://untrusted.invalid' }),
					() => undefined,
					async () => await Promise.resolve(false),
					request,
				),
		).toThrow();
		await expect(
			adapter.bootstrap(token, input, { tenantId: 'other', actorId, workspaceId }),
		).rejects.toMatchObject({ code: 'PLATFORM_SCOPE_DENIED' });
	});
});
