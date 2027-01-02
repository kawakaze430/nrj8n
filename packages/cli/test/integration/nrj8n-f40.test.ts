import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PlatformIntegrationService,
	platformDigest,
	signPlatformAuthorization,
	signPlatformReceipt,
	signPlatformDispatch,
	type PlatformAuthority,
	type PlatformOidcClaims,
	type PlatformAuthorizationReceipt,
	type PlatformStage,
	type PlatformBindingReceipt,
	type PlatformDispatchReceipt,
	type PlatformOperation,
} from 'n8n-core';
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';

describe('F40 real PostgreSQL P3 binding, standalone fallback and native dispatch recovery', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('requires exact JWT/ReBAC scope, full signed contract receipts, and lookup before any remote submission', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			native = { tenantId, actorId: 'owner', workspaceId: 'workspace' },
			other = { tenantId: randomUUID(), actorId: 'owner', workspaceId: 'workspace' },
			worker = { tenantId, actorId: 'bridge-worker' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
				{
					async query(sql, params, useStructuredResult) {
						const r = source.createQueryRunner();
						try {
							return await r.query(sql, params, useStructuredResult);
						} finally {
							await r.release();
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
		const oidc = generateKeyPairSync('rsa', { modulusLength: 2048 }),
			r22 = generateKeyPairSync('ed25519'),
			peer = generateKeyPairSync('ed25519'),
			issuer = 'https://issuer.example.invalid';
		const nowSeconds = Math.floor(Date.now() / 1000),
			claims: PlatformOidcClaims = {
				iss: issuer,
				aud: 'P3-KESTREL-AGENTIC-OS',
				sub: native.actorId,
				tenantId,
				workspaceId: native.workspaceId,
				scope: 'r03:bootstrap r03:invoke r03:detach',
				iat: nowSeconds,
				nbf: nowSeconds,
				exp: nowSeconds + 180,
				jti: randomUUID(),
			};
		const jwt = (c: PlatformOidcClaims, key = oidc.privateKey) => {
			const prefix =
				Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'oidc', typ: 'at+jwt' })).toString(
					'base64url',
				) +
				'.' +
				Buffer.from(JSON.stringify(c)).toString('base64url');
			return (
				prefix + '.' + sign('RSA-SHA256', Buffer.from(prefix, 'ascii'), key).toString('base64url')
			);
		};
		const token = jwt(claims),
			traceparent = '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01';
		const stages: PlatformStage[] = [
			{ repo: 'R40', dependsOn: [], contractRef: 'intake-v1' },
			{ repo: 'R11', dependsOn: ['R40'], contractRef: 'spec-v1' },
			{ repo: 'R38', dependsOn: ['R11'], contractRef: 'router-v1' },
			{ repo: 'R08', dependsOn: [], contractRef: 'credential-v1' },
			{ repo: 'R03', dependsOn: ['R38', 'R08'], contractRef: 'workflow-v1' },
			{ repo: 'R15', dependsOn: ['R03'], contractRef: 'browser-v1' },
			{ repo: 'R25', dependsOn: ['R15'], contractRef: 'email-v1' },
			{ repo: 'R07', dependsOn: ['R25'], contractRef: 'telemetry-v1' },
		];
		const fixture = '"f40_provider_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(operation_id CHAR(64) PRIMARY KEY,receipt JSONB NOT NULL,signature CHAR(128) NOT NULL)`,
		);
		try {
			let localReady = true,
				missing = false,
				slow = false,
				forged = false,
				denyAuth = false,
				grantRevoked = false,
				unknown = false,
				lostAck = true,
				dispatchCalls = 0,
				abortObserved = false;
			const authority: PlatformAuthority = {
				issuer,
				resolveOidcKey: async (id) => await Promise.resolve(id === 'oidc' ? oidc.publicKey : null),
				authorizeOidc: async (raw, c, action, requestDigest) => {
					if (denyAuth) return null;
					const issuedAtMs = Date.now(),
						body: PlatformAuthorizationReceipt = {
							tenantId: c.tenantId,
							actorId: c.sub,
							workspaceId: c.workspaceId,
							tokenDigest: createHash('sha256').update(raw, 'utf8').digest('hex'),
							action,
							requestDigest,
							decisionId: 'decision-' + platformDigest([action, requestDigest]).slice(0, 32),
							policyRevision: 'policy-v1',
							issuedAtMs,
							expiresAtMs: issuedAtMs + 60000,
							grantRef: 'grant-' + requestDigest.slice(0, 32),
							keyId: 'r22',
						};
					return await Promise.resolve({
						body,
						signature: signPlatformAuthorization(body, r22.privateKey),
					});
				},
				resolveRebacSigner: async (id) =>
					await Promise.resolve(id === 'r22' ? r22.publicKey : null),
				resolveProfile: async (p, ref) =>
					await Promise.resolve(p.tenantId === tenantId && ref === 'profile' ? stages : null),
				localReady: async () => await Promise.resolve(localReady),
				probe: async (p, stage, planDigest, trace, signal) => {
					if (stage.repo === 'R15' && missing) return null;
					if (stage.repo === 'R15' && slow) {
						await new Promise<void>((resolve) =>
							signal.addEventListener(
								'abort',
								() => {
									abortObserved = true;
									resolve();
								},
								{ once: true },
							),
						);
						return null;
					}
					const issuedAtMs = Date.now(),
						body: PlatformBindingReceipt = {
							tenantId: p.tenantId,
							actorId: p.actorId,
							workspaceId: p.workspaceId,
							planDigest,
							authorizationDigest: platformDigest(p),
							repo: stage.repo,
							contractRef: stage.contractRef,
							status: 'available',
							traceparent: trace,
							issuedAtMs,
							expiresAtMs: Math.min(p.expiresAtMs, issuedAtMs + 55000),
							keyId: 'repo',
						};
					const signature = signPlatformReceipt(
						body,
						stage.repo === 'R15' && forged ? r22.privateKey : peer.privateKey,
					);
					return await Promise.resolve({ body, signature });
				},
				resolveRepoSigner: async (repo, id) =>
					await Promise.resolve(id === 'repo' ? peer.publicKey : null),
				authorizeWorker: async (p, w) =>
					await Promise.resolve(
						p.tenantId === tenantId &&
							p.actorId === worker.actorId &&
							(w === undefined || w === native.workspaceId),
					),
				checkGrant: async () => await Promise.resolve(grantRevoked ? 'revoked' : 'valid'),
				lookup: async (op) => {
					if (unknown) return { state: 'unknown' };
					const row = (
						await db.query<{ receipt: PlatformDispatchReceipt; signature: string }>(
							`SELECT receipt,signature FROM ${fixture} WHERE operation_id=$1`,
							[op.operationId],
						)
					).rows[0];
					return row
						? { state: 'found', body: row.receipt, signature: row.signature }
						: { state: 'absent' };
				},
				canDispatchIdempotently: async () => await Promise.resolve(true),
				dispatch: async (op: PlatformOperation) => {
					dispatchCalls++;
					const body: PlatformDispatchReceipt = {
							tenantId: op.tenantId,
							workspaceId: op.workspaceId,
							bindingId: op.bindingId,
							operationId: op.operationId,
							requestDigest: op.requestDigest,
							traceparent: op.traceparent,
							providerRunRef: 'native-run-' + dispatchCalls,
							acceptedAtMs: Date.now(),
							keyId: 'repo',
						},
						signature = signPlatformDispatch(body, peer.privateKey);
					await db.query(
						`INSERT INTO ${fixture}(operation_id,receipt,signature) VALUES($1,$2::jsonb,$3)`,
						[op.operationId, JSON.stringify(body), signature],
					);
					if (lostAck) {
						lostAck = false;
						throw Error('Native transport acknowledgement lost.');
					}
					return { body, signature };
				},
			};
			const svc = new PlatformIntegrationService(db, tx, authority),
				input = { profileRef: 'profile', traceparent };
			await expect(
				svc.create(native, 'fake', token, {
					...input,
					simulatedHopOverheadMs: 0,
					standaloneGuaranteeVerified: true,
				}),
			).rejects.toThrow();
			await expect(svc.create(other, 'wrong-tenant', token, input)).rejects.toMatchObject({
				code: 'PLATFORM_SCOPE_DENIED',
			});
			const badToken = jwt({ ...claims, exp: nowSeconds - 1 });
			await expect(svc.create(native, 'expired-token', badToken, input)).rejects.toThrow('Expired');
			denyAuth = true;
			await expect(svc.create(native, 'denied', token, input)).rejects.toMatchObject({
				code: 'PLATFORM_R22_DENIED',
			});
			denyAuth = false;
			missing = true;
			const fallback = (await svc.create(native, 'fallback', token, input)).result;
			expect(fallback).toMatchObject({
				status: 'standalone-local-fallback',
				missing: ['R15'],
				localReady: true,
			});
			expect(fallback.probeElapsedMs).toBeGreaterThanOrEqual(0);
			missing = false;
			forged = true;
			const forgedResult = (await svc.create(native, 'forged', token, input)).result;
			expect(forgedResult).toMatchObject({ status: 'standalone-local-fallback', missing: ['R15'] });
			forged = false;
			slow = true;
			const delayed = (await svc.create(native, 'timeout', token, input)).result;
			expect(delayed.status).toBe('standalone-local-fallback');
			expect(delayed.probeElapsedMs).toBeLessThan(500);
			expect(abortObserved).toBe(true);
			slow = false;
			localReady = false;
			const blocked = (await svc.create(native, 'blocked', token, input)).result;
			expect(blocked.status).toBe('blocked');
			localReady = true;
			const bound = (await svc.create(native, 'bound', token, input)).result;
			expect(bound).toMatchObject({ status: 'bound', missing: [], localReady: true });
			expect((await svc.create(native, 'bound', token, input)).deduplicated).toBe(true);
			await expect(svc.getById(other, bound.id)).rejects.toMatchObject({
				code: 'PLATFORM_NOT_FOUND',
			});
			await expect(svc.getById({ ...native, actorId: 'peer' }, bound.id)).rejects.toMatchObject({
				code: 'PLATFORM_NOT_FOUND',
			});
			const invocation = {
				bindingId: bound.id,
				workflowRef: 'workflow',
				inputRef: 'opaque-input',
				inputDigest: platformDigest('input'),
				traceparent,
			};
			await expect(
				svc.requestInvocation(native, 'fallback-invoke', token, {
					...invocation,
					bindingId: fallback.id,
				}),
			).rejects.toMatchObject({ code: 'OWNxx_PROVIDER_UNAVAILABLE' });
			const queued = (await svc.requestInvocation(native, 'invoke', token, invocation)).result;
			expect((await svc.requestInvocation(native, 'invoke', token, invocation)).deduplicated).toBe(
				true,
			);
			expect(queued.status).toBe('queued');
			expect(dispatchCalls).toBe(0);
			await expect(svc.dispatchNext(native)).rejects.toMatchObject({
				code: 'PLATFORM_WORKER_DENIED',
			});
			const name = (n: string) => '"' + (prefix + n).replaceAll('"', '""') + '"';
			const ready = async () =>
				await db.query(
					`UPDATE ${name('nrj8n_mutation_outbox')} SET available_at=clock_timestamp() WHERE tenant_id=$1 AND topic='nrj8n.f40.platform-dispatch' AND delivered_at IS NULL`,
					[tenantId],
				);
			unknown = true;
			await expect(svc.dispatchNext(worker)).rejects.toMatchObject({
				code: 'PLATFORM_OUTCOME_UNKNOWN',
			});
			expect(dispatchCalls).toBe(0);
			unknown = false;
			await ready();
			await expect(svc.dispatchNext(worker)).rejects.toThrow('acknowledgement lost');
			expect(dispatchCalls).toBe(1);
			await ready();
			expect(await svc.dispatchNext(worker)).toEqual({ id: queued.id, status: 'accepted' });
			expect(dispatchCalls).toBe(1);
			const next = (
				await svc.requestInvocation(native, 'second', token, {
					...invocation,
					inputDigest: platformDigest('next'),
				})
			).result;
			grantRevoked = true;
			expect(await svc.dispatchNext(worker)).toEqual({ id: next.id, status: 'cancelled' });
			expect(dispatchCalls).toBe(1);
			grantRevoked = false;
			const last = (
				await svc.requestInvocation(native, 'third', token, {
					...invocation,
					inputDigest: platformDigest('last'),
				})
			).result;
			await svc.detach(native, 'detach', token, bound.id, { version: 1, action: 'detach' });
			expect(await svc.dispatchNext(worker)).toEqual({ id: last.id, status: 'cancelled' });
			expect(dispatchCalls).toBe(1);
			await expect(
				svc.requestInvocation(native, 'after-detach', token, invocation),
			).rejects.toMatchObject({ code: 'OWNxx_PROVIDER_UNAVAILABLE' });
			const proofs = await db.query<{ count: string }>(
				`SELECT count(*)::text AS count FROM ${name('nrj8n_f40_probe_receipts')} WHERE tenant_id=$1 AND binding_id=$2`,
				[tenantId, bound.id],
			);
			expect(proofs.rows[0]?.count).toBe('8');
			const saved = await db.query<{ auth: string }>(
				`SELECT authorization_json::text AS auth FROM ${name('nrj8n_platform_integration_bindings_f40')} WHERE tenant_id=$1 AND id=$2`,
				[tenantId, bound.id],
			);
			expect(saved.rows[0]?.auth).not.toContain(token);
			await expect(
				db.query(`UPDATE ${name('nrj8n_f40_probe_receipts')} SET signature=$2 WHERE tenant_id=$1`, [
					tenantId,
					'0'.repeat(128),
				]),
			).rejects.toThrow('immutable');
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	});
});
