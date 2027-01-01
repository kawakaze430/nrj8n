import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomUUID, generateKeyPairSync } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	CapabilityCredentialService,
	type CapabilityAuthority,
} from 'n8n-core';
describe('F43 real tenant step capability issuance and one-time claim', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('rejects cross-node escalation, authenticates live R22 and claims exactly once under race', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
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
		const signer = { keyId: 'key-v1', ...generateKeyPairSync('ed25519') };
		let policy = 'rev-1',
			broker = true;
		const authority: CapabilityAuthority = {
			resolveEntitlement: async (p, c) =>
				p.tenantId === tenantId &&
				p.actorId === 'owner' &&
				c.workflowId === 'workflow' &&
				c.executionId === 'execution' &&
				c.stepId === 'step' &&
				c.nodeId === 'node' &&
				c.credentialRef === 'credential' &&
				c.action === 'stripe:read_only'
					? { ...c, vaultKeyId: 'vault', policyRevision: policy, allowed: true }
					: null,
			verifyBroker: async () => broker,
			authorizeGrant: async (p, c) => p.tenantId === c.tenantId && p.actorId === c.actorId,
			activeSigner: async () => signer,
			resolveSigningKey: async (_p, keyId) => (keyId === signer.keyId ? signer : null),
			resolvePublicKey: async (_p, keyId) => (keyId === signer.keyId ? signer.publicKey : null),
		};
		const service = new CapabilityCredentialService(db, coordinator, authority);
		const input = {
			workflowId: 'workflow',
			executionId: 'execution',
			stepId: 'step',
			nodeId: 'node',
			credentialRef: 'credential',
			action: 'stripe:read_only',
			inputDigest: 'a'.repeat(64),
			ttlSeconds: 120,
		};
		await expect(
			service.create(owner, 'write', { ...input, action: 'stripe:write' }),
		).rejects.toThrow();
		await expect(
			service.create(owner, 'adjacent', { ...input, stepId: 'adjacent' }),
		).rejects.toMatchObject({ code: 'CAPABILITY_ENTITLEMENT_DENIED' });
		broker = false;
		await expect(service.create(owner, 'offline', input)).rejects.toMatchObject({
			code: 'CAPABILITY_ENTITLEMENT_DENIED',
		});
		broker = true;
		const first = await service.create(owner, 'one', input),
			replay = await service.create(owner, 'one', input);
		expect(first.token).toBe(replay.token);
		expect(first.record.grantStatus).toBe('active');
		expect(JSON.stringify(first.record)).not.toContain(first.token);
		const table = '"' + (prefix + 'nrj8n_step_capability_tokens_f43').replace(/"/g, '""') + '"';
		const stored = await db.query(`SELECT * FROM ${table} WHERE id=$1`, [first.record.id]);
		expect(JSON.stringify(stored.rows)).not.toContain(first.token);
		await expect(service.create(owner, 'one', { ...input, ttlSeconds: 60 })).rejects.toMatchObject({
			code: 'IDEMPOTENCY_PAYLOAD_CONFLICT',
		});
		const { ttlSeconds, ...call } = input;
		expect(ttlSeconds).toBe(120);
		const request = { ...call, token: first.token };
		for (const v of [
			{ ...request, stepId: 'adjacent' },
			{ ...request, nodeId: 'other' },
			{ ...request, executionId: 'other' },
			{ ...request, action: 'gmail:draft_only' },
			{ ...request, credentialRef: 'other' },
			{ ...request, inputDigest: 'b'.repeat(64) },
		]) {
			await expect(
				service.consume(owner, 'bad-' + JSON.stringify(v).length, v),
			).rejects.toMatchObject({ code: 'CAPABILITY_SCOPE_DENIED' });
		}
		await expect(
			service.consume({ ...owner, tenantId: randomUUID() }, 'cross', request),
		).rejects.toMatchObject({ code: 'CAPABILITY_SCOPE_DENIED' });
		policy = 'rev-2';
		await expect(service.consume(owner, 'policy', request)).rejects.toMatchObject({
			code: 'CAPABILITY_POLICY_CHANGED',
		});
		policy = 'rev-1';
		const attempts = await Promise.allSettled(
			Array.from(
				{ length: 25 },
				async (_, i) => await service.consume(owner, 'call-' + i, request),
			),
		);
		expect(attempts.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
		expect(attempts.filter((r) => r.status === 'rejected')).toHaveLength(24);
		expect((await service.getById(owner, first.record.id))?.grantStatus).toBe('consumed');
		await expect(service.create(owner, 'one', input)).rejects.toMatchObject({
			code: 'CAPABILITY_INACTIVE',
		});
		const revoked = await service.create(owner, 'revoked', input);
		await service.update(owner, revoked.record.id, 'revoke', {
			version: 1,
			grantStatus: 'revoked',
		});
		await expect(
			service.consume(owner, 'revoked-call', { ...call, token: revoked.token }),
		).rejects.toMatchObject({ code: 'CAPABILITY_INACTIVE' });
		const expired = await service.create(owner, 'expired', { ...input, ttlSeconds: 1 });
		await sleep(1100);
		expect((await service.getById(owner, expired.record.id))?.grantStatus).toBe('expired');
		await expect(
			service.consume(owner, 'expired-call', { ...call, token: expired.token }),
		).rejects.toMatchObject({ code: 'CAPABILITY_SCOPE_DENIED' });
	});
});
