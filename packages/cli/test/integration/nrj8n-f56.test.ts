import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	DlpRedactionService,
	Nrj8nMutationCoordinator,
	type DlpAuthorizer,
	type DlpPolicy,
	type DlpPolicyProvider,
	type DlpKeyProvider,
	type LocalSemanticDetector,
} from 'n8n-core';
import { randomBytes, randomUUID } from 'node:crypto';

describe('F56 encrypted DLP output and explicit token access', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('blocks detector outage, preserves scoped tokenization, rejects policy changes and purges only expired values', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			reviewer = { tenantId, actorId: 'reviewer' };
		const workflowId = 'work-a',
			destinationType = 'r38_llm' as const;
		let policy: DlpPolicy = {
			mode: 'tokenize',
			ttlSeconds: 60,
			maxPayloadBytes: 65536,
			detectorProfileDigest: 'a'.repeat(64),
			allowDetokenize: true,
		};
		let detectorMode: 'ready' | 'outage' | 'wrong' = 'ready';
		const authorizer: DlpAuthorizer = async (p, w, d, action) =>
			Promise.resolve(
				p.tenantId === tenantId &&
					w === workflowId &&
					d === destinationType &&
					((p.actorId === 'owner' &&
						['scan', 'read_metadata', 'review', 'purge'].includes(action)) ||
						(p.actorId === 'worker' && action === 'egress') ||
						(p.actorId === 'reviewer' && action === 'detokenize')),
			);
		const policyProvider: DlpPolicyProvider = async (p, w, d) =>
			Promise.resolve(
				p.tenantId === tenantId && w === workflowId && d === destinationType ? { ...policy } : null,
			);
		const key = { id: 'key-v1', key: randomBytes(32) };
		const keys: DlpKeyProvider = {
			activeKey: async () => key,
			resolveKey: async (t, k) => (t === tenantId && k === key.id ? key : null),
		};
		const detector: LocalSemanticDetector = async (request) => {
			if (detectorMode === 'outage') return Promise.reject(new Error('local detector offline'));
			const index = request.text.indexOf('Alice Fixture');
			return Promise.resolve({
				scanId: request.scanId,
				inputDigest: request.inputDigest,
				profileDigest: detectorMode === 'wrong' ? 'b'.repeat(64) : request.profileDigest,
				complete: true,
				spans:
					index < 0 ? [] : [{ start: index, end: index + 'Alice Fixture'.length, type: 'person' }],
			});
		};
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const queryRunner = source.createQueryRunner();
					try {
						return await queryRunner.query(sql, params, useStructuredResult);
					} finally {
						await queryRunner.release();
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
		const service = new DlpRedactionService(
			db,
			coordinator,
			authorizer,
			policyProvider,
			keys,
			detector,
			randomBytes(32),
		);
		const input = {
			workflowId,
			destinationType,
			rawPayloadText: 'Alice Fixture demo@example.test authorization: Bearer ABCDEFGHIJKLMNOP',
		};
		await expect(service.create(worker, 'bad', input)).rejects.toMatchObject({
			code: 'DLP_ACCESS_DENIED',
		});
		const created = await Promise.all(
			Array.from({ length: 3 }, async () => await service.create(owner, 'create', input)),
		);
		expect(created.filter((r) => !r.deduplicated)).toHaveLength(1);
		const run = created[0].result,
			id = run.id;
		expect(run).toMatchObject({ status: 'ready', redactedEntityCount: 3, reason: 'tokenized' });
		expect(JSON.stringify(created)).not.toContain('Alice Fixture');
		expect(JSON.stringify(created)).not.toContain('demo@example.test');
		await expect(
			service.create(owner, 'create', { ...input, rawPayloadText: 'different fixture' }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, id)).toBeNull();
		await expect(
			service.readSanitizedForEgress(owner, id, workflowId, destinationType),
		).rejects.toMatchObject({ code: 'DLP_ACCESS_DENIED' });
		await expect(
			service.readSanitizedForEgress(
				{ ...worker, tenantId: randomUUID() },
				id,
				workflowId,
				destinationType,
			),
		).rejects.toMatchObject({ code: 'DLP_VALUE_UNAVAILABLE' });
		const output = await service.readSanitizedForEgress(worker, id, workflowId, destinationType),
			sanitized = output.toString();
		output.fill(0);
		expect(sanitized).not.toContain('Alice Fixture');
		expect(sanitized).not.toContain('demo@example.test');
		expect(sanitized).not.toContain('ABCDEFGHIJKLMNOP');
		const token = sanitized.match(/\[\[NRJ8N_VAULT:([a-f0-9-]{36})\]\]/)?.[1];
		if (!token) throw new Error('Missing opaque vault token');
		await expect(
			service.detokenize(worker, id, token, workflowId, destinationType),
		).rejects.toMatchObject({ code: 'DLP_ACCESS_DENIED' });
		const resolved = await service.detokenize(reviewer, id, token, workflowId, destinationType);
		expect(resolved.toString()).toBe('Alice Fixture');
		resolved.fill(0);
		const runTable = '"' + (prefix + 'nrj8n_dlp_redaction_pipes_f56').replace(/"/g, '""') + '"';
		const valueTable = '"' + (prefix + 'nrj8n_dlp_values_f56').replace(/"/g, '""') + '"';
		const idemTable = '"' + (prefix + 'nrj8n_idempotency_results').replace(/"/g, '""') + '"';
		for (const table of [runTable, valueTable, idemTable]) {
			const data = JSON.stringify(
				(await db.query(`SELECT * FROM ${table} WHERE tenant_id=$1`, [tenantId])).rows,
			);
			expect(data).not.toContain('Alice Fixture');
			expect(data).not.toContain('demo@example.test');
			expect(data).not.toContain('ABCDEFGHIJKLMNOP');
		}
		policy = { ...policy, mode: 'block' };
		await expect(
			service.readSanitizedForEgress(worker, id, workflowId, destinationType),
		).rejects.toMatchObject({ code: 'DLP_POLICY_CHANGED' });
		const blocked = await service.create(owner, 'block', input);
		expect(blocked.result).toMatchObject({ status: 'blocked', reason: 'sensitive_blocked' });
		expect(
			(
				await db.query(`SELECT item_id FROM ${valueTable} WHERE tenant_id=$1 AND run_id=$2`, [
					tenantId,
					blocked.result.id,
				])
			).rowCount,
		).toBe(0);
		detectorMode = 'outage';
		expect(
			(await service.create(owner, 'outage', { ...input, rawPayloadText: 'ordinary fixture' }))
				.result,
		).toMatchObject({ status: 'blocked', reason: 'detector_unavailable' });
		detectorMode = 'wrong';
		expect(
			(await service.create(owner, 'wrong', { ...input, rawPayloadText: 'ordinary fixture' }))
				.result,
		).toMatchObject({ status: 'blocked', reason: 'detector_invalid' });
		detectorMode = 'ready';
		policy = { ...policy, mode: 'tokenize' };
		expect(
			(
				await service.create(owner, 'obfuscated', {
					...input,
					rawPayloadText: 'demo\u200b@example.test',
				})
			).result,
		).toMatchObject({ status: 'blocked', reason: 'unsupported_encoding' });
		await expect(
			db.query(`DELETE FROM ${valueTable} WHERE tenant_id=$1 AND run_id=$2`, [tenantId, id]),
		).rejects.toThrow('DLP sealed value has not expired');
		// Expired storage fixture only: copy encrypted bytes without decrypting
		// to test DB TTL purge, never use it as a valid output.
		const expiredId = randomUUID(),
			past = Date.now() - 1000;
		const expiredPayload = { ...run, expiresAtMs: past, auditStatus: 'logged' };
		// Public DTO has id/status/version, but no plaintext. Select stored metadata
		// to construct the exact historical schema fixture.
		const stored = (
			await db.query<{ payload_json: Record<string, unknown> }>(
				`SELECT payload_json FROM ${runTable} WHERE tenant_id=$1 AND id=$2`,
				[tenantId, id],
			)
		).rows[0]?.payload_json;
		expect(stored).toBeDefined();
		await db.query(
			`INSERT INTO ${runTable}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum) VALUES($1,$2,$1,'ready',$3::jsonb,$4)`,
			[
				expiredId,
				tenantId,
				JSON.stringify({ ...stored, expiresAtMs: expiredPayload.expiresAtMs }),
				'a'.repeat(64),
			],
		);
		await db.query(
			`INSERT INTO ${valueTable}(tenant_id,run_id,item_id,kind,entity_types,envelope_json,expires_at_ms)
		 SELECT tenant_id,$3,item_id,kind,entity_types,envelope_json,$4 FROM ${valueTable} WHERE tenant_id=$1 AND run_id=$2 AND kind='output'`,
			[tenantId, id, expiredId, past],
		);
		expect(
			(await service.purgeExpired(owner, workflowId, destinationType, 'purge')).result.deleted,
		).toBe(1);
		expect(
			(
				await db.query(`SELECT item_id FROM ${valueTable} WHERE tenant_id=$1 AND run_id=$2`, [
					tenantId,
					id,
				])
			).rowCount,
		).toBe(4);
		await service.remove(owner, id, 'archive', 1);
		await expect(
			service.readSanitizedForEgress(worker, id, workflowId, destinationType),
		).rejects.toMatchObject({ code: 'DLP_VALUE_UNAVAILABLE' });
	}, 60_000);
});
