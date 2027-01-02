import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	BrandedEmailService,
	type BrandedEmailAuthority,
	type VerifiedMailProfile,
	type RelayReceipt,
	emailDigest,
	signInboundMail,
	signRelayReceipt,
} from 'n8n-core';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';

describe('F26 real PostgreSQL durable branded mail and inbound evidence', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('uses authoritative sender profiles, durable signed relay acknowledgements and sender-bound inbound events', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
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
		const fixture = '"f26_relay_' + randomUUID().replaceAll('-', '') + '"';
		const named = (table: string) => '"' + (prefix + table).replaceAll('"', '""') + '"';
		const retryReady = async () =>
			await db.query(
				`UPDATE ${named('nrj8n_mutation_outbox')} SET available_at=clock_timestamp() WHERE tenant_id=$1 AND topic='nrj8n.r25.enqueue' AND delivered_at IS NULL`,
				[tenantId],
			);
		await db.query(
			`CREATE TABLE ${fixture}(operation_id CHAR(64) PRIMARY KEY, tenant_id TEXT NOT NULL, receipt JSONB NOT NULL, signature CHAR(128) NOT NULL, alias TEXT NOT NULL)`,
		);
		try {
			const signer = generateKeyPairSync('ed25519'),
				aliasKey = randomBytes(32),
				inboundKey = randomBytes(32);
			let unknown = false,
				lostAck = true,
				foreign = false,
				rotated = false,
				calls = 0;
			const authority: BrandedEmailAuthority = {
				authorize: async (p, w, action) =>
					await Promise.resolve(
						p.tenantId === tenantId &&
							w === 'workspace' &&
							(action === 'dispatch' || action === 'reply'
								? p.actorId === 'worker'
								: p.actorId === 'owner'),
					),
				authorizeWorker: async (p) =>
					await Promise.resolve(p.tenantId === tenantId && p.actorId === 'worker'),
				prepare: async (p, i) =>
					await Promise.resolve<VerifiedMailProfile>({
						...i,
						tenantId: foreign ? other.tenantId : p.tenantId,
						profileRevision: rotated ? 'v2' : 'v1',
						contentDigest: emailDigest(i.contentRef),
						senderDomain: 'sender.example.invalid',
						replyDomain: 'reply.example.invalid',
						dkimSelector: 's1',
						dkimPublicKeyDigest: emailDigest('native-dkim-key'),
						dkimAlgorithm: 'rsa-sha256',
						dnsOwnershipVerified: true,
						dmarcAligned: true,
						mtaStsEnforced: true,
					}),
				replyKey: async (p, keyId) =>
					await Promise.resolve(
						p.tenantId === tenantId && (keyId === undefined || keyId === 'reply-v1')
							? { keyId: 'reply-v1', key: aliasKey }
							: null,
					),
				inboundWebhookKey: async (p) =>
					await Promise.resolve(
						p.tenantId === tenantId && p.actorId === 'worker' ? inboundKey : null,
					),
				authorizeInbound: async (p, event, profile) =>
					await Promise.resolve(
						p.tenantId === tenantId &&
							profile.tenantId === tenantId &&
							(event.kind !== 'reply' || event.peerRef === profile.recipientRef),
					),
				lookup: async (p, b) => {
					if (unknown) return { state: 'unknown' };
					const row = (
						await db.query<{ receipt: RelayReceipt; signature: string }>(
							`SELECT receipt,signature FROM ${fixture} WHERE operation_id=$1 AND tenant_id=$2`,
							[b.operationId, p.tenantId],
						)
					).rows[0];
					return row
						? { state: 'found', receipt: row.receipt, signature: row.signature }
						: { state: 'absent' };
				},
				enqueueIdempotent: async (p, b, profile, replyTo) => {
					calls++;
					const receipt: RelayReceipt = {
						...b,
						keyId: 'fixture-r25',
						providerMessageRef: 'relay-' + b.messageId,
						dkimAlgorithm: profile.dkimAlgorithm,
						dkimAligned: true,
						mtaStsEnforced: true,
						enqueueDurationMs: 10,
					};
					const signature = signRelayReceipt(receipt, signer.privateKey);
					await db.query(
						`INSERT INTO ${fixture}(operation_id,tenant_id,receipt,signature,alias) VALUES($1,$2,$3::jsonb,$4,$5)`,
						[b.operationId, p.tenantId, JSON.stringify(receipt), signature, replyTo],
					);
					if (lostAck) {
						lostAck = false;
						throw Error('Relay acknowledgement lost');
					}
					return { receipt, signature };
				},
				resolveSigner: async (p, k) =>
					await Promise.resolve(
						p.tenantId === tenantId && k === 'fixture-r25' ? signer.publicKey : null,
					),
			};
			const service = new BrandedEmailService(db, coordinator, authority);
			const input = {
				workspaceId: 'workspace',
				profileRef: 'profile',
				recipientRef: 'recipient',
				contentRef: 'body-1',
			};
			await expect(
				service.create(owner, 'client-timing', { ...input, simulatedEnqueueMs: 1 }),
			).rejects.toThrow();
			await expect(
				service.create(owner, 'plaintext', { ...input, bodyText: 'secret' }),
			).rejects.toThrow();
			await expect(service.create(other, 'cross', input)).rejects.toMatchObject({
				code: 'MAIL_ACCESS_DENIED',
			});
			foreign = true;
			await expect(service.create(owner, 'foreign', input)).rejects.toMatchObject({
				code: 'MAIL_PROFILE_SCOPE',
			});
			foreign = false;
			const attempts = await Promise.all(
				Array.from({ length: 8 }, async () => await service.create(owner, 'create', input)),
			);
			const id = attempts[0].result.id;
			expect(new Set(attempts.map((a) => a.result.id))).toEqual(new Set([id]));
			expect(attempts.filter((a) => !a.deduplicated)).toHaveLength(1);
			await expect(
				service.create(owner, 'create', { ...input, contentRef: 'different' }),
			).rejects.toThrow();
			await expect(service.getById(other, id)).rejects.toMatchObject({ code: 'MAIL_NOT_FOUND' });
			await expect(service.dispatch(owner)).rejects.toMatchObject({ code: 'MAIL_WORKER_DENIED' });
			unknown = true;
			await expect(service.dispatch(worker)).rejects.toMatchObject({ code: 'MAIL_RELAY_UNKNOWN' });
			unknown = false;
			expect(calls).toBe(0);
			expect(await service.getById(owner, id)).toMatchObject({
				status: 'queued',
				enqueueDurationMs: null,
			});
			await retryReady();
			await expect(service.dispatch(worker)).rejects.toThrow('Relay acknowledgement lost');
			expect(calls).toBe(1);
			expect(await service.getById(owner, id)).toMatchObject({ status: 'queued' });
			await retryReady();
			rotated = true;
			await service.dispatch(worker);
			rotated = false;
			expect(calls).toBe(1);
			expect(await service.getById(owner, id)).toMatchObject({
				status: 'enqueued',
				enqueueDurationMs: 10,
			});
			expect(await service.dispatch(worker)).toBeNull();
			const sent = (
				await db.query<{ alias: string; receipt: RelayReceipt }>(
					`SELECT alias,receipt FROM ${fixture} WHERE tenant_id=$1`,
					[tenantId],
				)
			).rows[0];
			const event = {
				kind: 'reply',
				messageId: id,
				eventId: 'event-1',
				providerMessageRef: sent.receipt.providerMessageRef,
				peerRef: 'recipient',
				replyAlias: sent.alias,
				replyRef: 'reply-content',
				replyDigest: emailDigest('reply-content'),
			};
			const inbound = async (
				body: Record<string, unknown>,
				p = worker,
				key = inboundKey,
				offset = 0,
			) => {
				const time = Date.now() + offset,
					raw = Buffer.from(JSON.stringify(body));
				return await service.update(p, time, signInboundMail(p.tenantId, time, raw, key), raw);
			};
			await expect(inbound(event, worker, randomBytes(32))).rejects.toMatchObject({
				code: 'MAIL_WEBHOOK_DENIED',
			});
			await expect(inbound(event, worker, inboundKey, -301000)).rejects.toMatchObject({
				code: 'MAIL_WEBHOOK_DENIED',
			});
			await expect(inbound(event, other)).rejects.toMatchObject({ code: 'MAIL_WEBHOOK_DENIED' });
			await expect(inbound({ ...event, peerRef: 'intruder' })).rejects.toMatchObject({
				code: 'MAIL_INBOUND_SCOPE',
			});
			await expect(
				inbound({ ...event, replyAlias: 'wrong@reply.example.invalid' }),
			).rejects.toMatchObject({ code: 'MAIL_INBOUND_SCOPE' });
			await expect(
				inbound({ ...event, providerMessageRef: 'another-message' }),
			).rejects.toMatchObject({ code: 'MAIL_INBOUND_SCOPE' });
			expect((await inbound(event)).result).toMatchObject({ duplicate: false, id });
			expect((await inbound(event)).deduplicated).toBe(true);
			await expect(inbound({ ...event, replyRef: 'different' })).rejects.toThrow();
			expect(await service.getById(owner, id)).toMatchObject({ replyCount: 1, status: 'enqueued' });
			const delivered = {
				kind: 'delivered',
				messageId: id,
				eventId: 'delivered-1',
				providerMessageRef: sent.receipt.providerMessageRef,
			};
			await inbound(delivered);
			expect(await service.getById(owner, id)).toMatchObject({
				status: 'delivered',
				replyCount: 1,
			});
			await expect(
				inbound({ ...delivered, kind: 'bounced', eventId: 'bounce-1' }),
			).rejects.toThrow();
			await expect(
				db.query(
					`UPDATE ${named('nrj8n_comms_delivery_log_f26')} SET alias_digest=$3 WHERE tenant_id=$1 AND id=$2`,
					[tenantId, id, emailDigest('forged')],
				),
			).rejects.toThrow();
			await expect(
				db.query(
					`DELETE FROM ${named('nrj8n_r25_inbound_f26')} WHERE tenant_id=$1 AND event_id='event-1'`,
					[tenantId],
				),
			).rejects.toThrow();
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	});
});
