import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	PortfolioBusService,
	type PortfolioBusAuthority,
	type PortfolioCloudEvent,
	type JetStreamReceipt,
	signPortfolioWebhook,
	signJetStreamReceipt,
	portfolioDigest,
	portfolioIdentity,
	portfolioSubject,
} from 'n8n-core';
import { randomBytes, randomUUID, generateKeyPairSync } from 'node:crypto';

describe('F50 real PostgreSQL signed portfolio ingress and JetStream receipt/DLQ transport', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('deduplicates signed source events, preserves canonical data and trace, recovers lost broker acknowledgement and expires historical windows', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'webhook' },
			worker = { tenantId, actorId: 'worker' },
			owner = { tenantId, actorId: 'owner' },
			other = { tenantId: randomUUID(), actorId: 'webhook' },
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
		const fixture = '"f50_canonical_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(tenant_id TEXT NOT NULL,job_id TEXT PRIMARY KEY,event_json JSONB NOT NULL,status TEXT NOT NULL,cycle INTEGER NOT NULL DEFAULT 1)`,
		);
		try {
			const secret = randomBytes(32),
				keys = generateKeyPairSync('ed25519'),
				traceparent = '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01',
				privateValue = 'DATA_ONLY_IN_CANONICAL_FIXTURE';
			const base: PortfolioCloudEvent = {
				specversion: '1.0',
				id: 'event-1',
				source: '/r33/signatures',
				type: 'signet.document.signed',
				time: new Date().toISOString(),
				datacontenttype: 'application/json',
				traceparent,
				data: { privateValue },
			};
			const receipts = new Map<string, { receipt: JetStreamReceipt; signature: string }>();
			let published = 0,
				lostAck = true,
				unknown = false,
				canPublish = true;
			const authority: PortfolioBusAuthority = {
				resolveWebhookKey: async (pr, repo) =>
					pr.tenantId === tenantId && pr.actorId === 'webhook' && repo === 'r33' ? secret : null,
				authorizeIngress: async (pr, repo, event) =>
					pr.tenantId === tenantId &&
					repo === 'r33' &&
					event.source === '/r33/signatures' &&
					event.type.startsWith('signet.')
						? { maxAttempts: 1 }
						: null,
				authorize: async (pr, action) =>
					pr.tenantId === tenantId &&
					(action === 'dispatch' ? pr.actorId === 'worker' : pr.actorId === 'owner'),
				admitCanonical: async (tx, pr, event, id) => {
					const jobId = 'canonical-' + id;
					await tx.query(
						`INSERT INTO ${fixture}(tenant_id,job_id,event_json,status) VALUES($1,$2,$3::jsonb,'queued')`,
						[pr.tenantId, jobId, JSON.stringify(event)],
					);
					return { jobId, eventRef: jobId, eventDigest: portfolioDigest(event) };
				},
				recordCanonicalOutcome: async (tx, pr, jobId, outcome) => {
					const changed = await tx.query(
						`UPDATE ${fixture} SET status=$3,cycle=$4 WHERE tenant_id=$1 AND job_id=$2 RETURNING job_id`,
						[pr.tenantId, jobId, outcome.status, outcome.cycle],
					);
					if (changed.rowCount !== 1) throw Error('Canonical fixture missing.');
				},
				readCanonical: async (pr, jobId, eventRef) => {
					if (jobId !== eventRef) return null;
					return (
						(
							await db.query<{ event_json: PortfolioCloudEvent }>(
								`SELECT event_json FROM ${fixture} WHERE tenant_id=$1 AND job_id=$2`,
								[pr.tenantId, jobId],
							)
						).rows[0]?.event_json ?? null
					);
				},
				canPublishIdempotently: async () => canPublish,
				lookup: async (_pr, b) => {
					const receipt = receipts.get(b.messageId);
					return unknown
						? { state: 'unknown' }
						: receipt
							? { state: 'found', ...receipt }
							: { state: 'absent' };
				},
				publish: async (_pr, b, request) => {
					expect(request.subject).toBe(b.subject);
					expect(request.headers['Nats-Msg-Id']).toBe(b.messageId);
					expect(request.headers.traceparent).toBe(traceparent);
					expect(request.headers['Content-Type']).toBe('application/cloudevents+json');
					expect(portfolioDigest(JSON.parse(request.bytes.toString('utf8')))).toBe(b.eventDigest);
					published++;
					const receipt: JetStreamReceipt = {
						...b,
						stream: 'PORTFOLIO',
						sequence: published,
						keyId: 'broker',
						duplicate: false,
						durationMs: performance.now() % 1000,
					};
					const signed = { receipt, signature: signJetStreamReceipt(receipt, keys.privateKey) };
					receipts.set(b.messageId, signed);
					if (lostAck) {
						lostAck = false;
						throw Error('Broker accepted but acknowledgement lost.');
					}
					return signed;
				},
				resolveSigner: async (_pr, id) => (id === 'broker' ? keys.publicKey : null),
			};
			const service = new PortfolioBusService(db, coordinator, authority);
			const now = Number(
				(
					await db.query<{ ms: string }>(
						'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms',
					)
				).rows[0]?.ms,
			);
			function signed(
				event: PortfolioCloudEvent,
				nonce = randomBytes(16).toString('hex'),
				timestampMs = now,
				pr = p,
			) {
				const raw = Buffer.from(JSON.stringify(event)),
					sig = signPortfolioWebhook(
						{ tenantId: pr.tenantId, sourceRepo: 'r33', timestampMs, nonce },
						raw,
						secret,
					);
				return { raw, sig, nonce, timestampMs };
			}
			async function accept(event: PortfolioCloudEvent, nonce?: string) {
				const x = signed(event, nonce);
				return await service.create(p, 'r33', x.timestampMs, x.nonce, x.sig, x.raw);
			}
			const x = signed(base);
			await expect(
				service.create(
					p,
					'r33',
					x.timestampMs,
					x.nonce,
					x.sig,
					Buffer.from(JSON.stringify({ ...base, data: { forged: true } })),
				),
			).rejects.toMatchObject({ code: 'PORTFOLIO_WEBHOOK_INVALID' });
			const stale = signed(base, undefined, now - 301000);
			await expect(
				service.create(p, 'r33', stale.timestampMs, stale.nonce, stale.sig, stale.raw),
			).rejects.toMatchObject({ code: 'PORTFOLIO_WEBHOOK_INVALID' });
			await expect(
				service.create(other, 'r33', x.timestampMs, x.nonce, x.sig, x.raw),
			).rejects.toMatchObject({ code: 'PORTFOLIO_SIGNER_UNAVAILABLE' });
			await expect(
				accept({ ...base, traceparent: '00-' + '0'.repeat(32) + '-' + '2'.repeat(16) + '-01' }),
			).rejects.toThrow();
			await expect(accept({ ...base, type: 'aether.other.event' })).rejects.toMatchObject({
				code: 'PORTFOLIO_SOURCE_DENIED',
			});
			const admissions = await Promise.all(
				Array.from({ length: 20 }, async () => await accept(base)),
			);
			expect(admissions.filter((r) => !r.result.deduplicated)).toHaveLength(1);
			expect(new Set(admissions.map((r) => r.result.deliveryId)).size).toBe(1);
			const id = admissions[0].result.deliveryId;
			expect(
				(await db.query(`SELECT * FROM ${fixture} WHERE tenant_id=$1`, [tenantId])).rowCount,
			).toBe(1);
			await expect(accept({ ...base, data: { privateValue: 'changed' } })).rejects.toMatchObject({
				code: 'PORTFOLIO_EVENT_CONFLICT',
			});
			const nonce = randomBytes(16).toString('hex');
			await accept(base, nonce);
			await expect(accept({ ...base, id: 'another' }, nonce)).rejects.toMatchObject({
				code: 'IDEMPOTENCY_PAYLOAD_CONFLICT',
			});
			const eventTable =
					'"' + (prefix + 'nrj8n_portfolio_deliveries_f50').replace(/"/g, '""') + '"',
				dedupTable = '"' + (prefix + 'nrj8n_portfolio_dedup_f50').replace(/"/g, '""') + '"',
				nonceTable = '"' + (prefix + 'nrj8n_portfolio_nonces_f50').replace(/"/g, '""') + '"';
			const remaining = Number(
				(
					await db.query<{ seconds: string }>(
						`SELECT extract(epoch FROM (expires_at-clock_timestamp()))::text AS seconds FROM ${dedupTable} WHERE tenant_id=$1`,
						[tenantId],
					)
				).rows[0]?.seconds,
			);
			expect(remaining).toBeGreaterThan(604740);
			expect(remaining).toBeLessThanOrEqual(604800);
			await expect(
				db.query(`DELETE FROM ${dedupTable} WHERE tenant_id=$1`, [tenantId]),
			).rejects.toThrow('Active or recoverable portfolio dedup identity is immutable');
			expect(await service.dispatch(worker)).toMatchObject({
				deliveryId: id,
				status: 'dlq',
				attempts: 1,
			});
			expect(published).toBe(1);
			const failed = await service.getById(owner, id);
			expect(failed).toMatchObject({ status: 'dlq', version: 2, cycle: 1 });
			expect(new Date(failed?.dlqUntil ?? 0).valueOf() - now).toBeGreaterThan(259100000);
			await expect(
				service.update(owner, id, 'stale', { action: 'replay', version: 1 }),
			).rejects.toMatchObject({ code: 'PORTFOLIO_REPLAY_DENIED' });
			expect(
				(await service.update(owner, id, 'replay', { action: 'replay', version: 2 })).result,
			).toMatchObject({ cycle: 2, status: 'queued' });
			expect(await service.dispatch(worker)).toMatchObject({ deliveryId: id, status: 'delivered' });
			expect(published).toBe(1); // recovered authoritative broker sequence, no second publish
			expect(await service.getById(owner, id)).toMatchObject({
				status: 'delivered',
				brokerSequence: 1,
				cycle: 2,
			});
			expect(
				(await db.query(`SELECT status,cycle FROM ${fixture} WHERE job_id=$1`, ['canonical-' + id]))
					.rows[0],
			).toMatchObject({ status: 'delivered', cycle: 2 });
			const second = (await accept({ ...base, id: 'event-2' })).result.deliveryId;
			unknown = true;
			expect(await service.dispatch(worker)).toMatchObject({ deliveryId: second, status: 'dlq' });
			unknown = false;
			expect(published).toBe(1);
			const third = (await accept({ ...base, id: 'event-3' })).result.deliveryId;
			canPublish = false;
			expect(await service.dispatch(worker)).toMatchObject({ deliveryId: third, status: 'dlq' });
			canPublish = true;
			expect(published).toBe(1);
			// Historical fixture seeded already expired. Do not change active
			// production TTL or clock to manufacture seven-day / 72-hour expiry.
			const historical = { ...base, id: 'historical' },
				historicalId = randomUUID(),
				ident = portfolioIdentity(tenantId, 'r33', historical),
				digest = portfolioDigest(historical);
			await db.query(
				`INSERT INTO ${eventTable}(id,tenant_id,source_repo,event_identity,event_digest,canonical_job_id,canonical_event_ref,message_id,subject,traceparent,status,version,attempts,max_attempts,dlq_until,dlq_deadline,last_error)
			 VALUES($1,$2,'r33',$3,$4,'historical-fixture','historical-fixture',$5,$6,$7,'dlq',2,1,1,statement_timestamp()-interval '1 day',statement_timestamp()-interval '1 day','transport_failed')`,
				[
					historicalId,
					tenantId,
					ident,
					digest,
					'f'.repeat(64),
					portfolioSubject(tenantId, historical.type),
					traceparent,
				],
			);
			await db.query(
				`INSERT INTO ${dedupTable}(tenant_id,event_identity,delivery_id,event_digest,expires_at) VALUES($1,$2,$3,$4,clock_timestamp()-interval '1 day')`,
				[tenantId, ident, historicalId, digest],
			);
			await db.query(
				`INSERT INTO ${nonceTable}(tenant_id,source_repo,nonce,raw_digest,delivery_id,expires_at) VALUES($1,'r33',$2,$3,$4,clock_timestamp()-interval '1 day')`,
				[tenantId, 'e'.repeat(32), 'd'.repeat(64), historicalId],
			);
			await expect(
				service.update(owner, historicalId, 'expired', { action: 'replay', version: 2 }),
			).rejects.toMatchObject({ code: 'PORTFOLIO_REPLAY_DENIED' });
			expect(await service.purgeExpired(owner)).toEqual({ dedupExpired: 1, noncesExpired: 1 });
			expect((await accept(historical)).result.deliveryId).not.toBe(historicalId);
			const durable = await db.query(`SELECT * FROM ${eventTable} WHERE tenant_id=$1`, [tenantId]),
				outbox = await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30);
			for (const data of [durable.rows, outbox]) {
				const json = JSON.stringify(data);
				expect(json).not.toContain(privateValue);
				expect(json).not.toContain(secret.toString('hex'));
			}
			await expect(db.query(`DELETE FROM ${eventTable} WHERE id=$1`, [id])).rejects.toThrow(
				'Portfolio delivery history is immutable',
			);
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	}, 90_000);
});
