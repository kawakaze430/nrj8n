import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	EdgeWebhookResponderService,
	type EdgeIngressAuthority,
	type RegionalJetStreamGateway,
	type EdgeEndpointProfile,
	type EdgeIngressRequest,
	type RegionalPublishReceipt,
} from 'n8n-core';
import { createHmac, randomBytes, randomUUID } from 'node:crypto';

describe('F75 verified encrypted edge ingress and actual regional receipt gate', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('never returns 202 before verified durable regional acceptance; recovers ambiguous acknowledgements and protects worker scope', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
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
		const profile: EdgeEndpointProfile = {
			endpointId: 'edge-endpoint',
			tenantId,
			provider: 'generic_hmac',
			region: 'region-a',
			stream: 'REGIONAL',
			subject: 'webhooks.region-a',
			workflowId: 'workflow-a',
			secrets: ['fixture-key-for-signature-only'],
			active: true,
		};
		const key = { keyId: 'edge-key', key: randomBytes(32) };
		let validDispatch = false;
		const authority: EdgeIngressAuthority = {
			resolveEndpoint: async (id) => (id === profile.endpointId ? profile : null),
			activeKey: async (t, id) => (t === tenantId && id === profile.endpointId ? key : null),
			resolveKey: async (t, id, k) =>
				t === tenantId && id === profile.endpointId && k === key.keyId ? key : null,
			authorize: async (p, b, action) =>
				p.tenantId === tenantId &&
				b.tenantId === tenantId &&
				(action === 'read' ? p.actorId === 'owner' : p.actorId === 'worker'),
			readDispatchReceipt: async (_p, b, receiptId) => ({
				tenantId,
				eventId: b.eventId,
				workflowId: b.workflowId,
				region: b.region,
				stream: validDispatch ? b.stream : 'wrong-stream',
				sequence: '1',
				bodyDigest: b.bodyDigest,
				executionId: 'durable-execution',
				receiptId,
				durable: true,
			}),
		};
		const receipts = new Map<string, RegionalPublishReceipt>();
		let sends = 0,
			wrongReceipt = false,
			unknown = false;
		const gateway: RegionalJetStreamGateway = {
			lookup: async (request) => {
				const receipt = receipts.get(request.messageId);
				return receipt
					? { state: 'found', receipt }
					: unknown
						? { state: 'unknown' }
						: { state: 'absent' };
			},
			publish: async (request, envelope, contentType) => {
				sends++;
				expect(request.binding.tenantId).toBe(tenantId);
				expect(contentType).toBe('application/json');
				expect(JSON.stringify(envelope)).not.toContain('PRIVATE_EDGE_FIXTURE');
				const receipt: RegionalPublishReceipt = {
					messageId: request.messageId,
					region: request.binding.region,
					stream: wrongReceipt ? 'wrong-stream' : request.binding.stream,
					subject: request.binding.subject,
					sequence: String(sends),
					envelopeDigest: request.envelopeDigest,
					persisted: true,
				};
				receipts.set(request.messageId, receipt);
				if (sends === 1) throw new Error('simulated accepted regional response lost');
				return receipt;
			},
		};
		const makeRequest = (nonce: string, rawBody: Buffer): EdgeIngressRequest => {
			const timestamp = String(Math.floor(Date.now() / 1000)),
				signature = createHmac('sha256', profile.secrets[0])
					.update('v1:' + profile.endpointId + ':' + timestamp + ':' + nonce + ':')
					.update(rawBody)
					.digest('hex');
			return {
				rawBody,
				contentType: 'application/json',
				headers: {
					'x-nrj-webhook-timestamp': timestamp,
					'x-nrj-webhook-nonce': nonce,
					'x-nrj-webhook-signature': 'v1=' + signature,
				},
			};
		};
		const body = Buffer.from(JSON.stringify({ private: 'PRIVATE_EDGE_FIXTURE' })),
			request = makeRequest('nonce-one-0000000001', body),
			input = { endpointId: profile.endpointId };
		const unavailable = new EdgeWebhookResponderService(db, coordinator, authority, null),
			service = new EdgeWebhookResponderService(db, coordinator, authority, gateway);
		await expect(
			service.create({ ...input, targetJetstreamStream: 'attacker' }, request),
		).rejects.toThrow();
		await expect(service.create(input, { ...request, headers: {} })).rejects.toMatchObject({
			code: 'EDGE_SIGNATURE_INVALID',
		});
		const buffered = await unavailable.create(input, request);
		expect(buffered).toMatchObject({ statusCode: 503 });
		if (!('eventId' in buffered) || !buffered.eventId) throw new Error('Missing event identity');
		const id = buffered.eventId;
		expect(await service.getById(owner, id)).toMatchObject({ status: 'reserved', receipt: null });
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, id)).toBeNull();
		await expect(service.readPayloadForWorker(worker, id)).rejects.toMatchObject({
			code: 'EDGE_SCOPE_DENIED',
		});
		expect(await service.create(input, request)).toMatchObject({ statusCode: 503 });
		expect(sends).toBe(1);
		const table = '"' + (prefix + 'nrj8n_edge_webhook_responder_f75').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${table} SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND id=$2`,
			[tenantId, id],
		);
		const results = await Promise.all(
			Array.from({ length: 12 }, async () => await service.create(input, request)),
		);
		expect(results.some((r) => r.statusCode === 202)).toBe(true);
		expect(sends).toBe(1);
		expect(await service.create(input, request)).toMatchObject({
			statusCode: 202,
			eventId: id,
			deduplicated: true,
		});
		const details = await service.getById(owner, id);
		expect(details).toMatchObject({
			status: 'accepted_202',
			receipt: { sequence: '1', persisted: true },
		});
		expect(JSON.stringify(details)).not.toContain('PRIVATE_EDGE_FIXTURE');
		const stored = (
			await db.query<{ payload_json: unknown }>(`SELECT payload_json FROM ${table} WHERE id=$1`, [
				id,
			])
		).rows[0];
		expect(JSON.stringify(stored)).not.toContain('PRIVATE_EDGE_FIXTURE');
		expect((await service.readPayloadForWorker(worker, id)).body).toEqual(body);
		await expect(service.readPayloadForWorker(owner, id)).rejects.toMatchObject({
			code: 'EDGE_SCOPE_DENIED',
		});
		await expect(
			service.create(input, makeRequest('nonce-one-0000000001', Buffer.from('{"changed":true}'))),
		).rejects.toMatchObject({ code: 'EDGE_EVENT_IDENTITY_CONFLICT' });
		await expect(
			service.update(worker, id, 'wrong', { action: 'verify_dispatch', receiptId: 'receipt' }),
		).rejects.toMatchObject({ code: 'EDGE_DISPATCH_RECEIPT_INVALID' });
		validDispatch = true;
		expect(
			(
				await service.update(worker, id, 'real', {
					action: 'verify_dispatch',
					receiptId: 'receipt',
				})
			).result.status,
		).toBe('dispatched');
		expect(await service.getById(owner, id)).toMatchObject({
			status: 'dispatched',
			dispatchReceipt: { executionId: 'durable-execution' },
		});
		await expect(service.delete(owner, id)).rejects.toMatchObject({
			code: 'EDGE_HISTORY_IMMUTABLE',
		});
		await expect(
			db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND id=$2`, [tenantId, id]),
		).rejects.toThrow('Edge ingress history is immutable');
		wrongReceipt = true;
		const second = await service.create(input, makeRequest('nonce-two-0000000002', body));
		expect(second).toMatchObject({ statusCode: 503 });
		expect(sends).toBe(2);
		unknown = true;
		wrongReceipt = false;
		expect(await service.create(input, makeRequest('nonce-three-00000003', body))).toMatchObject({
			statusCode: 503,
		});
		expect(sends).toBe(2);
	}, 60_000);
});
