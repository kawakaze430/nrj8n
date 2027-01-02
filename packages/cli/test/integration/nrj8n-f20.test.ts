import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	StripeBillingService,
	type StripeBillingAuthority,
	type StripeMeterGateway,
	type StripePriceBinding,
	type StripeEndpointProfile,
} from 'n8n-core';
import { createHmac, randomUUID } from 'node:crypto';

describe('F20 actual durable Stripe billing evidence without external charges', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('deduplicates measured usage and signed invoice evidence, denies tenant spoofing, safeguards retries and stale events', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'meter-worker' },
			other = { tenantId, actorId: 'other' };
		const prefix = Container.get(DatabaseConfig).tablePrefix,
			now = Math.floor(Date.now() / 1000);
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
		const price: StripePriceBinding = {
			tenantId,
			subscriptionId: 'sub_fixture',
			customerId: 'cus_fixture',
			accountKey: 'fixture-account',
			livemode: false,
			priceId: 'price_fixture',
			meterEventName: 'usage_tokens',
			unitKind: 'tokens',
			unitPriceMinor: 3,
			currency: 'usd',
			pricingVersion: 'v1',
		};
		const profile: StripeEndpointProfile = {
			endpointId: 'fixture-endpoint',
			accountKey: price.accountKey,
			connectedAccountId: null,
			livemode: false,
			apiVersion: '2025-06-30.basil',
			secrets: ['whsec_fixture_only_not_a_real_key'],
		};
		let usageUnits = 1234,
			validPrice = true;
		const authority: StripeBillingAuthority = {
			authorize: async (p, sub, action) =>
				p.tenantId === tenantId &&
				sub === price.subscriptionId &&
				(action === 'dispatch' ? p.actorId === 'meter-worker' : p.actorId !== 'meter-worker'),
			usage: async (p, src, eventId) => ({
				tenantId: p.tenantId,
				subscriptionId: price.subscriptionId,
				source: src,
				eventId,
				eventDigest: 'a'.repeat(64),
				unitKind: 'tokens',
				units: usageUnits,
				billable: true,
				occurredAtSeconds: now - 10,
			}),
			price: async () => ({ ...price, tenantId: validPrice ? tenantId : 'wrong-tenant' }),
			endpoint: async (id) => (id === profile.endpointId ? profile : null),
			subscription: async () => price,
		};
		let calls = 0;
		const receipts = new Map<string, unknown>();
		const gateway: StripeMeterGateway = {
			lookup: async (request) => receipts.get(request.identifier) ?? null,
			send: async (request) => {
				calls++;
				expect(request).toMatchObject({
					customerId: price.customerId,
					eventName: price.meterEventName,
					units: 1234,
					livemode: false,
				});
				expect(Object.keys(request).sort()).toEqual([
					'accountKey',
					'customerId',
					'eventName',
					'identifier',
					'livemode',
					'occurredAtSeconds',
					'units',
				]);
				receipts.set(request.identifier, {
					identifier: request.identifier,
					accountKey: request.accountKey,
					livemode: request.livemode,
					receiptId: 'receipt-fixture',
					accepted: true,
				});
				throw new Error('simulated response loss after provider acceptance');
			},
		};
		const service = new StripeBillingService(db, coordinator, authority, gateway),
			input = {
				subscriptionId: price.subscriptionId,
				usageSource: 'r38-ai',
				usageEventId: 'event-one',
			};
		await expect(service.create(owner, 'spoof', { ...input, unitPriceMinor: 0 })).rejects.toThrow();
		validPrice = false;
		await expect(service.create(owner, 'wrong-price', input)).rejects.toMatchObject({
			code: 'BILLING_ACCESS_DENIED',
		});
		validPrice = true;
		const attempts = await Promise.all(
			Array.from(
				{ length: 12 },
				async (_, i) => await service.create(i % 2 ? owner : other, 'intent-' + i, input),
			),
		);
		expect(attempts.filter((x) => !x.result.eventDeduplicated)).toHaveLength(1);
		const id = attempts[0].result.id;
		expect(new Set(attempts.map((x) => x.result.id)).size).toBe(1);
		expect(await service.getById(owner, id)).toMatchObject({
			status: 'pending',
			previewAmountMinor: '3702',
			receiptId: null,
		});
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, id)).toBeNull();
		usageUnits = 1;
		await expect(service.create(owner, 'changed-event', input)).rejects.toMatchObject({
			code: 'METER_EVENT_CONFLICT',
		});
		usageUnits = 1234;
		expect(await service.dispatch(worker)).toEqual({ status: 'pending_retry' });
		expect(calls).toBe(1);
		const outboxTable = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${outboxTable} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND event_key=$2`,
			[tenantId, 'stripe-meter:' + id],
		);
		expect(await service.dispatch(worker)).toMatchObject({
			result: { status: 'submitted', receiptId: 'receipt-fixture' },
		});
		expect(calls).toBe(1);
		expect(await service.getById(owner, id)).toMatchObject({
			status: 'submitted',
			receiptId: 'receipt-fixture',
		});
		const event = (eventId: string, type: string, status: string, created: number, paid = 0) =>
			Buffer.from(
				JSON.stringify({
					object: 'event',
					id: eventId,
					type,
					created,
					api_version: profile.apiVersion,
					livemode: false,
					data: {
						object: {
							object: 'invoice',
							id: 'in_fixture',
							livemode: false,
							currency: 'usd',
							status,
							amount_due: 3702,
							amount_paid: paid,
							total: 3702,
							period_start: now - 100,
							period_end: now + 100,
							customer: price.customerId,
							parent: {
								type: 'subscription_details',
								subscription_details: { subscription: price.subscriptionId },
							},
							customer_email: 'private@example.test',
							metadata: { tenantId: 'attacker' },
						},
					},
				}),
			);
		const sign = (body: Buffer, t = now) =>
			't=' +
			t +
			',v1=' +
			createHmac('sha256', profile.secrets[0])
				.update(t + '.')
				.update(body)
				.digest('hex');
		const paid = event('evt_paid', 'invoice.paid', 'paid', now - 1, 3702);
		await expect(
			service.processWebhook(profile.endpointId, paid, sign(paid, now - 301), now),
		).rejects.toMatchObject({ code: 'STRIPE_SIGNATURE_INVALID' });
		await expect(
			service.processWebhook('wrong-endpoint', paid, sign(paid), now),
		).rejects.toMatchObject({ code: 'STRIPE_SIGNATURE_INVALID' });
		const opened = event('evt_open', 'invoice.finalized', 'open', now - 5);
		await service.processWebhook(profile.endpointId, opened, sign(opened), now);
		expect(await service.getInvoice(owner, price.accountKey, false, 'in_fixture')).toMatchObject({
			invoice: { state: 'open' },
			reviewRequired: false,
		});
		await service.processWebhook(profile.endpointId, paid, sign(paid), now);
		expect(await service.processWebhook(profile.endpointId, paid, sign(paid), now)).toMatchObject({
			deduplicated: true,
		});
		const stale = event('evt_late_failure', 'invoice.payment_failed', 'open', now - 2);
		await service.processWebhook(profile.endpointId, stale, sign(stale), now);
		const view = await service.getInvoice(owner, price.accountKey, false, 'in_fixture');
		expect(view).toMatchObject({
			invoice: { state: 'paid', amountPaidMinor: 3702 },
			reviewRequired: false,
		});
		expect(JSON.stringify(view)).not.toContain('private@example.test');
		expect(
			await service.getInvoice(
				{ ...owner, tenantId: randomUUID() },
				price.accountKey,
				false,
				'in_fixture',
			),
		).toBeNull();
		const changed = event('evt_paid', 'invoice.paid', 'paid', now - 1, 1);
		await expect(
			service.processWebhook(profile.endpointId, changed, sign(changed), now),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		const conflict = event('evt_void', 'invoice.voided', 'void', now);
		await service.processWebhook(profile.endpointId, conflict, sign(conflict), now);
		expect(await service.getInvoice(owner, price.accountKey, false, 'in_fixture')).toMatchObject({
			invoice: { state: 'paid' },
			reviewRequired: true,
		});
		const eventTable = '"' + (prefix + 'nrj8n_stripe_events_f20').replace(/"/g, '""') + '"';
		await expect(
			db.query(`DELETE FROM ${eventTable} WHERE tenant_id=$1`, [tenantId]),
		).rejects.toThrow('Stripe event history is immutable');
		await expect(service.remove(owner, id)).rejects.toMatchObject({
			code: 'BILLING_HISTORY_IMMUTABLE',
		});
	}, 90_000);
});
