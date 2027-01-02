import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, createHmac, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-stripe-billing'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
});
const hash = (v: unknown) => createHash('sha256').update(JSON.stringify(v)).digest('hex');
describe('F20 native signed usage, Stripe metering, webhook and portal', () => {
	it('binds measured F11 events, verifies remote pricing and account, recovers exact receipts and holds aged unknown attempts', async () => {
		const owner = await createOwner(),
			stranger = await createMember(),
			project = await createTeamProject(undefined, owner),
			db = Container.get(DataSource);
		const actor = server.authAgentFor(owner, { noRest: true }),
			other = server.authAgentFor(stranger, { noRest: true });
		const path = '/api/v2/nrj8n/stripe-usage-metering-self-serve-billing/' + project.id;
		const now = Math.floor(Date.now() / 1000),
			subscriptionId = 'sub_fixture',
			customerId = 'cus_fixture',
			accountKey = 'stripe-fixture',
			stripeAccountId = 'acct_fixture',
			priceId = 'price_fixture',
			meterEventName = 'tokens',
			apiVersion = '2025-06-30.basil',
			secret = 'whsec_fixture_signing_secret123';
		const meter = async (eventId: string, key: string, extra: Record<string, unknown> = {}) =>
			await actor
				.post(path + '/meters')
				.set('Idempotency-Key', key)
				.send({
					schemaVersion: 1,
					usage: { subscriptionId, usageSource: 'r38-ai', usageEventId: eventId, ...extra },
				});
		expect((await server.restlessAgent.get(path + '/plans')).status).toBe(401);
		expect((await actor.get(path + '/plans').set('x-actor-id', 'spoof')).status).toBe(403);
		if (db.options.type !== 'postgres') {
			expect((await meter('fixture', 'sqlite')).status).toBe(503);
			return;
		}
		const signer = generateKeyPairSync('ed25519');
		vi.stubEnv('NRJ8N_F20_SECRET_TEST', 'sk_test_' + 'fixture_key_1234567890');
		vi.stubEnv('NRJ8N_F20_SECRET_WEBHOOK', secret);
		vi.stubEnv(
			'NRJ8N_F20_BILLING_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				providers: [
					{
						accountKey,
						livemode: false,
						stripeAccountId,
						connectedAccountId: null,
						apiVersion,
						secretKeyEnv: 'NRJ8N_F20_SECRET_TEST',
						dispatchEnabled: true,
						portal: { configurationId: 'bpc_fixture', returnUrl: 'https://nrj8n.example/billing' },
					},
				],
				endpoints: [
					{
						endpointId: 'fixture',
						accountKey,
						livemode: false,
						connectedAccountId: null,
						apiVersion,
						secretEnvs: ['NRJ8N_F20_SECRET_WEBHOOK'],
					},
				],
				tenants: [
					{
						tenantId: project.id,
						meterActors: [owner.id],
						portalActors: [owner.id],
						workerActorId: owner.id,
						autoMeterEnabled: true,
					},
				],
				plans: [
					{
						tenantId: project.id,
						subscriptionId,
						customerId,
						accountKey,
						livemode: false,
						priceId,
						meterEventName,
						unitKind: 'tokens',
						unitPriceMinor: 3,
						currency: 'usd',
						pricingVersion: 'plan-v1',
						source: 'r38-ai',
						startsAtSeconds: now - 3600,
						endsAtSeconds: now + 3600,
					},
				],
				signers: [
					{
						tenantId: project.id,
						source: 'r38-ai',
						keyId: 'f11-key',
						publicKeyPem: signer.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
					},
				],
			}),
		);
		const prefix = Container.get(DatabaseConfig).tablePrefix,
			table = (name: string) => '"' + (prefix + name).replace(/"/g, '""') + '"';
		const evidenceTable = table('nrj8n_telemetry_metering_f11'),
			exists = (await db.query('SELECT to_regclass($1) AS name', [evidenceTable]))[0].name !== null;
		// The independent F20 branch may precede F11. Use the real F11 table
		// when installed, otherwise create its exact relevant PostgreSQL fixture.
		if (!exists)
			await db.query(`CREATE TABLE ${evidenceTable}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('ingested','exported')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL,event_digest CHAR(64) NOT NULL,usage_day DATE NOT NULL,duration_ms BIGINT NOT NULL,
			signer_key_id TEXT NOT NULL,signature_hex CHAR(128) NOT NULL,version INTEGER NOT NULL DEFAULT 1,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			source TEXT GENERATED ALWAYS AS (payload_json->>'source') STORED NOT NULL,event_id TEXT GENERATED ALWAYS AS (payload_json->>'eventId') STORED NOT NULL,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,source,event_id),CHECK(audit_checksum=event_digest AND payload_json->>'tenantId'=tenant_id))`);
		const signed = async (eventId: string, tamper = false) => {
			const e = {
				tenantId: project.id,
				source: 'r38-ai',
				eventId,
				workflowId: 'workflow',
				executionId: 'execution',
				traceId: '1'.repeat(32),
				spanId: '2'.repeat(16),
				spanName: 'llm.tokens',
				severity: 'info',
				unitKind: 'tokens',
				units: 1234,
				billable: true,
				startedAtMs: (now - 10) * 1000,
				endedAtMs: (now - 5) * 1000,
				errorCode: null,
				attributes: { attempt: 1, cachedTokens: 2 },
			};
			const bytes = Buffer.from(JSON.stringify(['nrj8n-f11-usage-v1', e])),
				digest = createHash('sha256').update(bytes).digest('hex'),
				signature = sign(null, bytes, signer.privateKey).toString('hex');
			await db.query(
				`INSERT INTO ${evidenceTable}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum,event_digest,usage_day,duration_ms,signer_key_id,signature_hex) VALUES($1,$2,$3,'ingested',$4::jsonb,$5,$5,$6::date,$7,'f11-key',$8)`,
				[
					randomUUID(),
					project.id,
					eventId,
					JSON.stringify(tamper ? { ...e, units: 1235 } : e),
					digest,
					new Date(e.endedAtMs).toISOString().slice(0, 10),
					5000,
					signature,
				],
			);
		};
		try {
			const accepted = new Map<string, unknown>();
			let sends = 0,
				loss = true,
				wrongPrice = false,
				portalWrong = false,
				accountWrong = false;
			vi.spyOn(globalThis, 'fetch').mockImplementation(async (source, init) => {
				const u = new URL(String(source)),
					headers = new Headers(init?.headers);
				expect(u.origin).toBe('https://api.stripe.com');
				expect(init?.redirect).toBe('error');
				expect(headers.get('stripe-version')).toBe(apiVersion);
				expect(headers.get('authorization')).toBe('Bearer sk_test_' + 'fixture_key_1234567890');
				expect(headers.has('stripe-account')).toBe(false);
				if (u.pathname === '/v1/account')
					return new Response(
						JSON.stringify({
							object: 'account',
							id: accountWrong ? 'acct_wrong' : stripeAccountId,
						}),
					);
				if (u.pathname === '/v1/subscriptions/' + subscriptionId)
					return new Response(
						JSON.stringify({
							object: 'subscription',
							id: subscriptionId,
							customer: customerId,
							livemode: false,
							status: 'active',
							items: {
								has_more: false,
								data: [
									{
										current_period_start: now - 3600,
										current_period_end: now + 3600,
										price: {
											id: priceId,
											object: 'price',
											active: true,
											livemode: false,
											currency: 'usd',
											unit_amount: wrongPrice ? 4 : 3,
											unit_amount_decimal: '3.0',
											billing_scheme: 'per_unit',
											transform_quantity: null,
											recurring: { usage_type: 'metered', meter: 'mtr_fixture' },
										},
									},
								],
							},
						}),
					);
				if (u.pathname === '/v1/billing/meters/mtr_fixture')
					return new Response(
						JSON.stringify({
							object: 'billing.meter',
							id: 'mtr_fixture',
							livemode: false,
							status: 'active',
							event_name: meterEventName,
							customer_mapping: { type: 'by_id', event_payload_key: 'stripe_customer_id' },
							value_settings: { event_payload_key: 'value' },
							default_aggregation: { formula: 'sum' },
							event_time_window: null,
						}),
					);
				const form = new URLSearchParams(String(init?.body));
				if (u.pathname === '/v1/billing_portal/sessions') {
					expect(form.get('customer')).toBe(customerId);
					expect(form.get('configuration')).toBe('bpc_fixture');
					expect(form.get('return_url')).toBe('https://nrj8n.example/billing');
					expect(headers.get('idempotency-key')).toContain('nrj8n-portal-');
					return new Response(
						JSON.stringify({
							object: 'billing_portal.session',
							id: 'bps_fixture',
							customer: customerId,
							livemode: false,
							url: portalWrong
								? 'https://evil.example/p/session/x'
								: 'https://billing.stripe.com/p/session/test_fixture',
						}),
					);
				}
				expect(u.pathname).toBe('/v1/billing/meter_events');
				expect(init?.method).toBe('POST');
				const id = String(form.get('identifier'));
				expect(headers.get('idempotency-key')).toBe('nrj8n-meter-' + id);
				expect(form.get('payload[value]')).toBe('1234');
				expect(form.get('payload[stripe_customer_id]')).toBe(customerId);
				expect(form.get('event_name')).toBe(meterEventName);
				sends++;
				if (!accepted.has(id))
					accepted.set(id, {
						object: 'billing.meter_event',
						identifier: id,
						event_name: meterEventName,
						livemode: false,
						payload: { value: '1234', stripe_customer_id: customerId },
						timestamp: Number(form.get('timestamp')),
						created: now,
					});
				if (loss) {
					loss = false;
					throw Error('Fixture response lost after provider accepted stable key.');
				}
				return new Response(JSON.stringify(accepted.get(id)));
			});
			await signed('event-one');
			await signed('event-tampered', true);
			await signed('event-aged');
			await signed('event-price');
			await signed('event-account');
			expect((await actor.get(path + '/plans')).body.data.items[0]).toMatchObject({
				unitPriceMinor: 3,
				unitKind: 'tokens',
				portalAvailable: true,
			});
			expect((await meter('event-one', 'spoof', { units: 1 })).status).toBe(400);
			expect((await meter('event-tampered', 'tampered')).status).toBe(403);
			const one = await meter('event-one', 'one');
			expect(one.status).toBe(201);
			const id = String(one.body.data.id);
			expect(one.body.data.previewAmountMinor).toBe('3702');
			expect((await meter('event-one', 'one')).body.data.id).toBe(id);
			expect((await other.get(path + '/meters/' + id)).status).toBe(403);
			const dispatch = async () =>
				await actor.post(path + '/worker/dispatch').send({ schemaVersion: 1 });
			expect((await dispatch()).body.data.delivery.status).toBe('pending_retry');
			expect(sends).toBe(1);
			expect(accepted.size).toBe(1);
			const outbox = table('nrj8n_mutation_outbox');
			await db.query(
				`UPDATE ${outbox} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND event_key=$2`,
				[project.id, 'stripe-meter:' + id],
			);
			expect((await dispatch()).body.data.delivery.result).toMatchObject({
				status: 'submitted',
				receiptId: id,
			});
			expect(sends).toBe(2);
			expect(accepted.size).toBe(1);
			expect((await actor.get(path + '/meters/' + id)).body.data).toMatchObject({
				status: 'submitted',
				submissionState: 'provider_accepted',
				receiptId: id,
			});
			const aged = await meter('event-aged', 'aged'),
				agedId = String(aged.body.data.id),
				r = (await actor.get(path + '/meters/' + agedId)).body.data;
			await db.query(
				`INSERT INTO ${table('nrj8n_f20_stripe_attempts')}(identifier,account_key,livemode,request_digest,provider_binding_digest,first_attempt_at) VALUES($1,$2,false,$3,$4,clock_timestamp()-interval '24 hours')`,
				[
					agedId,
					accountKey,
					hash([
						agedId,
						accountKey,
						false,
						customerId,
						meterEventName,
						1234,
						r.usage.occurredAtSeconds,
					]),
					hash([accountKey, false, stripeAccountId, null, apiVersion]),
				],
			);
			expect((await dispatch()).body.data.delivery.status).toBe('reconciliation_required');
			expect((await actor.get(path + '/meters/' + agedId)).body.data.submissionState).toBe(
				'reconciliation_required',
			);
			expect(sends).toBe(2);
			await meter('event-price', 'price');
			wrongPrice = true;
			expect((await dispatch()).body.data.delivery.status).toBe('reconciliation_required');
			wrongPrice = false;
			expect(sends).toBe(2);
			await meter('event-account', 'account');
			accountWrong = true;
			expect((await dispatch()).body.data.delivery.status).toBe('reconciliation_required');
			accountWrong = false;
			expect(sends).toBe(2);
			const invoice = (eventId: string, type: string, status: string, paid: number) =>
				JSON.stringify({
					object: 'event',
					id: eventId,
					type,
					created: now,
					api_version: apiVersion,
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
							customer: customerId,
							parent: {
								type: 'subscription_details',
								subscription_details: { subscription: subscriptionId },
							},
							customer_email: 'private@example.test',
							metadata: { tenantId: 'foreign' },
						},
					},
				});
			const webhook = async (body: string, endpoint = 'fixture', valid = true) =>
				await server.restlessAgent
					.post('/api/v2/nrj8n/stripe-usage-metering-self-serve-billing/webhooks/' + endpoint)
					.set('Content-Type', 'application/json')
					.set(
						'Stripe-Signature',
						't=' +
							now +
							',v1=' +
							(valid
								? createHmac('sha256', secret)
										.update(now + '.')
										.update(body)
										.digest('hex')
								: '0'.repeat(64)),
					)
					.send(body);
			const paid = invoice('evt_fixture_paid', 'invoice.paid', 'paid', 3702);
			expect((await webhook(paid, 'fixture', false)).status).toBe(401);
			expect((await webhook(paid, 'wrong')).status).toBe(401);
			expect((await webhook(paid)).status).toBe(200);
			expect((await webhook(paid)).body.data.result.deduplicated).toBe(true);
			const inv = await actor.get(path + '/invoices/' + accountKey + '/test/in_fixture');
			expect(inv.body.data).toMatchObject({
				invoice: { state: 'paid', amountPaidMinor: 3702 },
				reviewRequired: false,
			});
			expect(JSON.stringify(inv.body)).not.toContain('private@example.test');
			expect(
				(
					await actor.get(
						path + '/subscriptions/' + accountKey + '/test/' + subscriptionId + '/evidence',
					)
				).body.data,
			).toMatchObject({
				evidence: 'verified_paid_period',
				invoices: [
					expect.objectContaining({
						invoice: expect.objectContaining({ invoiceId: 'in_fixture', state: 'paid' }),
					}),
				],
			});
			expect((await other.get(path + '/invoices/' + accountKey + '/test/in_fixture')).status).toBe(
				403,
			);
			const portal = async (key: string) =>
				await actor
					.post(path + '/portal')
					.set('Idempotency-Key', key)
					.send({ schemaVersion: 1, subscriptionId, accountKey, livemode: false });
			expect((await portal('portal')).body.data).toMatchObject({
				url: 'https://billing.stripe.com/p/session/test_fixture',
				livemode: false,
			});
			portalWrong = true;
			expect((await portal('wrong-portal')).status).toBe(409);
			await signed('event-auto');
			const scan = await actor.post(path + '/worker/ingest').send({ schemaVersion: 1 });
			expect(scan.body.data).toMatchObject({ queued: 1, held: 1 });
			const queued = (
				await db.query(
					`SELECT status FROM ${table('nrj8n_stripe_billing_metering_f20')} WHERE tenant_id=$1 AND usage_event_id=$2`,
					[project.id, 'event-auto'],
				)
			)[0];
			expect(queued.status).toBe('pending');
			expect(sends).toBe(2);
		} finally {
			if (!exists) await db.query('DROP TABLE ' + evidenceTable);
		}
	}, 120000);
});
