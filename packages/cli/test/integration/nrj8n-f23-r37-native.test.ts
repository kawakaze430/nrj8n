import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createNrj8nQueryExecutor, qualifyNrj8nTable } from 'n8n-core';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { vi } from 'vitest';

import { Nrj8nR37RefreshWorker } from '@/services/nrj8n-r37-refresh-worker';
import { r37Digest, r37Signature } from '@/services/nrj8n-r37-provider';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-analytics-grant'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
afterEach(() => {
	vi.unstubAllEnvs();
	vi.unstubAllGlobals();
});

describe('F23 native signed R37 provider contract, token, render and durable refresh', () => {
	it('authorizes actual tenant/widget scope, rejects tampered provider and revoked token, and retries the exact refresh occurrence in PostgreSQL', async () => {
		const owner = await createOwner(),
			outsider = await createMember(),
			project = await createTeamProject(undefined, owner),
			foreign = await createTeamProject(undefined, outsider);
		const a = server.authAgentFor(owner, { noRest: true }),
			b = server.authAgentFor(outsider, { noRest: true });
		const path = '/api/v2/nrj8n/r37-embedded-analytics-executive-dashboards/' + project.id,
			origin = 'https://analytics.example.test';
		const source = Container.get(DataSource),
			key = randomBytes(32),
			rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
		vi.stubEnv('NRJ8N_F23_R37_URL', 'https://r37.example.test/');
		vi.stubEnv('NRJ8N_F23_R37_HMAC_KEY', key.toString('hex'));
		vi.stubEnv(
			'NRJ8N_F23_RSA_PRIVATE_B64',
			Buffer.from(rsa.privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64'),
		);
		vi.stubEnv(
			'NRJ8N_F23_RSA_PUBLIC_B64',
			Buffer.from(rsa.publicKey.export({ type: 'spki', format: 'pem' })).toString('base64'),
		);
		vi.stubEnv('NRJ8N_F23_RSA_KID', 'r37-fixture');
		let mode: 'ok' | 'tampered' | 'refresh-fail' = 'ok';
		const refreshKeys: string[] = [],
			calls: Array<{ operation: string; tenantId: string; actorId: string }> = [];
		vi.stubGlobal(
			'fetch',
			vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
				const body = String(init?.body),
					request = JSON.parse(body) as {
						contract: string;
						operation: string;
						nonce: string;
						issuedAtMs: number;
						scope: {
							tenantId: string;
							actorId: string;
							datasetId: string;
							dashboardName: string;
							widgetSlugs: string[];
							origins: string[];
						};
						widget?: string;
						refresh?: { idempotencyKey: string };
					};
				expect(String(input)).toBe('https://r37.example.test/v1/nrj8n/embed/' + request.operation);
				expect(new Headers(init?.headers).get('x-nrj8n-r37-signature')).toBe(
					r37Signature(key, 'request', body),
				);
				expect(request.contract).toBe('contracts.bi.embed.jwt.v1');
				expect(init?.redirect).toBe('error');
				calls.push({
					operation: request.operation,
					tenantId: request.scope.tenantId,
					actorId: request.scope.actorId,
				});
				const allowed =
					request.scope.tenantId === project.id &&
					request.scope.actorId === owner.id &&
					request.scope.datasetId === 'sales-dataset' &&
					request.scope.dashboardName === 'Sales dashboard' &&
					request.scope.widgetSlugs.every((w) => w === 'revenue') &&
					request.scope.origins.every((o) => o === origin);
				let decision: unknown = { allowed };
				if (request.operation === 'render-widget') {
					expect(request.widget).toBe('revenue');
					decision = {
						allowed: true,
						series: { kind: 'series', points: [{ label: 'January', value: 42 }] },
					};
				}
				if (request.operation === 'refresh-dataset') {
					const idempotencyKey = request.refresh?.idempotencyKey ?? '';
					expect(idempotencyKey).toMatch(/^f23:[a-f0-9]{64}$/);
					refreshKeys.push(idempotencyKey);
					if (mode === 'refresh-fail') return new Response('unavailable', { status: 503 });
					decision = { allowed: true, receipt: 'provider-receipt-' + idempotencyKey };
				}
				const raw = JSON.stringify({
					contract: request.contract,
					nonce: request.nonce,
					requestDigest: r37Digest(body),
					issuedAtMs: Date.now(),
					expiresAtMs: Date.now() + 10000,
					decision,
				});
				return new Response(raw, {
					status: 200,
					headers: {
						'content-type': 'application/json',
						'x-nrj8n-r37-signature':
							mode === 'tampered' ? '0'.repeat(64) : r37Signature(key, 'response', raw),
					},
				});
			}),
		);
		const input = {
			dashboardName: 'Sales dashboard',
			datasetId: 'sales-dataset',
			allowedOrigins: [origin],
			widgetSlugs: ['revenue'],
			embedTtlSeconds: 300,
			refreshCron: '*/5 * * * *',
		};
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		if (source.options.type !== 'postgres') {
			expect((await a.post(path).set('Idempotency-Key', 'sqlite').send(input)).status).toBe(503);
			return;
		}
		expect((await b.get(path)).status).toBe(403);
		expect(
			(
				await a
					.post(path)
					.set('Idempotency-Key', 'denied')
					.send({ ...input, datasetId: 'unauthorized' })
			).status,
		).toBe(403);
		const created = await a.post(path).set('Idempotency-Key', 'grant').send(input);
		expect(created.status).toBe(201);
		expect(created.body.data).toMatchObject({ status: 'active', version: 1, embedAvailable: true });
		const id = String(created.body.data.grantId),
			base = path + '/' + id;
		expect(
			(
				await a.get(
					'/api/v2/nrj8n/r37-embedded-analytics-executive-dashboards/' + foreign.id + '/' + id,
				)
			).status,
		).toBe(403);
		const issued = await a.post(base + '/token').send({ origin });
		expect(issued.status).toBe(200);
		expect(issued.headers['cache-control']).toBe('no-store');
		const token = String(issued.body.data.token);
		expect(token.split('.')).toHaveLength(3);
		const verify = async (t: string) =>
			await a
				.post(base + '/verify')
				.set('X-Nrj8n-Embed-Token', t)
				.send({ origin });
		expect((await verify(token)).body.data.valid).toBe(true);
		const render = async (t: string, widget = 'revenue') =>
			await a
				.post(base + '/widget')
				.set('X-Nrj8n-Embed-Token', t)
				.send({ origin, widget });
		const rendered = await render(token);
		expect(rendered.status).toBe(200);
		expect(rendered.body.data).toMatchObject({
			widget: 'revenue',
			series: { kind: 'series', points: [{ label: 'January', value: 42 }] },
			renderP95Ms: null,
		});
		expect(typeof rendered.body.data.gatewayLatencyMs).toBe('number');
		expect((await render(token, 'secret-widget')).status).toBe(403);
		expect(
			(
				await a
					.post(base + '/widget')
					.set('X-Nrj8n-Embed-Token', token)
					.set('Origin', 'https://evil.example.test')
					.send({ origin, widget: 'revenue' })
			).status,
		).toBe(403);
		mode = 'tampered';
		expect((await render(token)).status).toBe(503);
		expect((await a.post(base + '/token').send({ origin })).status).toBe(503);
		mode = 'ok';
		const rotated = await a
			.patch(base)
			.set('Idempotency-Key', 'rotate')
			.send({ version: 1, status: 'active', rotateToken: true });
		expect(rotated.status).toBe(200);
		expect((await verify(token)).body.data.valid).toBe(false);
		const current = await a.post(base + '/token').send({ origin });
		expect(current.status).toBe(200);
		const currentToken = String(current.body.data.token);
		{
			const db = createNrj8nQueryExecutor(
				{
					async query(sql, params, structured) {
						const runner = source.createQueryRunner();
						try {
							return await runner.query(sql, params, structured);
						} finally {
							await runner.release();
						}
					},
				},
				Container.get(DatabaseConfig).tablePrefix,
			),
				jobs = qualifyNrj8nTable(db, 'nrj8n_f23_refresh_jobs'),
				grants = qualifyNrj8nTable(db, 'nrj8n_report_schedules_f23');
			const due = await db.query<{ next_due: string | Date }>(
				`UPDATE ${jobs} SET next_due=clock_timestamp()-interval '1 minute',available_at=clock_timestamp()-interval '1 minute' WHERE tenant_id=$1 AND grant_id=$2 RETURNING next_due`,
				[project.id, id],
			);
			expect(due.rowCount).toBe(1);
			const worker = Container.get(Nrj8nR37RefreshWorker);
			mode = 'refresh-fail';
			expect(await worker.runOnce()).toBe(1);
			const failed = await db.query<{ last_error: string; next_due: Date | string }>(
				`SELECT last_error,next_due FROM ${jobs} WHERE tenant_id=$1 AND grant_id=$2`,
				[project.id, id],
			);
			expect(failed.rows[0].last_error).toBe('R37_UNAVAILABLE');
			expect(String(failed.rows[0].next_due)).toBe(String(due.rows[0].next_due));
			await db.query(
				`UPDATE ${jobs} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND grant_id=$2`,
				[project.id, id],
			);
			mode = 'ok';
			const counts = await Promise.all([worker.runOnce(), worker.runOnce()]);
			expect(counts.reduce((a, b) => a + b, 0)).toBe(1);
			expect(refreshKeys).toHaveLength(2);
			expect(refreshKeys[0]).toBe(refreshKeys[1]);
			const refreshed = await db.query<{
				last_receipt: string;
				last_error: string | null;
				attempts: number;
			}>(
				`SELECT last_receipt,last_error,attempts FROM ${jobs} WHERE tenant_id=$1 AND grant_id=$2`,
				[project.id, id],
			);
			expect(refreshed.rows[0]).toMatchObject({
				last_receipt: r37Digest('provider-receipt-' + refreshKeys[0]),
				last_error: null,
				attempts: 0,
			});
			const stored = await db.query<{ payload_json: unknown }>(
				`SELECT payload_json FROM ${grants} WHERE tenant_id=$1 AND id=$2`,
				[project.id, id],
			);
			expect(JSON.stringify(stored.rows[0])).not.toContain(currentToken);
			const revoke = await a
				.patch(base)
				.set('Idempotency-Key', 'revoke')
				.send({ version: 2, status: 'revoked' });
			expect(revoke.status).toBe(200);
			expect((await verify(currentToken)).body.data.valid).toBe(false);
			expect((await render(currentToken)).status).toBe(403);
			const stopped = await db.query<{ next_due: null }>(
				`SELECT next_due FROM ${jobs} WHERE tenant_id=$1 AND grant_id=$2`,
				[project.id, id],
			);
			expect(stopped.rows[0].next_due).toBeNull();
			expect(await worker.runOnce()).toBe(0);
		}
		expect(calls.some((call) => call.operation === 'render-widget')).toBe(true);
		expect(calls.every((call) => call.tenantId === project.id && call.actorId === owner.id)).toBe(
			true,
		);
	}, 90000);
});
