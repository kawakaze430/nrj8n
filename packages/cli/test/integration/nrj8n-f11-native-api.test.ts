import {
	createTeamProject,
	createWorkflow,
	linkUserToProject,
	testDb,
} from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { usageSigningBytes, type UsageEvidence } from 'n8n-core';
import { vi } from 'vitest';

import { Nrj8nMeteringHost } from '@/services/nrj8n-metering-host';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-metering'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['WorkflowEntity', 'User', 'Project']));
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
});
function canonical(value: unknown): string {
	if (value === null || typeof value !== 'object') return JSON.stringify(value);
	if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
	const object = value as Record<string, unknown>;
	return (
		'{' +
		Object.keys(object)
			.sort()
			.map((k) => JSON.stringify(k) + ':' + canonical(object[k]))
			.join(',') +
		'}'
	);
}
const digest = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex');

describe('F11 native signed R07 use and durable source cursor', () => {
	test('actual project/workflow scope, signed source, loss-safe collector, tail directive and immutable rollup', async () => {
		const owner = await createOwner(),
			[collector, other] = await Promise.all([createMember(), createMember()]);
		const project = await createTeamProject(undefined, owner),
			foreign = await createTeamProject(undefined, owner);
		await linkUserToProject(collector, project, 'project:admin');
		await linkUserToProject(other, project, 'project:admin');
		const [workflow, another, outside] = await Promise.all([
			createWorkflow({}, project),
			createWorkflow({}, project),
			createWorkflow({}, foreign),
		]);
		const root = '/api/v2/nrj8n/r07-telemetry-error-usage-metering-hook/',
			path = root + project.id;
		const actor = server.authAgentFor(owner, { noRest: true }),
			outsider = server.authAgentFor(other, { noRest: true });
		const normal = { source: 'r38-ai', eventId: 'normal' };
		const create = async (key: string, reference: unknown = normal) =>
			await actor.post(path).set('Idempotency-Key', key).send({ schemaVersion: 1, reference });
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await actor.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await create('sqlite')).status).toBe(503);
			return;
		}
		const sourceKey = generateKeyPairSync('ed25519'),
			transportKey = generateKeyPairSync('ed25519'),
			collectorKey = generateKeyPairSync('ed25519');
		const pem = (key: typeof sourceKey.publicKey) =>
			key.export({ type: 'spki', format: 'pem' }).toString();
		const sourceUrl = 'https://r07-source.example.test/usage',
			exportUrl = 'https://r07-spool.example.test/collect';
		vi.stubEnv('NRJ8N_F11_SOURCE_TEST', 'fixture-source-token-value');
		vi.stubEnv('NRJ8N_F11_EXPORT_TEST', 'fixture-export-token-value');
		vi.stubEnv(
			'NRJ8N_F11_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				bindings: [
					{
						tenantId: project.id,
						collectorActorId: collector.id,
						grants: [
							{ actorId: owner.id, workflowIds: [workflow.id], sources: ['r38-ai'] },
							{ actorId: other.id, workflowIds: [another.id], sources: ['r38-ai'] },
						],
						sources: [
							{
								source: 'r38-ai',
								transport: {
									url: sourceUrl,
									tokenEnv: 'NRJ8N_F11_SOURCE_TEST',
									publicKeyPem: pem(transportKey.publicKey),
								},
								signers: [{ keyId: 'runtime-fixture', publicKeyPem: pem(sourceKey.publicKey) }],
								poll: true,
							},
						],
						exporter: {
							url: exportUrl,
							tokenEnv: 'NRJ8N_F11_EXPORT_TEST',
							publicKeyPem: pem(collectorKey.publicKey),
						},
						sampling: {
							headPermille: 0,
							highLatencyMs: 1000,
							highUnits: { exec: 10, tokens: 2000, api_call: 100, bytes: 100000 },
						},
					},
				],
			}),
		);
		const ended = Date.now(),
			event = (eventId: string, overrides: Partial<UsageEvidence> = {}): UsageEvidence => ({
				tenantId: project.id,
				source: 'r38-ai',
				eventId,
				workflowId: workflow.id,
				executionId: 'execution-' + eventId,
				traceId: 'a'.repeat(32),
				spanId: 'b'.repeat(16),
				spanName: 'llm.invoke',
				severity: 'info',
				unitKind: 'tokens',
				units: 100,
				billable: true,
				startedAtMs: ended - 50,
				endedAtMs: ended,
				errorCode: null,
				attributes: { attempt: 1 },
				...overrides,
			});
		const events = new Map<string, UsageEvidence>([
			['normal', event('normal')],
			['error', event('error', { severity: 'error', errorCode: 'PROVIDER_ERROR' })],
			['slow', event('slow', { startedAtMs: ended - 1500 })],
			['anomaly', event('anomaly', { units: 2500 })],
			['foreign', event('foreign', { workflowId: outside.id })],
		]);
		let lose = true,
			sends = 0;
		const receipts = new Map<string, unknown>(),
			directives = new Map<string, string>();
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			if (typeof init?.body !== 'string') throw Error('Expected request.');
			const target = new URL(
					typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
				),
				source = target.href === sourceUrl;
			expect(target.href).toBe(source ? sourceUrl : exportUrl);
			expect(init.redirect).toBe('error');
			expect(new Headers(init.headers).get('Authorization')).toBe(
				source ? 'Bearer fixture-source-token-value' : 'Bearer fixture-export-token-value',
			);
			const message = JSON.parse(init.body) as {
				contract: string;
				schemaVersion: number;
				principal: { tenantId: string; actorId: string };
				operationId: string;
				purpose: string;
				nonce: string;
				request: Record<string, unknown>;
			};
			expect(message.contract).toBe('contracts.telemetry.otel.v1');
			expect(message.principal.tenantId).toBe(project.id);
			const q = message.request;
			let result: unknown;
			if (message.purpose === 'source-read') {
				const value = events.get(String(q.eventId));
				result = value
					? {
							evidence: value,
							keyId: 'runtime-fixture',
							signatureHex: sign(null, usageSigningBytes(value), sourceKey.privateKey).toString(
								'hex',
							),
						}
					: null;
			} else if (message.purpose === 'source-list') {
				expect(message.principal.actorId).toBe(collector.id);
				result =
					q.cursor === null
						? { eventIds: ['normal', 'error', 'slow', 'anomaly'], nextCursor: 'page-1' }
						: { eventIds: [], nextCursor: null };
			} else {
				expect(message.principal.actorId).toBe(collector.id);
				const request = q.request as {
					tenantId: string;
					eventId: string;
					eventDigest: string;
					eventKey: string;
				};
				if (message.purpose === 'export-lookup') result = receipts.get(request.eventKey) ?? null;
				else {
					expect(message.purpose).toBe('export-send');
					sends++;
					expect(new Headers(init.headers).get('Idempotency-Key')).toBe(request.eventKey);
					expect(q.retainUsageFact).toBe(true);
					expect(q.event).toEqual(events.get(request.eventId));
					const sampling = q.sampling as { decision: string; reason: string };
					directives.set(request.eventId, sampling.decision + ':' + sampling.reason);
					result = {
						...request,
						receiptId: 'receipt-' + request.eventId,
						accepted: true,
						observedAtMs: Date.now(),
					};
					receipts.set(request.eventKey, result);
					if (lose) {
						lose = false;
						throw Error('Export response lost.');
					}
				}
			}
			const body = {
				contract: message.contract,
				schemaVersion: 1,
				tenantId: project.id,
				actorId: message.principal.actorId,
				operationId: message.operationId,
				purpose: message.purpose,
				nonce: message.nonce,
				requestDigest: digest(q),
				expiresAtMs: Date.now() + 60000,
				result,
			};
			const signatureHex = sign(
				null,
				Buffer.from(canonical(['nrj8n-f11-wire-v1', body])),
				(source ? transportKey : collectorKey).privateKey,
			).toString('hex');
			return new Response(JSON.stringify({ body, signatureHex }));
		});
		expect((await create('caller-units', { ...normal, units: 999 })).status).toBe(400);
		expect((await create('foreign', { source: 'r38-ai', eventId: 'foreign' })).status).toBe(503);
		const first = await create('normal');
		expect(first.status).toBe(201);
		const id = String(first.body.data.id);
		expect((await create('normal')).status).toBe(200);
		expect((await outsider.get(path + '/' + id)).status).toBe(403);
		expect((await outsider.get(path)).body.data.items).toEqual([]);
		const host = Container.get(Nrj8nMeteringHost),
			principal = { tenantId: project.id, actorId: collector.id };
		expect(await host.collectConfigured({ tenantId: project.id, actorId: other.id })).toEqual({
			ingested: 0,
			exported: 0,
			held: 0,
		});
		expect(await host.collectConfigured(principal)).toMatchObject({
			ingested: 3,
			exported: 0,
			held: 1,
		});
		expect(sends).toBe(1);
		const db = Container.get(DataSource),
			prefix = Container.get(DatabaseConfig).tablePrefix,
			table = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"',
			cursor = '"' + (prefix + 'nrj8n_usage_source_cursors_f11').replace(/"/g, '""') + '"';
		const stored = await db.query(
			`SELECT cursor,version::text FROM ${cursor} WHERE tenant_id=$1 AND source='r38-ai'`,
			[project.id],
		);
		expect(stored[0]).toMatchObject({ cursor: 'page-1', version: '1' });
		await db.query(
			`UPDATE ${table} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND topic=$2`,
			[project.id, 'com.kestrel.r03.r07_telemetry_error_usage_metering_hook.v1'],
		);
		expect(await host.collectConfigured(principal)).toMatchObject({
			ingested: 0,
			exported: 4,
			held: 0,
		});
		expect(sends).toBe(4);
		expect(Object.fromEntries(directives)).toMatchObject({
			normal: 'tail_candidate:tail_pending',
			error: 'keep:error',
			slow: 'keep:latency',
			anomaly: 'keep:usage_anomaly',
		});
		const day = new Date(ended).toISOString().slice(0, 10);
		expect((await actor.get(path + '/rollup/' + day)).body.data.totals).toEqual([
			{ unitKind: 'tokens', billable: true, units: '2800', eventCount: '4' },
		]);
		const result = await actor.get(path + '/' + id);
		expect(result.body.data.status).toBe('exported');
		const ack = await actor
			.patch(path + '/' + id)
			.set('Idempotency-Key', 'ack')
			.send({
				schemaVersion: 1,
				change: { version: result.body.data.version, action: 'acknowledge' },
			});
		expect(ack.body.data.acknowledged).toBe(true);
		expect((await actor.get(path + '/' + id + '/progress')).text).toContain('exported');
	}, 90000);
});
