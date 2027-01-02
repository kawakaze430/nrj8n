import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig, SsrfProtectionConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	NativeOAuthRefreshBroker,
	Nrj8nMutationCoordinator,
	qualifyNrj8nTable,
	InstanceSettings,
	oauthCircuitTarget,
} from 'n8n-core';
import { vi } from 'vitest';
import { randomUUID } from 'node:crypto';

import { Nrj8nOAuthBrokerHost } from '@/credentials/nrj8n-oauth-broker-host';
import { OauthService, classifyOAuthBrokerOutcome } from '@/oauth/oauth.service';
import { AuthError as OAuth2AuthError } from '@n8n/client-oauth2';
import { decryptCredentialData, getCredentialById, saveCredential } from './shared/db/credentials';
import { createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
import { OAuth2Api } from 'n8n-nodes-base/credentials/OAuth2Api.credentials';
import { LoadNodesAndCredentials } from '@/load-nodes-and-credentials';

const server = setupTestServer({
	endpointGroups: ['nrj8n-credential-vault'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => {
	await testDb.truncate(['User', 'Project']);
	Container.get(LoadNodesAndCredentials).loaded.credentials.oAuth2Api = {
		type: new OAuth2Api(),
		sourcePath: '',
	};
});
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
});
function dbFor(source: DataSource) {
	const prefix = Container.get(DatabaseConfig).tablePrefix;
	return createNrj8nQueryExecutor(
		{
			async query(sql, params) {
				const runner = source.createQueryRunner();
				try {
					return await runner.query(sql, params, true);
				} finally {
					await runner.release();
				}
			},
		},
		prefix,
	);
}

describe('F07 durable OAuth persistence and lost-outcome recovery', () => {
	it('atomically persists a real native token plus metadata-only receipt, and rolls both back on receipt failure', async () => {
		const owner = await createOwner(),
			project = await createTeamProject(undefined, owner);
		const initial = {
			access_token: 'native-initial-token',
			refresh_token: 'native-initial-refresh',
			n8n_expires_at: 2_000_000_000_000,
		};
		const make = async (name: string) =>
			await saveCredential(
				{
					name,
					type: 'oAuth2Api',
					isResolvable: false,
					data: {
						clientId: 'fixture-client',
						clientSecret: 'fixture-secret',
						accessTokenUrl: 'https://oauth.example.test/token',
						oauthTokenData: initial,
					},
				},
				{ project, role: 'credential:owner' },
			);
		const credential = await make('receipt commit'),
			second = await make('receipt rollback');
		const path = (id: string) =>
			'/api/v2/nrj8n/credential-vault-oauth-broker/' + project.id + '/oauth/' + id;
		const agent = server.authAgentFor(owner, { noRest: true }),
			source = Container.get(DataSource),
			ssrf = Container.get(SsrfProtectionConfig),
			prior = ssrf.enabled;
		vi.stubEnv('NRJ8N_F07_OAUTH_BROKER', 'true');
		ssrf.enabled = true;
		try {
			if (source.options.type !== 'postgres') {
				expect(
					(
						await agent
							.post(path(credential.id) + '/refresh')
							.set('Idempotency-Key', 'sqlite')
							.send({ schemaVersion: 1 })
					).status,
				).toBe(503);
				return;
			}
			const oauth = Container.get(OauthService),
				expiresAt = 2_001_000_000_000;
			// Simulate loss of the broker adapter response after the actual native
			// encrypted persistence transaction. No external OAuth account is used.
			const refresh = vi
				.spyOn(oauth, 'refreshOAuth2CredentialById')
				.mockImplementation(async (id, _project, _revision, guard) => {
					expect(await guard?.authorize()).toBe(true);
					expect(guard?.persistReceipt).toBeTypeOf('function');
					expect(await guard?.authorizeEndpoint?.('https://oauth.example.test/token')).toBe(true);
					await guard?.onExchangeResult?.('success');
					const previous = await getCredentialById(id);
					if (!previous || !guard?.persistReceipt) throw new Error('Fixture unavailable.');
					await oauth.encryptAndSaveData(
						previous,
						{
							oauthTokenData: {
								access_token: 'native-replacement-token',
								refresh_token: 'native-replacement-refresh',
								n8n_expires_at: expiresAt,
							},
						},
						[],
						true,
						async (manager) => {
							await guard.persistReceipt!(manager, expiresAt, 'stored');
							if (id === second.id) throw new Error('Fixture rollback after receipt insert.');
						},
					);
					throw new Error('Fixture lost outcome after commit.');
				});
			const actor = { tenantId: project.id, actorId: owner.id },
				broker = Container.get(Nrj8nOAuthBrokerHost).context().broker;
			const enqueue = async (id: string, key: string) =>
				await agent
					.post(path(id) + '/refresh')
					.set('Idempotency-Key', key)
					.send({ schemaVersion: 1 });
			const first = await enqueue(credential.id, 'receipt');
			expect(first.status).toBe(202);
			const jobId = String(first.body.data.id);
			await broker.dispatch(actor, credential.id, jobId);
			const result = await agent.get(path(credential.id) + '/jobs/' + jobId);
			expect(result.body.data).toMatchObject({ status: 'succeeded', version: 3, expiresAt });
			expect(JSON.stringify(result.body)).not.toContain('native-replacement-token');
			const current = await getCredentialById(credential.id);
			expect(current).not.toBeNull();
			expect(await decryptCredentialData(current!)).toMatchObject({
				oauthTokenData: {
					access_token: 'native-replacement-token',
					refresh_token: 'native-replacement-refresh',
				},
			});
			const db = dbFor(source),
				receipts = qualifyNrj8nTable(db, 'nrj8n_f07_oauth_receipts');
			const receipt = await db.query<{ mode: string; receipt_checksum: string }>(
				`SELECT mode,receipt_checksum FROM ${receipts} WHERE job_id=$1`,
				[jobId],
			);
			expect(receipt.rows[0].mode).toBe('stored');
			expect(receipt.rows[0].receipt_checksum).toMatch(/^[a-f0-9]{64}$/);
			expect(JSON.stringify(receipt.rows[0])).not.toContain('native-replacement-token');
			await expect(
				db.query(`UPDATE ${receipts} SET mode='observed' WHERE job_id=$1`, [jobId]),
			).rejects.toThrow('Native OAuth receipts are immutable');
			const before = await getCredentialById(second.id);
			const queued = await enqueue(second.id, 'rollback');
			expect(queued.status).toBe(202);
			const rollbackId = String(queued.body.data.id);
			await broker.dispatch(actor, second.id, rollbackId);
			const held = await agent.get(path(second.id) + '/jobs/' + rollbackId);
			expect(held.body.data).toMatchObject({ status: 'unknown', version: 3 });
			const after = await getCredentialById(second.id);
			expect(after?.data).toBe(before?.data);
			expect(
				(await db.query(`SELECT job_id FROM ${receipts} WHERE job_id=$1`, [rollbackId])).rowCount,
			).toBe(0);
			expect((await enqueue(second.id, 'no-blind-retry')).status).toBe(409);
			await broker.tick();
			expect(refresh).toHaveBeenCalledTimes(2);
			expect((await agent.get(path(second.id) + '/jobs/' + rollbackId)).body.data.status).toBe(
				'unknown',
			);
		} finally {
			ssrf.enabled = prior;
		}
	}, 90000);

	it('durably backs off only queued pre-dispatch errors, never repeats an ambiguous exchange', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const db = dbFor(source),
			prefix = Container.get(DatabaseConfig).tablePrefix,
			p = { tenantId: randomUUID(), actorId: 'actor' },
			credentialId = randomUUID();
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: prefix,
			createRunner: () => source.createQueryRunner(),
		});
		let unavailable = false,
			refreshes = 0;
		const broker = new NativeOAuthRefreshBroker(
			db,
			coordinator,
			async () => {
				if (unavailable) throw new Error('Pre-dispatch authority unavailable');
				return true;
			},
			async () => {
				refreshes++;
				return null;
			},
		);
		const queued = await broker.enqueue(p, credentialId, 'queued');
		const id = queued.result.id;
		unavailable = true;
		await expect(broker.tick()).rejects.toThrow('held or deferred');
		const backoff = qualifyNrj8nTable(db, 'nrj8n_f07_oauth_backoff');
		const delayed = await db.query<{ attempts: number }>(
			`SELECT attempts FROM ${backoff} WHERE job_id=$1 AND available_at>clock_timestamp()`,
			[id],
		);
		expect(delayed.rows[0].attempts).toBe(1);
		await broker.tick();
		expect(refreshes).toBe(0);
		unavailable = false;
		await db.query(
			`UPDATE ${backoff} SET available_at=clock_timestamp()-interval '1 second' WHERE job_id=$1`,
			[id],
		);
		await broker.tick();
		expect(refreshes).toBe(1);
		expect(await broker.get(p, credentialId, id)).toMatchObject({ status: 'unknown' });
		await broker.tick();
		expect(refreshes).toBe(1);
	});
	it('holds shared failing endpoints before claims, isolates projects and targets, and grants one half-open probe', async () => {
		const owner = await createOwner();
		const [project, other] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, owner),
		]);
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const ssrf = Container.get(SsrfProtectionConfig),
			prior = ssrf.enabled;
		vi.stubEnv('NRJ8N_F07_OAUTH_BROKER', 'true');
		ssrf.enabled = true;
		const endpoint = 'https://oauth.fixture.test/token',
			different = 'https://independent.fixture.test/token';
		const make = async (name: string, url = endpoint, p = project) =>
			await saveCredential(
				{
					name,
					type: 'oAuth2Api',
					isResolvable: false,
					data: {
						clientId: 'fixture-client',
						clientSecret: 'fixture-private-secret',
						accessTokenUrl: url,
						oauthTokenData: {
							access_token: 'fixture-initial-token',
							refresh_token: 'fixture-initial-refresh',
						},
					},
				},
				{ project: p, role: 'credential:owner' },
			);
		const [late, f1, f2, f3, neutral, probe, blocked, independent, foreign] = await Promise.all([
			make('late'),
			make('failure1'),
			make('failure2'),
			make('failure3'),
			make('neutral'),
			make('probe'),
			make('blocked'),
			make('independent', different),
			make('foreign', endpoint, other),
		]);
		const credentialMap = new Map([
			[late.id, endpoint],
			[f1.id, endpoint],
			[f2.id, endpoint],
			[f3.id, endpoint],
			[neutral.id, endpoint],
			[probe.id, endpoint],
			[blocked.id, endpoint],
			[independent.id, different],
			[foreign.id, endpoint],
		]);
		const failedIds = new Set([f1.id, f2.id, f3.id]);
		const actor = { tenantId: project.id, actorId: owner.id },
			foreignActor = { tenantId: other.id, actorId: owner.id };
		const db = dbFor(source),
			circuits = qualifyNrj8nTable(db, 'nrj8n_f07_oauth_circuits'),
			admissions = qualifyNrj8nTable(db, 'nrj8n_f07_oauth_admissions'),
			backoff = qualifyNrj8nTable(db, 'nrj8n_f07_oauth_backoff');
		const digest = oauthCircuitTarget(
			project.id,
			endpoint,
			Container.get(InstanceSettings).encryptionKey,
		).targetDigest;
		const state = async () =>
			(
				await db.query<{
					state: string;
					generation: string;
					failures: number;
					probe_job_id: string | null;
				}>(
					`SELECT state,generation::text,failures,probe_job_id FROM ${circuits} WHERE tenant_id=$1 AND target_digest=$2`,
					[project.id, digest],
				)
			).rows[0];
		const oauth = Container.get(OauthService);
		let releaseLate!: () => void,
			releaseProbe!: () => void,
			enteredLate!: () => void,
			enteredProbe!: () => void;
		const lateGate = new Promise<void>((resolve) => {
			releaseLate = resolve;
		});
		const probeGate = new Promise<void>((resolve) => {
			releaseProbe = resolve;
		});
		const lateEntered = new Promise<void>((resolve) => {
			enteredLate = resolve;
		});
		const probeEntered = new Promise<void>((resolve) => {
			enteredProbe = resolve;
		});
		const mock = vi
			.spyOn(oauth, 'refreshOAuth2CredentialById')
			.mockImplementation(async (id, _project, _revision, guard) => {
				const url = credentialMap.get(id);
				if (!url || !guard?.authorizeEndpoint || !guard.onExchangeResult || !guard.persistReceipt)
					throw Error('Missing native circuit fixture.');
				expect(await guard.authorizeEndpoint(url)).toBe(true);
				expect(await guard.authorizeEndpoint(endpoint + '?modified=1')).toBe(false);
				if (failedIds.has(id)) {
					await guard.onExchangeResult('target-failure');
					return null;
				}
				if (id === neutral.id) {
					await guard.onExchangeResult('neutral');
					return null;
				}
				if (id === late.id) {
					enteredLate();
					await lateGate;
				}
				if (id === probe.id) {
					enteredProbe();
					await probeGate;
				}
				await guard.onExchangeResult('success');
				const previous = await getCredentialById(id);
				if (!previous) throw Error('Fixture credential unavailable.');
				const expiresAt = 2_001_000_000_000;
				await oauth.encryptAndSaveData(
					previous,
					{
						oauthTokenData: {
							access_token: 'fixture-new-token',
							refresh_token: 'fixture-new-refresh',
							n8n_expires_at: expiresAt,
						},
					},
					[],
					true,
					async (manager) => await guard.persistReceipt!(manager, expiresAt, 'stored'),
				);
				return { headers: { Authorization: 'Bearer fixture-new-token' }, expiresAt };
			});
		try {
			const broker = Container.get(Nrj8nOAuthBrokerHost).context().broker;
			const enqueue = async (id: string, p = actor) =>
				(await broker.enqueue(p, id, 'circuit:' + id)).result.id;
			const lateId = await enqueue(late.id);
			const lateWork = broker.dispatch(actor, late.id, lateId);
			await Promise.race([
				lateEntered,
				lateWork.then(() => {
					throw new Error('Late exchange did not enter native fixture.');
				}),
			]);
			for (const credential of [f1, f2, neutral, f3]) {
				const id = await enqueue(credential.id);
				await broker.dispatch(actor, credential.id, id);
				expect(await broker.get(actor, credential.id, id)).toMatchObject({ status: 'unknown' });
			}
			const opened = await state();
			expect(opened).toMatchObject({ state: 'open', failures: 3 });
			const blockedId = await enqueue(blocked.id);
			await broker.dispatch(actor, blocked.id, blockedId);
			expect(await broker.get(actor, blocked.id, blockedId)).toMatchObject({
				status: 'queued',
				version: 1,
			});
			expect(
				(await db.query(`SELECT job_id FROM ${admissions} WHERE job_id=$1`, [blockedId])).rowCount,
			).toBe(0);
			expect(
				(
					await db.query(
						`SELECT job_id FROM ${backoff} WHERE job_id=$1 AND available_at>clock_timestamp()`,
						[blockedId],
					)
				).rowCount,
			).toBe(1);
			expect(mock.mock.calls.some((call) => call[0] === blocked.id)).toBe(false);
			// A previously in-flight successful response must not reset the newer open generation.
			releaseLate();
			await lateWork;
			expect(await state()).toEqual(opened);
			for (const [credential, p] of [
				[independent, actor],
				[foreign, foreignActor],
			] as const) {
				const id = await enqueue(credential.id, p);
				await broker.dispatch(p, credential.id, id);
				expect(await broker.get(p, credential.id, id)).toMatchObject({ status: 'succeeded' });
			}
			expect(await state()).toEqual(opened);
			// Fixture-only expiry of cooldown, not a production automatic bypass.
			await db.query(
				`UPDATE ${circuits} SET open_until=floor(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint-1
				WHERE tenant_id=$1 AND target_digest=$2`,
				[project.id, digest],
			);
			const probeId = await enqueue(probe.id);
			const probeWork = broker.dispatch(actor, probe.id, probeId);
			await Promise.race([
				probeEntered,
				probeWork.then(() => {
					throw new Error('Half-open exchange did not enter native fixture.');
				}),
			]);
			expect(await state()).toMatchObject({ state: 'half-open', probe_job_id: probeId });
			await broker.dispatch(actor, blocked.id, blockedId);
			expect(await broker.get(actor, blocked.id, blockedId)).toMatchObject({
				status: 'queued',
				version: 1,
			});
			expect(mock.mock.calls.some((call) => call[0] === blocked.id)).toBe(false);
			releaseProbe();
			await probeWork;
			expect(await state()).toMatchObject({ state: 'closed', failures: 0, probe_job_id: null });
			await broker.dispatch(actor, blocked.id, blockedId);
			expect(await broker.get(actor, blocked.id, blockedId)).toMatchObject({ status: 'succeeded' });
			const evidence = await db.query(
				`SELECT target_digest,endpoint_digest,outcome,generation FROM ${admissions} WHERE tenant_id=$1`,
				[project.id],
			);
			expect(evidence.rows.length).toBeGreaterThanOrEqual(7);
			expect(JSON.stringify(evidence.rows)).not.toContain(endpoint);
			expect(JSON.stringify(evidence.rows)).not.toContain('fixture-private-secret');
			await expect(
				db.query(`UPDATE ${admissions} SET endpoint_digest=$2 WHERE job_id=$1`, [
					probeId,
					'0'.repeat(64),
				]),
			).rejects.toThrow('immutable');
			expect(
				classifyOAuthBrokerOutcome(
					new OAuth2AuthError('fixture', { error: 'invalid_grant' }, undefined, false, 400),
				),
			).toBe('neutral');
			expect(
				classifyOAuthBrokerOutcome(
					new OAuth2AuthError('fixture', { error: 'invalid_grant' }, undefined, false, 429),
				),
			).toBe('target-failure');
		} finally {
			releaseLate();
			releaseProbe();
			ssrf.enabled = prior;
		}
	}, 90000);
});
