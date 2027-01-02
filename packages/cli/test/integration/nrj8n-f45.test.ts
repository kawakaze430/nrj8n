import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	CodeSandboxService,
	PureWasmtimeProvider,
	sandboxDigest,
	signSandboxReceipt,
	type SandboxAuthority,
	type SandboxProfile,
	type SandboxExecutionReceipt,
} from 'n8n-core';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const moduleBytes = Buffer.from(
	'0061736d0100000001060160017f017f030201000707010372756e00000a09010700200041016a0b',
	'hex',
);
describe('F45 real PostgreSQL sandbox isolation boundary', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('denies untrusted profiles, signed resource/host escape and blind replay; queues unavailable engines without unsafe fallback', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
				{
					async query(sql, params, useStructuredResult) {
						const r = source.createQueryRunner();
						try {
							return await r.query(sql, params, useStructuredResult);
						} finally {
							await r.release();
						}
					},
				},
				prefix,
			),
			tx = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
		const keys = generateKeyPairSync('ed25519'),
			profile: SandboxProfile = {
				tenantId,
				workspaceId: 'workspace',
				workflowRef: 'workflow',
				nodeRef: 'node',
				profileRef: 'profile',
				artifactRef: 'artifact',
				artifactDigest: sandboxDigest('source'),
				runtime: 'gvisor',
				language: 'js',
				runtimeImageDigest: sandboxDigest('pinned-image'),
				memoryLimitMb: 64,
				cpuQuotaMs: 1000,
				wallMs: 2000,
				fuel: 100000,
				maxOutputBytes: 1024,
				hostFs: 'denied',
				hostNetwork: 'denied',
				ephemeral: true,
			};
		const input = {
			workspaceId: profile.workspaceId,
			workflowRef: profile.workflowRef,
			nodeRef: profile.nodeRef,
			profileRef: profile.profileRef,
			inputRef: 'input',
			inputDigest: sandboxDigest('input'),
		};
		const table = '"f45_provider_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${table}(operation_id CHAR(64) PRIMARY KEY,receipt JSONB NOT NULL,signature CHAR(128) NOT NULL)`,
		);
		try {
			let safe = false,
				unknown = false,
				lostAck = true,
				mutate = false,
				revoked = false,
				calls = 0;
			const authority: SandboxAuthority = {
				authorize: async (person, s) =>
					await Promise.resolve(
						person.tenantId === tenantId &&
							person.actorId === 'owner' &&
							s.workspaceId === profile.workspaceId &&
							s.profileRef === profile.profileRef,
					),
				resolveProfile: async (person) =>
					await Promise.resolve(person.tenantId === tenantId ? profile : null),
				authorizeExecution: async (person, prof, ref, digest) =>
					await Promise.resolve(
						!revoked &&
							person.tenantId === tenantId &&
							person.actorId === 'owner' &&
							prof.artifactDigest === profile.artifactDigest &&
							ref === input.inputRef &&
							digest === input.inputDigest,
					),
				authorizeWorker: async (person, prof) =>
					await Promise.resolve(
						person.tenantId === tenantId &&
							person.actorId === 'worker' &&
							(prof === undefined || prof.tenantId === tenantId),
					),
				lookup: async (person, prof, operationId) => {
					if (unknown) return { state: 'unknown' };
					const r = (
						await db.query<{ receipt: SandboxExecutionReceipt; signature: string }>(
							`SELECT receipt,signature FROM ${table} WHERE operation_id=$1`,
							[operationId],
						)
					).rows[0];
					return r ? { state: 'found', ...r } : { state: 'absent' };
				},
				canExecuteIdempotently: async () => await Promise.resolve(safe),
				execute: async (person, prof, operationId, inputRef, inputDigest) => {
					calls++;
					const receipt: SandboxExecutionReceipt = {
						tenantId,
						workspaceId: profile.workspaceId,
						bindingDigest: sandboxDigest(prof),
						operationId,
						runtime: prof.runtime,
						runtimeImageDigest: prof.runtimeImageDigest,
						artifactDigest: prof.artifactDigest,
						inputDigest,
						outputDigest: sandboxDigest('result'),
						outputRef: 'output',
						outputBytes: 8,
						isolation: 'ephemeral',
						hostFs: 'denied',
						hostNetwork: 'denied',
						evidenceKind: 'native-cgroup',
						memoryLimitBytes: prof.memoryLimitMb * 1024 * 1024,
						cpuLimitMs: prof.cpuQuotaMs,
						fuelLimit: prof.fuel,
						memoryPeakBytes: 1024,
						cpuMs: 20,
						elapsedMs: 30,
						coldStartMs: 15,
						outcome: 'completed',
						sessionRef: randomUUID(),
						keyId: 'key',
					};
					if (mutate) receipt.memoryPeakBytes = prof.memoryLimitMb * 1024 * 1024 + 1;
					const signature = signSandboxReceipt(receipt, keys.privateKey);
					await db.query(
						`INSERT INTO ${table}(operation_id,receipt,signature) VALUES($1,$2::jsonb,$3)`,
						[operationId, JSON.stringify(receipt), signature],
					);
					if (lostAck) {
						lostAck = false;
						throw Error('Provider acknowledgement lost.');
					}
					return { receipt, signature };
				},
				resolveSigner: async (person, runtime, image, id) =>
					await Promise.resolve(
						runtime === profile.runtime && image === profile.runtimeImageDigest && id === 'key'
							? keys.publicKey
							: null,
					),
			};
			const svc = new CodeSandboxService(db, tx, authority);
			await expect(
				svc.create(p, 'fake', {
					...input,
					sourceCode: 'return 1',
					allowHostFs: true,
					simulatedColdStartMs: 1,
				}),
			).rejects.toThrow();
			await expect(svc.create(other, 'cross', input)).rejects.toMatchObject({
				code: 'SANDBOX_ACCESS_DENIED',
			});
			const run = (await svc.create(p, 'run', input)).result;
			expect((await svc.create(p, 'run', input)).deduplicated).toBe(true);
			await expect(svc.getById(other, run.id)).rejects.toMatchObject({ code: 'SANDBOX_NOT_FOUND' });
			await expect(svc.executeNext(p)).rejects.toMatchObject({ code: 'SANDBOX_WORKER_DENIED' });
			const named = (n: string) => '"' + (prefix + n).replaceAll('"', '""') + '"';
			const ready = async () =>
				await db.query(
					`UPDATE ${named('nrj8n_mutation_outbox')} SET available_at=clock_timestamp() WHERE tenant_id=$1 AND topic='nrj8n.f45.execute' AND delivered_at IS NULL`,
					[tenantId],
				);
			await expect(svc.executeNext(worker)).rejects.toMatchObject({
				code: 'SANDBOX_PROVIDER_UNAVAILABLE',
			});
			expect(calls).toBe(0);
			safe = true;
			unknown = true;
			await ready();
			await expect(svc.executeNext(worker)).rejects.toMatchObject({
				code: 'SANDBOX_OUTCOME_UNKNOWN',
			});
			expect(calls).toBe(0);
			unknown = false;
			await ready();
			await expect(svc.executeNext(worker)).rejects.toThrow('acknowledgement lost');
			expect(calls).toBe(1);
			await ready();
			expect(await svc.executeNext(worker)).toEqual({ id: run.id, state: 'completed' });
			expect(calls).toBe(1);
			expect((await svc.getById(p, run.id)).receipt?.memoryPeakBytes).toBe(1024);
			const cancelled = (await svc.create(p, 'cancel', input)).result;
			await svc.update(p, cancelled.id, 'terminate', { version: 1, action: 'terminate' });
			expect(await svc.executeNext(worker)).toEqual({ id: cancelled.id, state: 'terminated' });
			expect(calls).toBe(1);
			const denied = (await svc.create(p, 'revoked', input)).result;
			revoked = true;
			expect(await svc.executeNext(worker)).toEqual({ id: denied.id, state: 'terminated' });
			expect(calls).toBe(1);
			revoked = false;
			const bad = (await svc.create(p, 'bad', input)).result;
			mutate = true;
			await expect(svc.executeNext(worker)).rejects.toThrow('Invalid signed runtime');
			expect((await svc.getById(p, bad.id)).state).toBe('queued');
			await expect(
				db.query(
					`UPDATE ${named('nrj8n_isolated_code_sandboxes_f45')} SET state='queued',version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[tenantId, run.id],
				),
			).rejects.toThrow('immutable');
		} finally {
			await db.query(`DROP TABLE ${table}`);
		}
	});
	it('executes a real pinned Wasmtime module via the durable provider and recovers its signed result', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const path = process.env.NRJ8N_WASMTIME_BIN,
			sha256 = process.env.NRJ8N_WASMTIME_SHA256;
		if (!path || !sha256) {
			expect(process.env.NRJ8N_F45_REQUIRE_WASMTIME).not.toBe('1');
			return;
		}
		expect(
			createHash('sha256')
				.update(await readFile(path))
				.digest('hex'),
		).toBe(sha256);
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
				{
					async query(sql, params, useStructuredResult) {
						const r = source.createQueryRunner();
						try {
							return await r.query(sql, params, useStructuredResult);
						} finally {
							await r.release();
						}
					},
				},
				prefix,
			),
			tx = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
		const keys = generateKeyPairSync('ed25519'),
			profile: SandboxProfile = {
				tenantId,
				workspaceId: 'workspace',
				workflowRef: 'workflow',
				nodeRef: 'node',
				profileRef: 'wasm',
				artifactRef: 'compiled-wasm',
				artifactDigest: createHash('sha256').update(moduleBytes).digest('hex'),
				runtime: 'wasmtime',
				language: 'wasm',
				runtimeImageDigest: sha256,
				memoryLimitMb: 16,
				cpuQuotaMs: 3000,
				wallMs: 5000,
				fuel: 10000,
				maxOutputBytes: 32,
				hostFs: 'denied',
				hostNetwork: 'denied',
				ephemeral: true,
			};
		const local = new PureWasmtimeProvider(
			db,
			{ path, sha256 },
			{
				readModule: async () => await Promise.resolve(moduleBytes),
				readScalar: async () => await Promise.resolve(41),
			},
			keys.privateKey,
			'local-key',
		);
		const authority: SandboxAuthority = {
			authorize: async (person) =>
				await Promise.resolve(person.tenantId === tenantId && person.actorId === 'owner'),
			resolveProfile: async () => await Promise.resolve(profile),
			authorizeExecution: async (person, prof, ref, digest) =>
				await Promise.resolve(
					person.tenantId === tenantId && ref === 'scalar' && digest === sandboxDigest(41),
				),
			authorizeWorker: async (person) =>
				await Promise.resolve(person.tenantId === tenantId && person.actorId === 'worker'),
			lookup: async (person, prof, id) => await local.lookup(prof, id),
			canExecuteIdempotently: async () => await Promise.resolve(true),
			execute: async (person, prof, id, ref, digest, signal) =>
				await local.execute(prof, id, ref, digest, signal),
			resolveSigner: async () => await Promise.resolve(keys.publicKey),
		};
		const svc = new CodeSandboxService(db, tx, authority);
		const row = (
			await svc.create(p, 'local', {
				workspaceId: profile.workspaceId,
				workflowRef: profile.workflowRef,
				nodeRef: profile.nodeRef,
				profileRef: profile.profileRef,
				inputRef: 'scalar',
				inputDigest: sandboxDigest(41),
			})
		).result;
		expect(await svc.executeNext(worker)).toEqual({ id: row.id, state: 'completed' });
		const result = await svc.getById(p, row.id);
		expect(result.receipt).toMatchObject({
			runtime: 'wasmtime',
			evidenceKind: 'wasmtime-fuel-wall-linear',
			memoryLimitBytes: 16 * 1024 * 1024,
			cpuMs: null,
			memoryPeakBytes: null,
			coldStartMs: null,
			outputDigest: sandboxDigest(42),
		});
		expect(
			await local.readOutput(profile, row.operationId, keys.publicKey, sandboxDigest(41)),
		).toBe(42);
		expect((await local.lookup(profile, row.operationId)).state).toBe('found');
	});
});
