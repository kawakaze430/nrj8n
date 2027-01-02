import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	BrowserActuationService,
	initialR15State,
	advanceR15State,
	r15Digest,
	r15BytesDigest,
	signR15Event,
	approvalMaterial,
	type R15Event,
	type R15Artifact,
	type BrowserActuationAuthority,
	type BrowserScope,
	type BrowserProfile,
	type SignedR15Event,
} from 'n8n-core';

describe('F60 PostgreSQL R15 ordered signed events and native human pause/resume', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('preserves input and exact artifacts across 2FA pause, rejects forged completion, and resumes only on verified terminal evidence', async () => {
		const ds = Container.get(DataSource);
		if (ds.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(ds.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			observer = { tenantId, actorId: 'observer' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
				{
					async query(sql, params, useStructuredResult) {
						const runner = ds.createQueryRunner();
						try {
							return await runner.query(sql, params, useStructuredResult);
						} finally {
							await runner.release();
						}
					},
				},
				prefix,
			),
			tx = new Nrj8nMutationCoordinator({
				databaseType: ds.options.type,
				createRunner: () => ds.createQueryRunner(),
				tablePrefix: prefix,
			});
		const key = generateKeyPairSync('ed25519'),
			human = generateKeyPairSync('ed25519'),
			wrong = generateKeyPairSync('ed25519'),
			input = [{ orderId: 'original', nested: { preserve: [1, 2, 3] } }],
			profile: BrowserProfile = {
				profileRef: 'profile',
				portalOrigin: 'https://legacy.example.test',
				pathPrefix: '/portal/',
				nativeResumeOrigin: 'https://nrj8n.example.test',
				nativeResumePathPrefix: '/webhook-waiting/',
				mode: 'read-only',
				policyRef: 'policy',
				signingKeyId: 'r15-key',
				approvalKeyId: 'human-key',
			};
		const scope: BrowserScope = {
			tenantId,
			actorId: 'owner',
			workspaceId: 'workspace',
			workflowId: 'workflow',
			executionId: 'execution',
			nodeId: 'node',
		};
		let operationId = '',
			state = initialR15State(),
			accepted: SignedR15Event | undefined,
			starts = 0,
			pauses = 0,
			resumes = 0;
		const bytes = new Map<string, Buffer>([
			['one', Buffer.from(JSON.stringify({ first: 'record' }))],
			['two', Buffer.from('89504e470d0a1a0a', 'hex')],
			['three', Buffer.from(JSON.stringify({ final: 'record' }))],
		]);
		const artifact = (id: string, ordinal: number, kind: R15Artifact['kind']): R15Artifact => {
			const b = bytes.get(id) as Buffer;
			return {
				id,
				ordinal,
				kind,
				mime: kind === 'json' ? 'application/json' : 'image/png',
				size: b.length,
				sha256: r15BytesDigest(b),
			};
		};
		const now = Date.now(),
			event = (data: R15Event['data'], artifacts: R15Artifact[] = []): R15Event => ({
				specversion: '1.0',
				id: randomUUID(),
				type: 'kestrel.r15.task.' + data.kind,
				source: 'urn:kestrel:r15:browser-actuation',
				scope,
				operationId,
				providerTaskId: 'r15-task',
				sequence: state.sequence + 1,
				previousEventDigest: state.eventDigest,
				previousCheckpointDigest: state.checkpointDigest,
				checkpointDigest: r15Digest(['checkpoint', state.sequence + 1]),
				observedAtMs: now + state.sequence,
				artifacts,
				artifactManifestDigest: r15Digest([...state.artifacts, ...artifacts]),
				keyId: 'r15-key',
				data,
			});
		const authority: BrowserActuationAuthority = {
			authorize: async (p, s, action) =>
				await Promise.resolve(
					p.tenantId === tenantId &&
						r15Digest(s) === r15Digest(scope) &&
						((p.actorId === 'owner' && ['create', 'read'].includes(action)) ||
							(p.actorId === 'observer' && action === 'observe') ||
							(p.actorId === 'worker' && action === 'worker')),
				),
			resolveProfile: async (_s, ref) => await Promise.resolve(ref === 'profile' ? profile : null),
			reserveNativeWait: async (_s, _op, digest) =>
				await Promise.resolve({
					resumeRef: 'native-wait',
					inputDigest: digest,
					status: 'registered',
				}),
			verifyGoal: async (_s, p, target, goal) =>
				await Promise.resolve(
					p.mode === 'read-only' &&
						target === 'https://legacy.example.test/portal/orders' &&
						goal === 'Read order information',
				),
			provider: async () =>
				await Promise.resolve({
					lookup: async () => await Promise.resolve(accepted ?? null),
					start: async (intent) => {
						starts++;
						expect(intent.inputDigest).toBe(r15Digest(input));
						expect(intent).not.toHaveProperty('initialInput');
						operationId = intent.operationId;
						const e = event({ kind: 'accepted' });
						accepted = signR15Event(e, key.privateKey);
						state = advanceR15State(state, e);
						return await Promise.resolve(accepted);
					},
					artifact: async (task, ref) => {
						expect(task).toBe('r15-task');
						return await Promise.resolve(bytes.get(ref.id) as Buffer);
					},
				}),
			eventKey: async (_s, _p, id) =>
				await Promise.resolve(id === 'r15-key' ? key.publicKey : null),
			approvalKey: async (_s, _p, id) =>
				await Promise.resolve(id === 'human-key' ? human.publicKey : null),
			syncNative: async (s, q) => {
				expect(s).toEqual(scope);
				expect(q.initialInput).toEqual(input);
				expect(q.inputDigest).toBe(r15Digest(input));
				expect(q.resumeRef).toBe('native-wait');
				if (q.event.data.kind === 'paused_hitl') {
					pauses++;
					expect(q.outputs).toEqual([]);
				} else {
					resumes++;
					expect(q.outputs).toHaveLength(3);
					expect(q.outputs[0].data).toEqual({ first: 'record' });
					expect(q.outputs[1].data).toBe(bytes.get('two')?.toString('base64'));
					expect(q.outputs[2].data).toEqual({ final: 'record' });
				}
				return await Promise.resolve({
					operationId: q.operationId,
					providerTaskId: q.event.providerTaskId,
					sequence: q.event.sequence,
					checkpointDigest: q.event.checkpointDigest,
					eventDigest: r15Digest(q.event),
					inputDigest: q.inputDigest,
					status: q.event.data.kind === 'paused_hitl' ? 'paused' : 'continued',
				});
			},
		};
		const svc = new BrowserActuationService(db, tx, authority, randomBytes(32)),
			request = {
				workspaceId: scope.workspaceId,
				workflowId: scope.workflowId,
				executionId: scope.executionId,
				nodeId: scope.nodeId,
				profileRef: 'profile',
				nativeResumeUrl: 'https://nrj8n.example.test/webhook-waiting/execution?signature=fixture',
				targetPortalUrl: 'https://legacy.example.test/portal/orders',
				actuationGoal: 'Read order information',
				initialInput: input,
			};
		await expect(
			svc.create(owner, 'forged', {
				...request,
				encounteredChallenge: 'none',
				extractedJson: { fake: true },
			}),
		).rejects.toThrow();
		await expect(svc.create(other, 'cross', request)).rejects.toMatchObject({
			code: 'BROWSER_SCOPE_DENIED',
		});
		await expect(
			svc.create(owner, 'private', {
				...request,
				targetPortalUrl: 'https://127.0.0.1/portal/orders',
			}),
		).rejects.toThrow();
		const result = await svc.create(owner, 'create', request),
			id = result.result.id;
		expect(result.result.status).toBe('queued');
		expect(starts).toBe(0);
		expect((await svc.create(owner, 'create', request)).deduplicated).toBe(true);
		expect(await svc.dispatchNext(worker)).toMatchObject({ status: 'running' });
		expect(starts).toBe(1);
		expect(await svc.dispatchNext(worker)).toBeNull();
		async function append(e: R15Event, approvalKey?: typeof human.publicKey) {
			const signed = signR15Event(e, key.privateKey);
			await svc.observe(observer, id, signed);
			state = advanceR15State(state, e, approvalKey);
			return signed;
		}
		const snap = event({ kind: 'snapshot' }, [artifact('one', 1, 'json')]);
		await append(snap);
		const pauseId = randomUUID(),
			pause = event({ kind: 'paused_hitl', challenge: '2fa', pauseId }, [
				artifact('two', 2, 'screenshot'),
			]);
		const signedPause = await append(pause);
		expect((await svc.observe(observer, id, signedPause)).deduplicated).toBe(true);
		expect(await svc.getById(owner, id)).toMatchObject({
			status: 'paused_hitl',
			challenge: '2fa',
			nativePending: 1,
		});
		expect(resumes).toBe(0);
		await expect(
			svc.observe(owner, id, signR15Event(event({ kind: 'succeeded' }), key.privateKey)),
		).rejects.toMatchObject({ code: 'BROWSER_SCOPE_DENIED' });
		await expect(
			svc.observe(observer, id, signR15Event(event({ kind: 'succeeded' }), key.privateKey)),
		).rejects.toThrow();
		const approval = {
			pauseId,
			checkpointDigest: state.checkpointDigest,
			actorId: 'human-actor',
			decision: 'completed-by-human' as const,
			observedAtMs: now,
			keyId: 'human-key',
		};
		const forged = event({
			kind: 'resumed_hitl',
			approval: {
				...approval,
				signature: sign(
					null,
					approvalMaterial(scope, operationId, 'r15-task', approval),
					wrong.privateKey,
				).toString('hex'),
			},
		});
		await expect(svc.observe(observer, id, signR15Event(forged, key.privateKey))).rejects.toThrow();
		expect(await svc.syncNext(worker)).toMatchObject({ status: 'paused' });
		expect(pauses).toBe(1);
		await append(
			event({
				kind: 'resumed_hitl',
				approval: {
					...approval,
					signature: sign(
						null,
						approvalMaterial(scope, operationId, 'r15-task', approval),
						human.privateKey,
					).toString('hex'),
				},
			}),
			human.publicKey,
		);
		const terminal = await append(event({ kind: 'succeeded' }, [artifact('three', 3, 'json')]));
		expect(await svc.getById(owner, id)).toMatchObject({ status: 'succeeded', nativePending: 1 });
		expect(resumes).toBe(0);
		expect(await svc.syncNext(worker)).toMatchObject({ status: 'continued' });
		expect(resumes).toBe(1);
		expect(await svc.syncNext(worker)).toBeNull();
		expect(await svc.getById(owner, id)).toMatchObject({ status: 'succeeded', nativePending: 0 });
		expect((await svc.observe(observer, id, terminal)).deduplicated).toBe(true);
		await expect(svc.artifact(other, id, 'one')).rejects.toMatchObject({
			code: 'BROWSER_SCOPE_DENIED',
		});
		expect(await svc.artifact(owner, id, 'one')).toMatchObject({
			kind: 'json',
			json: { first: 'record' },
		});
	}, 60000);
});
