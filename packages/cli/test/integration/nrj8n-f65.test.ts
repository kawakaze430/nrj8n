import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	SchemaDriftService,
	type SchemaDriftAuthority,
	type DriftApproval,
	type DriftSource,
} from 'n8n-core';

describe('F65 pre-sink drift gate with durable pause and review', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('blocks breaking fields before execution, verifies R38 mapping, requires independent approval and receipts', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			observer = { tenantId, actorId: 'observer' },
			reviewer = { tenantId, actorId: 'reviewer' },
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
		const contract = {
			type: 'object',
			properties: {
				customer: { type: 'string' },
				amount: { type: 'number' },
				items: {
					type: 'array',
					items: {
						type: 'object',
						properties: { id: { type: 'integer' } },
						required: ['id'],
						additionalProperties: false,
					},
				},
			},
			required: ['customer', 'amount', 'items'],
			additionalProperties: false,
		};
		const input = { workflowId: 'workflow', triggerSource: 'webhook', observationId: 'one' };
		const payload = { customerName: 'private-customer-data', amount: 10, items: [{ id: 1 }] };
		const observation: DriftSource = {
			tenantId,
			...input,
			revision: 'rev-1',
			payloadRef: 'encrypted-source-ref',
			payload,
			contract,
		};
		const reads = new Map<string, DriftSource>([[input.observationId, observation]]);
		let approval: DriftApproval | null = null,
			pauseAvailable = false,
			applyAvailable = false;
		const pauseOperations: string[] = [],
			applyOperations: string[] = [];
		const authority: SchemaDriftAuthority = {
			authorize: async (p, workflowId) => p.tenantId === tenantId && workflowId === 'workflow',
			readObservation: async (_p, request) => reads.get(request.observationId) ?? null,
			proposeRenames: async (context) => {
				expect(JSON.stringify(context)).not.toContain('private-customer-data');
				return [{ fromObserved: 'customerName', toExpected: 'customer' }];
			},
			readApproval: async () => approval,
			pauseObservation: async (request) => {
				pauseOperations.push(request.operationId);
				return pauseAvailable ? { ...request, paused: true, receiptId: 'pause-1' } : null;
			},
			applyMapping: async (request) => {
				applyOperations.push(request.operationId);
				expect(request.revision).toBe('rev-1');
				expect(request.mappings).toEqual([
					{ fromObserved: 'customerName', toExpected: 'customer' },
				]);
				return applyAvailable
					? {
							...request,
							applied: true,
							priorRevision: request.revision,
							newRevision: 'rev-2',
							receiptId: 'applied-1',
						}
					: null;
			},
		};
		const service = new SchemaDriftService(db, coordinator, authority);
		await expect(
			service.create({ ...observer, tenantId: randomUUID() }, input),
		).rejects.toMatchObject({ code: 'DRIFT_FORBIDDEN' });
		const both = await Promise.all([
			service.create(observer, input),
			service.create(observer, input),
		]);
		const drift = both[0];
		expect(both[1].id).toBe(drift.id);
		expect(drift).toMatchObject({
			status: 'pause_pending',
			allowDownstream: false,
			version: 1,
			violations: [
				{ path: '/customer', reason: 'missing' },
				{ path: '/customerName', reason: 'unexpected' },
			],
			mappings: [{ fromObserved: 'customerName', toExpected: 'customer' }],
		});
		expect(JSON.stringify(drift)).not.toContain('private-customer-data');
		reads.set('one', { ...observation, payload: { ...payload, amount: 11 } });
		await expect(service.create(observer, input)).rejects.toMatchObject({
			code: 'DRIFT_OBSERVATION_CONFLICT',
		});
		reads.set('one', observation);
		await expect(service.apply(worker, drift.id)).rejects.toMatchObject({
			code: 'DRIFT_APPROVAL_REQUIRED',
		});
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId,
			eventKey: 'unrelated',
			topic: 'unrelated',
			payload: { ok: true },
		});
		await expect(service.dispatch(worker, 'pause')).rejects.toMatchObject({
			code: 'DRIFT_DLQ_UNCONFIRMED',
		});
		expect((await service.getById(observer, drift.id))?.status).toBe('pause_pending');
		pauseAvailable = true;
		await sleep(5200);
		const paused = await service.dispatch(worker, 'pause');
		expect(paused).toMatchObject({
			status: 'paused_dlq',
			version: 2,
			pauseReceipt: 'pause-1',
			allowDownstream: false,
		});
		expect(new Set(pauseOperations).size).toBe(1);
		if (!drift.patchDigest || !paused) throw new Error('Missing verified patch.');
		approval = {
			tenantId,
			workflowId: input.workflowId,
			triggerSource: input.triggerSource,
			revision: 'rev-1',
			id: 'decision',
			reviewerId: 'observer',
			patchDigest: drift.patchDigest,
			approved: true,
			human: true,
		};
		const request = { id: drift.id, version: paused.version, approvalId: 'decision' };
		await expect(service.update(observer, request)).rejects.toMatchObject({
			code: 'DRIFT_APPROVAL_REQUIRED',
		});
		approval = { ...approval, reviewerId: 'reviewer', patchDigest: 'f'.repeat(64) };
		await expect(service.update(reviewer, request)).rejects.toMatchObject({
			code: 'DRIFT_APPROVAL_REQUIRED',
		});
		approval = { ...approval, patchDigest: drift.patchDigest };
		await expect(service.update(reviewer, { ...request, version: 1 })).rejects.toMatchObject({
			code: 'DRIFT_VERSION_CONFLICT',
		});
		const approved = await service.update(reviewer, request);
		expect(approved).toMatchObject({ status: 'approved', version: 3, allowDownstream: false });
		expect((await service.update(reviewer, request)).version).toBe(3);
		approval = { ...approval, approved: false };
		await expect(service.apply(worker, drift.id)).rejects.toMatchObject({
			code: 'DRIFT_APPROVAL_REVOKED',
		});
		approval = { ...approval, approved: true };
		await expect(service.apply(worker, drift.id)).rejects.toMatchObject({
			code: 'DRIFT_APPLY_UNCONFIRMED',
		});
		expect((await service.getById(observer, drift.id))?.status).toBe('approved');
		applyAvailable = true;
		const healed = await service.dispatch(worker, 'apply');
		expect(healed).toMatchObject({
			status: 'healed',
			version: 4,
			applyReceipt: 'applied-1',
			newRevision: 'rev-2',
			allowDownstream: false,
		});
		expect(new Set(applyOperations).size).toBe(1);
		expect(await service.dispatch(worker, 'apply')).toBeNull();
		expect(await new PostgresNrj8nOutbox(db).claim(tenantId, 1, 30, 'unrelated')).toHaveLength(1);
		const valid = {
			...observation,
			observationId: 'two',
			revision: 'rev-2',
			payload: { customer: 'correct', amount: 10, items: [{ id: 1 }] },
		};
		reads.set('two', valid);
		expect(await service.create(observer, { ...input, observationId: 'two' })).toMatchObject({
			status: 'healthy',
			allowDownstream: true,
		});
		const invalid = {
			...valid,
			observationId: 'three',
			payload: { customer: 'correct', amount: 10, items: [{ id: 'wrong' }] },
		};
		reads.set('three', invalid);
		expect(await service.create(observer, { ...input, observationId: 'three' })).toMatchObject({
			status: 'pause_pending',
			allowDownstream: false,
			mappings: [],
			violations: [{ path: '/items/0/id', reason: 'type' }],
		});
		expect(await service.getById({ ...observer, tenantId: randomUUID() }, drift.id)).toBeNull();
	});
});
