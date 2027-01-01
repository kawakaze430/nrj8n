import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { mock } from 'vitest-mock-extended';

import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../../prod-batch-1/db/postgres-repository';
import type { PostgresBatch11FeatureRepository } from '../../../prod-batch-11/db/batch11-postgres-repository';
import * as FeatureModule from '../../../prod-batch-11/features/r03-f51-agent-handoff';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F51 (agent-handoff) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000015100-CreateNrj8nR03F51Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_agent_checkpoint_handoffs_f51');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-11/features/r03-f51-agent-handoff.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

type Payload = FeatureModule.AgentHandoffPayload;
type Row = FeatureStateRow<Payload>;
const creator = { tenantId: 'tenant-a', actorId: 'creator' };
const reviewerA = { tenantId: creator.tenantId, actorId: 'reviewer-a' };
const reviewerB = { tenantId: creator.tenantId, actorId: 'reviewer-b' };
const input = {
	agentSessionId: 'agent-session',
	microVmId: 'micro-vm',
	sourceSystem: 'r38_open_jarvis',
	checkpointStateJson: '{"checkpoint":"not-plaintext","step":2}',
	expectedWaitMinutes: 10080,
	multiStageApproval: true,
	approvalChannel: 'web',
	callbackUrl: 'https://r38.example.test/callback',
} satisfies FeatureModule.CreateAgentHandoffInput;

function setup() {
	const repo = mock<PostgresBatch11FeatureRepository<Payload>>();
	const ledger = mock<PostgresUsageLedgerRepository>();
	const rows = new Map<string, Row>();
	let now = Date.UTC(2027, 0, 1);
	const key = (tenantId: string, idempotencyKey: string) =>
		JSON.stringify([tenantId, idempotencyKey]);
	repo.findByIdempotencyKey.mockImplementation(async (tenantId, idempotencyKey) =>
		rows.get(key(tenantId, idempotencyKey)) ?? null,
	);
	repo.createIdempotent.mockImplementation(async (params) => {
		const id = key(params.tenantId, params.idempotencyKey);
		const previous = rows.get(id);
		if (previous) return { row: previous, deduplicated: true };
		const row: Row = {
			id,
			tenantId: params.tenantId,
			idempotencyKey: params.idempotencyKey,
			version: 1,
			status: 'active',
			payload: params.payload,
			auditChecksum: 'a'.repeat(64),
			createdAt: new Date(now).toISOString(),
			updatedAt: new Date(now).toISOString(),
		};
		rows.set(id, row);
		return { row, deduplicated: false };
	});
	repo.findById.mockImplementation(async (tenantId, id) => {
		const row = rows.get(id);
		return row?.tenantId === tenantId ? row : null;
	});
	repo.updateWithOptimisticLock.mockImplementation(async (params) => {
		const row = rows.get(params.id);
		if (!row || row.tenantId !== params.tenantId) return null;
		if (row.version !== params.expectedVersion)
			throw new Error('VERSION_CONFLICT');
		const updated = { ...row, payload: params.payload, version: row.version + 1 };
		rows.set(params.id, updated);
		return updated;
	});
	repo.deleteVersioned.mockImplementation(async (tenantId, id, version) => {
		const current = rows.get(id);
		return current?.tenantId === tenantId && current.version === version ? rows.delete(id) : false;
	});
	return {
		service: new FeatureModule.AgentHandoffService(
			repo,
			ledger,
			'signing-material-for-f51-test-only',
			Buffer.alloc(32, 17),
			() => now,
		),
		repo,
		ledger,
		advance: (ms: number) => {
			now += ms;
		},
	};
}

describe('F51 signed and encrypted handoff state', () => {
	it('rejects an invalid checkpoint, short wait without stages, and unsafe URL', async () => {
		const { service } = setup();
		await expect(
			service.create(creator, 'short', {
				...input,
				expectedWaitMinutes: 5,
				multiStageApproval: false,
			}),
		).rejects.toMatchObject({ code: 'HANDOFF_WAIT_THRESHOLD_NOT_MET' });
		await expect(
			service.create(creator, 'invalid', {
				...input,
				checkpointStateJson: 'not JSON',
			}),
		).rejects.toMatchObject({ code: 'INVALID_CHECKPOINT' });
		await expect(
			service.create(creator, 'url', {
				...input,
				callbackUrl: 'https://127.0.0.1/callback',
			}),
		).rejects.toMatchObject({ code: 'INVALID_CALLBACK_URL' });
	});

	it('secures checkpoint ciphertext and returns but never persists the signed callback token', async () => {
		const { service, ledger } = setup();
		const created = await service.create(creator, 'one', input);
		const row = created.record;
		const token = created.callbackTokenSignature;
		if (!token) throw new Error('Expected a signed token');
		expect(token).toMatch(/^[a-f0-9]{64}$/);
		expect(JSON.stringify(row.payload)).not.toContain(token);
		expect(JSON.stringify(row.payload)).not.toContain('not-plaintext');
		expect(row.payload.cloudEvent.tenantid).toBe(creator.tenantId);
		expect(row.payload.idleVmMinutesBurned).toBeNull();
		expect(JSON.parse(service.decryptCheckpoint(row))).toEqual(
			JSON.parse(input.checkpointStateJson),
		);
		expect(() => service.decryptCheckpoint({ ...row, tenantId: 'tenant-b' })).toThrow();
		expect(() => service.issueCallbackToken(reviewerA, row)).toThrow();
		const replay = await service.create(creator, 'one', input);
		expect(replay.deduplicated).toBe(true);
		expect(replay.callbackTokenSignature).toBe(token);
		expect(ledger.append).toHaveBeenCalledTimes(1);
		await expect(
			service.create(creator, 'one', {
				...input,
				checkpointStateJson: '{"changed":true}',
			}),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
	});

	it('requires distinct reviewers and records only a resume intent after seven days', async () => {
		const { service, advance, repo } = setup();
		const start = await service.create(creator, 'seven-days', input);
		const token = start.callbackTokenSignature;
		if (!token) throw new Error('Expected a signed token');
		advance(7 * 24 * 60 * 60 * 1000);
		await expect(
			service.update(reviewerA, start.record.id, {
				version: 1,
				resumeAction: 'approve_and_resume',
				callbackTokenSignature: '0'.repeat(64),
			}),
		).rejects.toMatchObject({ code: 'HANDOFF_CALLBACK_TOKEN_INVALID' });
		const first = await service.update(reviewerA, start.record.id, {
			version: 1,
			resumeAction: 'approve_and_resume',
			callbackTokenSignature: token,
		});
		expect(first.record?.payload.status).toBe('suspended');
		expect(first.record?.payload.approvalActorIds).toEqual([reviewerA.actorId]);
		await expect(
			service.update(reviewerA, start.record.id, {
				version: 2,
				resumeAction: 'approve_and_resume',
				callbackTokenSignature: token,
			}),
		).rejects.toMatchObject({ code: 'HANDOFF_DUPLICATE_APPROVER' });
		await expect(service.remove(creator, start.record.id)).rejects.toMatchObject({
			code: 'HANDOFF_ACTIVE',
		});
		const second = await service.update(reviewerB, start.record.id, {
			version: 2,
			resumeAction: 'approve_and_resume',
			callbackTokenSignature: token,
		});
		expect(second.record?.payload.status).toBe('resume_requested');
		expect(second.record?.payload.resumedAt).toBeNull();
		expect(second.record?.payload.idleVmMinutesBurned).toBeNull();
		expect(second.record?.payload.cloudEvent.tenantid).toBe(creator.tenantId);
		await expect(
			service.update(reviewerB, start.record.id, {
				version: 3,
				resumeAction: 'approve_and_resume',
				callbackTokenSignature: token,
			}),
		).rejects.toMatchObject({ code: 'HANDOFF_ALREADY_FINALIZED' });
		expect(repo.deleteVersioned).not.toHaveBeenCalled();
	});

	it('rejects expired tokens and tokens from another handoff', async () => {
		const { service, advance } = setup();
		const first = await service.create(creator, 'first', input);
		const second = await service.create(creator, 'second', input);
		const token = first.callbackTokenSignature;
		if (!token) throw new Error('Expected a signed token');
		expect(second.callbackTokenSignature).not.toBe(token);
		await expect(
			service.update(reviewerA, second.record.id, {
				version: 1,
				resumeAction: 'approve_and_resume',
				callbackTokenSignature: token,
			}),
		).rejects.toMatchObject({ code: 'HANDOFF_CALLBACK_TOKEN_INVALID' });
		advance((10080 + 60) * 60_000);
		await expect(
			service.update(reviewerA, first.record.id, {
				version: 1,
				resumeAction: 'approve_and_resume',
				callbackTokenSignature: token,
			}),
		).rejects.toMatchObject({ code: 'HANDOFF_CALLBACK_TOKEN_EXPIRED' });
		expect(service.issueCallbackToken(creator, first.record)).toBeNull();
	});
});
