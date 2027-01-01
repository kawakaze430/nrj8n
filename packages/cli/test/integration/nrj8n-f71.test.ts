import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomUUID, randomBytes, generateKeyPairSync, sign } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	WebhookFuzzerService,
	sandboxSigningBytes,
	type FuzzerAuthority,
	type CaptureEvidence,
	type SandboxReceipt,
} from 'n8n-core';

describe('F71 encrypted synthetic capture and signed sandbox results', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('generates fifty distinct cases without copying customer values and flags verified crashes', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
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
		const key = randomBytes(32),
			signer = generateKeyPairSync('ed25519'),
			input = {
				workflowId: 'workflow',
				webhookId: 'webhook',
				captureId: 'capture',
				fuzzCaseCount: 50,
			};
		const shape = {
			type: 'object' as const,
			properties: {
				Email: { type: 'string' as const },
				date: { type: 'date' as const },
				orders: {
					type: 'array' as const,
					items: { type: 'object' as const, properties: { value: { type: 'number' as const } } },
				},
			},
		};
		let evidence: CaptureEvidence = {
			tenantId,
			...input,
			revision: 'revision',
			maskingReceiptId: 'f56-mask',
			sourceCommitment: 'a'.repeat(64),
			shape,
			sanitizedPayload: {
				Email: 'private-person@example.com',
				date: 'private-date',
				orders: [{ value: 987654321, secret: 'private-secret' }],
				'private-dynamic-key': 'private-value',
			},
		};
		let verifiedMask = false,
			unknown = false,
			forged = false;
		const receiptMap = new Map<string, SandboxReceipt>(),
			ids: string[] = [],
			categories = new Set<string>();
		const authority: FuzzerAuthority = {
			authorize: async (p, workflow) => p.tenantId === tenantId && workflow === 'workflow',
			readMaskedCapture: async () => evidence,
			verifyMaskingReceipt: async () => verifiedMask,
			activeKey: async () => ({ keyId: 'key', key }),
			resolveKey: async (_p, keyId) => (keyId === 'key' ? { keyId, key } : null),
			lookupCase: async (_p, request) => {
				if (unknown) return { state: 'unknown' };
				const receipt = receiptMap.get(request.operationId);
				return receipt ? { state: 'found', receipt } : { state: 'absent' };
			},
			resolveRunnerSigner: async () => signer.publicKey,
			executeCase: async (_p, request) => {
				const content = JSON.stringify(request.testCase);
				for (const privateValue of [
					'private-person',
					'private-date',
					'987654321',
					'private-secret',
					'private-dynamic-key',
					'private-value',
				])
					expect(content).not.toContain(privateValue);
				expect(
					request.networkDisabled && request.liveCredentialsDisabled && request.syntheticOnly,
				).toBe(true);
				ids.push(request.caseId);
				categories.add(request.testCase.category);
				const receiptBase = {
					tenantId,
					workflowId: request.workflowId,
					revision: request.revision,
					fixtureId: request.fixtureId,
					caseId: request.caseId,
					caseDigest: request.caseDigest,
					operationId: request.operationId,
					receiptId: 'receipt-' + request.caseId,
					keyId: 'runner-key',
					networkDisabled: true as const,
					liveCredentialsDisabled: true as const,
					syntheticOnly: true as const,
					outcome:
						request.testCase.category === 'malformed_dates'
							? ('crash' as const)
							: ('passed' as const),
					durationMs: 2,
				};
				const receipt = {
					...receiptBase,
					signatureHex: forged
						? '0'.repeat(128)
						: sign(null, sandboxSigningBytes(receiptBase), signer.privateKey).toString('hex'),
				};
				receiptMap.set(request.operationId, receipt);
				return receipt;
			},
		};
		const service = new WebhookFuzzerService(db, coordinator, authority);
		await expect(service.create(owner, 'unmasked', input)).rejects.toMatchObject({
			code: 'FUZZER_MASKING_REQUIRED',
		});
		verifiedMask = true;
		await expect(
			service.create({ ...owner, tenantId: randomUUID() }, 'cross', input),
		).rejects.toMatchObject({ code: 'FUZZER_FORBIDDEN' });
		const both = await Promise.all([
			service.create(owner, 'capture', input),
			service.create(owner, 'capture', input),
		]);
		expect(both[0].id).toBe(both[1].id);
		const id = both[0].id;
		expect(both[0]).toMatchObject({ status: 'ready', caseCount: 50, crashesFlagged: null });
		expect(JSON.stringify(both[0])).not.toContain('private-');
		const original = evidence;
		evidence = { ...evidence, sourceCommitment: 'b'.repeat(64) };
		await expect(service.create(owner, 'changed', input)).rejects.toMatchObject({
			code: 'FUZZER_CAPTURE_CONFLICT',
		});
		evidence = original;
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId,
			eventKey: 'unrelated',
			topic: 'unrelated',
			payload: { ok: true },
		});
		unknown = true;
		await expect(service.update(worker, { fixtureId: id })).rejects.toMatchObject({
			code: 'FUZZER_DELIVERY_UNKNOWN',
		});
		expect(ids).toHaveLength(0);
		unknown = false;
		const result = await service.dispatch(worker);
		expect(result).toMatchObject({
			status: 'failed',
			caseCount: 50,
			version: 2,
			sumSandboxDurationMs: 100,
			maxSandboxDurationMs: 2,
		});
		expect(result?.crashesFlagged).toBeGreaterThan(0);
		expect((result?.passed ?? 0) + (result?.crashesFlagged ?? 0)).toBe(50);
		expect(new Set(ids).size).toBe(50);
		expect(categories.size).toBe(4);
		expect(await service.dispatch(worker)).toBeNull();
		expect((await service.update(worker, { fixtureId: id })).version).toBe(2);
		expect(ids).toHaveLength(50);
		expect(await new PostgresNrj8nOutbox(db).claim(tenantId, 1, 30, 'unrelated')).toHaveLength(1);
		expect(await service.getById({ ...worker, tenantId: randomUUID() }, id)).toBeNull();
		evidence = { ...original, captureId: 'forged' };
		const other = await service.create(owner, 'forged', {
			...input,
			captureId: 'forged',
			fuzzCaseCount: 1,
		});
		forged = true;
		await expect(service.update(worker, { fixtureId: other.id })).rejects.toMatchObject({
			code: 'FUZZER_RECEIPT_INVALID',
		});
		expect(await service.getById(owner, other.id)).toMatchObject({
			status: 'ready',
			crashesFlagged: null,
		});
	});
});
