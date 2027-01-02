import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	ShadowEvalService,
	ConfiguredShadowCanonicalPromotion,
	type ShadowPromotionEvidence,
	type ShadowEvalAuthority,
	type ShadowReceipt,
	type ShadowContext,
	signShadowReceipt,
	ShadowWriteSink,
} from 'n8n-core';
import {
	generateKeyPairSync,
	randomUUID,
	createHash,
	sign,
	verify,
	type KeyObject,
} from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

function canonical(value: unknown): string {
	if (value === null || typeof value !== 'object') return JSON.stringify(value);
	if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
	const r = value as Record<string, unknown>;
	return (
		'{' +
		Object.keys(r)
			.sort()
			.map((k) => JSON.stringify(k) + ':' + canonical(r[k]))
			.join(',') +
		'}'
	);
}
const hash = (value: unknown) => createHash('sha256').update(canonical(value)).digest('hex');
const publicId = (key: KeyObject) =>
	createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex');
const record = (key: KeyObject) => ({
	keyId: publicId(key),
	pem: key.export({ format: 'pem', type: 'spki' }).toString(),
	expiresAtMs: Date.now() + 3600000,
});

describe('F46 real PostgreSQL 1,000-case shadow replay evidence and canonical promotion', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('pairs 1,000 measured captures, blocks fixture writes, verifies receipts, resumes and protects promotion CAS', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' };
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
		const fixture = '"f46_fixture_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(workflow_id TEXT PRIMARY KEY,active_revision TEXT NOT NULL)`,
		);
		try {
			await db.query(`INSERT INTO ${fixture} VALUES('workflow','baseline'),('unsafe','baseline')`);
			const keys = generateKeyPairSync('ed25519'),
				sink = new ShadowWriteSink();
			let short = false,
				invalidPromotion = false,
				denied = false,
				executions = 0,
				recovered = 0;
			const receipts = new Map<string, { receipt: ShadowReceipt; signature: string }>();
			function measured(c: ShadowContext) {
				// Actual fixture sink attempts a write, which has no real provider
				// callback and throws. Native isolation is separately required.
				let blocked = 0;
				try {
					sink.rejectWrite();
				} catch {
					blocked++;
				}
				const index = Number(c.eventId.slice(4)),
					receipt: ShadowReceipt = {
						...c,
						signerKeyId: 'sandbox-judge',
						outputDigest: 'c'.repeat(64),
						metrics: {
							latencyMs: 50 + (index % 100),
							costMicros: 25,
							tokens: 20,
							jsonValid: index < 990,
							qualityBps: 9500,
						},
						policy: 'deny-external-writes',
						credentials: 'stub-only',
						externalWrites: c.workflowId === 'unsafe' && index === 0 ? 1 : 0,
						blockedWrites: blocked,
					};
				const signed = { receipt, signature: signShadowReceipt(receipt, keys.privateKey) };
				receipts.set(c.operationId, signed);
				return signed;
			}
			const authority: ShadowEvalAuthority = {
				authorize: async (pr, workflow, action) =>
					!denied &&
					pr.tenantId === tenantId &&
					['workflow', 'unsafe'].includes(workflow) &&
					(action === 'replay' ? pr.actorId === 'worker' : pr.actorId === 'owner'),
				readSnapshot: async (pr, workflow, candidateRevision) => ({
					tenantId: pr.tenantId,
					workflowId: workflow,
					baselineRevision: 'baseline',
					candidateRevision,
					snapshotId: 'capture-window',
					cases: Array.from({ length: short ? 999 : 1000 }, (_, i) => ({
						eventId: 'evt-' + String(i).padStart(4, '0'),
						captureDigest: 'a'.repeat(64),
						inputRef: 'capture/ref/' + i,
						baseline: {
							latencyMs: 100 + (i % 100),
							costMicros: 100,
							tokens: 40,
							jsonValid: true,
							qualityBps: 9000,
						},
					})),
				}),
				lookup: async (_pr, c) => {
					const existing = receipts.get(c.operationId);
					if (existing) return { state: 'complete', ...existing };
					// Simulates an already authoritative receipt from a lost worker.
					if (c.eventId === 'evt-0000') {
						recovered++;
						return { state: 'complete', ...measured(c) };
					}
					return { state: 'absent' };
				},
				execute: async (_pr, c, ref, policy) => {
					expect(ref).toMatch(/^capture\/ref\/\d+$/);
					expect(policy).toEqual({
						mode: 'shadow',
						network: 'deny-external-writes',
						credentials: 'stub-only',
					});
					executions++;
					return measured(c);
				},
				resolveSigner: async (_pr, keyId) => (keyId === 'sandbox-judge' ? keys.publicKey : null),
				promote: async (tx, _pr, req) => {
					const changed = await tx.query(
						`UPDATE ${fixture} SET active_revision=$2 WHERE workflow_id=$1 AND active_revision=$3 RETURNING active_revision`,
						[req.workflowId, req.candidateRevision, req.baselineRevision],
					);
					if (changed.rowCount !== 1) throw new Error('Canonical baseline changed.');
					return {
						previousRevision: req.baselineRevision,
						activeRevision: invalidPromotion ? 'wrong' : req.candidateRevision,
						evidenceDigest: req.evidenceDigest,
					};
				},
			};
			const service = new ShadowEvalService(db, coordinator, authority),
				input = { workflowId: 'workflow', candidateRevision: 'draft', passThresholdBps: 9500 };
			await expect(
				service.create(p, 'fake', { ...input, observedPassRate: 1, externalSideEffects: 0 }),
			).rejects.toThrow();
			await expect(service.create(other, 'foreign', input)).rejects.toMatchObject({
				code: 'SHADOW_ACCESS_DENIED',
			});
			short = true;
			await expect(service.create(p, 'short', input)).rejects.toThrow();
			short = false;
			const run = (await service.create(p, 'create', input)).result;
			expect((await service.create(p, 'create', input)).deduplicated).toBe(true);
			await expect(
				service.create(p, 'create', { ...input, passThresholdBps: 9600 }),
			).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
			await expect(service.finalize(worker, run.id)).rejects.toMatchObject({
				code: 'SHADOW_INCOMPLETE',
			});
			await expect(
				service.update(p, run.id, 'early', { version: 1, action: 'promote' }),
			).rejects.toMatchObject({ code: 'SHADOW_VERSION_CONFLICT' });
			await expect(service.getById(other, run.id)).rejects.toMatchObject({
				code: 'SHADOW_NOT_FOUND',
			});
			denied = true;
			await expect(service.processBatch(worker, run.id)).rejects.toMatchObject({
				code: 'SHADOW_ACCESS_DENIED',
			});
			denied = false;
			for (let i = 0; i < 10; i++)
				expect(await service.processBatch(worker, run.id, 100)).toEqual({
					processed: 100,
					unresolved: 0,
				});
			expect(executions).toBe(999);
			expect(recovered).toBe(1);
			expect(sink.blockedWrites).toBe(1000);
			expect(await service.processBatch(worker, run.id, 100)).toEqual({
				processed: 0,
				unresolved: 0,
			});
			const completed = await service.finalize(worker, run.id);
			expect(completed.summary).toMatchObject({
				sampleCount: 1000,
				passed: 990,
				passRateBps: 9900,
				baselineCostMicros: 100000,
				candidateCostMicros: 25000,
				costDifferenceMicros: -75000,
				baselineP95Ms: 194,
				candidateP95Ms: 144,
				latencyDeltaMs: -50,
				externalWrites: 0,
				blockedWrites: 1000,
				promotionEligible: true,
			});
			expect(await service.getById(p, run.id)).toMatchObject({
				completed: 1000,
				status: 'evaluated',
				version: 2,
			});
			expect(await service.listCases(p, run.id, '', 2)).toHaveLength(2);
			invalidPromotion = true;
			await expect(
				service.update(p, run.id, 'bad-receipt', { version: 2, action: 'promote' }),
			).rejects.toMatchObject({ code: 'SHADOW_PROMOTION_RECEIPT_INVALID' });
			expect(
				(await db.query(`SELECT active_revision FROM ${fixture} WHERE workflow_id='workflow'`))
					.rows[0],
			).toMatchObject({ active_revision: 'baseline' });
			invalidPromotion = false;
			expect(
				(await service.update(p, run.id, 'promote', { version: 2, action: 'promote' })).result
					.status,
			).toBe('promoted');
			expect(
				(await service.update(p, run.id, 'promote', { version: 2, action: 'promote' }))
					.deduplicated,
			).toBe(true);
			await expect(
				service.update(p, run.id, 'reversal', { version: 3, action: 'reject' }),
			).rejects.toMatchObject({ code: 'SHADOW_VERSION_CONFLICT' });
			const unsafe = (await service.create(p, 'unsafe', { ...input, workflowId: 'unsafe' })).result;
			for (let i = 0; i < 10; i++)
				expect(await service.processBatch(worker, unsafe.id, 100)).toEqual({
					processed: 100,
					unresolved: 0,
				});
			expect((await service.finalize(worker, unsafe.id)).summary).toMatchObject({
				externalWrites: 1,
				promotionEligible: false,
			});
			await expect(
				service.update(p, unsafe.id, 'unsafe-promote', { version: 2, action: 'promote' }),
			).rejects.toMatchObject({ code: 'SHADOW_PROMOTION_DENIED' });
			expect(
				(await service.update(p, unsafe.id, 'reject', { version: 2, action: 'reject' })).result
					.status,
			).toBe('rejected');
			const outbox = await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30);
			expect(outbox).toHaveLength(2);
			expect(JSON.stringify(outbox)).not.toContain('capture/ref/');
			const table = '"' + (prefix + 'nrj8n_shadow_cases_f46').replace(/"/g, '""') + '"';
			await expect(
				db.query(`UPDATE ${table} SET receipt_json=NULL WHERE tenant_id=$1 AND run_id=$2`, [
					tenantId,
					run.id,
				]),
			).rejects.toThrow('Shadow case evidence is immutable');
			// Independent canonical integration: no legacy direct CAS is called.
			const baselineDigest = '1'.repeat(64),
				candidateDigest = '2'.repeat(64),
				reviewKey = generateKeyPairSync('ed25519'),
				gitopsKey = generateKeyPairSync('ed25519'),
				evidenceKey = generateKeyPairSync('ed25519');
			let queueCalls = 0,
				statusCalls = 0,
				applied = false,
				forgeReview = true;
			const secrets = new Map([
				['REVIEW_TOKEN', 'fixture-review-token-'.repeat(3)],
				['GITOPS_TOKEN', 'fixture-gitops-token-'.repeat(3)],
				[
					'EVIDENCE_KEY',
					evidenceKey.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
				],
			]);
			const transport: typeof fetch = async (url, init) => {
				const u = new URL(typeof url === 'string' ? url : url instanceof URL ? url.href : url.url);
				expect(init?.redirect).toBe('error');
				if (typeof init?.body !== 'string') throw Error('Expected promotion protocol JSON.');
				const raw = JSON.parse(init.body) as {
					principal: { tenantId: string; actorId: string };
					scope: { workspaceId: string; workflowId: string };
					revisionDigest: string;
					request: Record<string, unknown>;
				};
				expect(raw.principal).toEqual(p);
				expect(raw.scope).toEqual({ workspaceId: tenantId, workflowId: 'workflow' });
				const wire = (purpose: string, body: Record<string, unknown>, key: KeyObject) =>
					new Response(
						JSON.stringify({
							body,
							signature: sign(null, Buffer.from(canonical([purpose, body])), key).toString('hex'),
						}),
					);
				if (u.pathname.endsWith('/revision/metadata')) {
					expect(raw.revisionDigest).toBe(candidateDigest);
					return await Promise.resolve(
						wire(
							'f05-canonical-revision-metadata-v1',
							{
								...p,
								...raw.scope,
								requestDigest: hash({ revisionDigest: candidateDigest }),
								revisionId: 'candidate-revision',
								revisionDigest: candidateDigest,
								contentDigest: '3'.repeat(64),
								expiresAtMs: Date.now() + 60000,
								keyId: publicId(gitopsKey.publicKey),
							},
							gitopsKey.privateKey,
						),
					);
				}
				if (u.pathname.endsWith('/shadow/review-authorize')) {
					const review = {
						repository: 'team/flows',
						pullNumber: 7,
						baseCommit: '1'.repeat(40),
						headCommit: '2'.repeat(40),
						artifactDigest: '3'.repeat(64),
						approvedReviewerIds: [2, 3],
						requiredChecks: [
							{ name: 'NRJ8N Ephemeral Workflow Preview', appId: 20, success: true },
						],
						approved: true,
						observedAtMs: Date.now(),
					};
					const { observedAtMs: _time, ...decision } = review;
					const body = {
						principal: p,
						scope: raw.scope,
						purpose: 'shadow/review-authorize',
						requestDigest: hash(raw.request),
						keyId: publicId(reviewKey.publicKey),
						expiresAtMs: Date.now() + 60000,
						result: { allowed: true, reviewDigest: hash(decision), review },
					};
					return await Promise.resolve(
						wire(
							'nrj8n-f46-review-v1',
							body,
							forgeReview ? gitopsKey.privateKey : reviewKey.privateKey,
						),
					);
				}
				if (u.pathname.endsWith('/promotion/queue')) {
					queueCalls++;
					const r = raw.request,
						{ review: _review, ...identity } = r;
					expect(r.expectedActiveDigest).toBe(baselineDigest);
					expect(r.revisionDigest).toBe(candidateDigest);
					expect(r.shadow).toMatchObject({
						baselineRevision: baselineDigest,
						candidateRevision: candidateDigest,
					});
					return await Promise.resolve(
						wire(
							'f53-canonical-promotion-v1',
							{
								...p,
								...raw.scope,
								operationRef: r.operationRef,
								requestDigest: hash(identity),
								promotionId: 'canonical-promotion',
								revisionDigest: candidateDigest,
								status: 'queued',
								keyId: publicId(gitopsKey.publicKey),
							},
							gitopsKey.privateKey,
						),
					);
				}
				if (u.pathname.endsWith('/promotion/status')) {
					statusCalls++;
					const r = raw.request;
					return await Promise.resolve(
						wire(
							'f05-canonical-promotion-status-v1',
							{
								...p,
								...raw.scope,
								requestDigest: hash(r),
								promotionId: r.promotionId,
								operationRef: r.operationRef,
								revisionDigest: candidateDigest,
								expectedActiveDigest: baselineDigest,
								environment: 'production',
								action: 'promote',
								status: applied ? 'applied' : 'queued',
								receiptDigest: applied ? '4'.repeat(64) : null,
								currentActiveDigest: applied ? candidateDigest : baselineDigest,
								pendingPromotionId: applied ? null : 'canonical-promotion',
								shadowEvidenceDigest: r.shadowEvidenceDigest,
								expiresAtMs: Date.now() + 60000,
								keyId: publicId(gitopsKey.publicKey),
							},
							gitopsKey.privateKey,
						),
					);
				}
				throw Error('Unexpected promotion protocol call ' + u.pathname);
			};
			const canonicalPromotion = new ConfiguredShadowCanonicalPromotion(
				{
					review: {
						base: 'https://review.example.test',
						tokenEnv: 'REVIEW_TOKEN',
						keys: [record(reviewKey.publicKey)],
					},
					gitops: {
						base: 'https://gitops.example.test/bridge',
						tokenEnv: 'GITOPS_TOKEN',
						keys: [record(gitopsKey.publicKey)],
					},
					evidencePrivateKeyEnv: 'EVIDENCE_KEY',
				},
				(name) => secrets.get(name),
				async (person, w) =>
					await Promise.resolve(
						person.tenantId === tenantId && person.actorId === 'owner' && w === 'workflow',
					),
				transport,
				new Set([publicId(keys.publicKey)]),
			);
			const integrated = new ShadowEvalService(db, coordinator, {
				...authority,
				authorize: async (person, w, a) =>
					person.tenantId === tenantId &&
					w === 'workflow' &&
					(person.actorId === 'owner' ||
						(person.actorId === 'worker' && (a === 'replay' || a === 'promote'))),
				readSnapshot: async (person, w, candidate) => {
					const snapshot = await authority.readSnapshot(person, w, candidate);
					if (!snapshot) throw Error('Missing fixture snapshot.');
					return { ...snapshot, baselineRevision: baselineDigest };
				},
				promote: async () => {
					throw Error('Legacy CAS must not run for canonical promotion.');
				},
				canonicalPromotion,
			});
			const canonicalRun = (
				await integrated.create(p, 'canonical-capture', {
					workflowId: 'workflow',
					candidateRevision: candidateDigest,
					passThresholdBps: 9500,
				})
			).result;
			for (let i = 0; i < 10; i++)
				expect(await integrated.processBatch(worker, canonicalRun.id, 100)).toEqual({
					processed: 100,
					unresolved: 0,
				});
			const evaluation = await integrated.finalize(worker, canonicalRun.id);
			const requested = await integrated.update(p, canonicalRun.id, 'canonical-decision', {
				version: 2,
				action: 'promote',
			});
			expect(requested.result).toMatchObject({
				status: 'promotion_requested',
				promotionDigest: null,
			});
			expect(
				(
					await integrated.update(p, canonicalRun.id, 'canonical-decision', {
						version: 2,
						action: 'promote',
					})
				).deduplicated,
			).toBe(true);
			const evidence: ShadowPromotionEvidence = {
				runId: canonicalRun.id,
				evidenceDigest: requested.result.evidenceDigest,
				snapshotDigest: canonicalRun.snapshotDigest,
				baselineRevision: baselineDigest,
				candidateRevision: candidateDigest,
				summaryDigest: hash(evaluation.summary),
			};
			const measuredEvidence = await integrated.readPromotionEvidence(p, 'workflow', evidence);
			expect(measuredEvidence).toMatchObject({
				sampleCount: 1000,
				externalWrites: 0,
				passRateBps: 9900,
				passThresholdBps: 9500,
				promotionEligible: true,
			});
			const signedEvidence = canonicalPromotion.signEvidence(
				p,
				{ workspaceId: tenantId, workflowId: 'workflow' },
				evidence,
				measuredEvidence,
			);
			expect(
				verify(
					null,
					Buffer.from(canonical(['nrj8n-f46-evidence-v1', signedEvidence.body])),
					evidenceKey.publicKey,
					Buffer.from(signedEvidence.signature, 'hex'),
				),
			).toBe(true);
			await expect(
				integrated.readPromotionEvidence(p, 'workflow', {
					...evidence,
					evidenceDigest: '0'.repeat(64),
				}),
			).rejects.toMatchObject({ code: 'SHADOW_PROMOTION_DENIED' });
			await expect(integrated.dispatchPromotion(worker)).rejects.toMatchObject({
				code: 'SHADOW_CANONICAL_PROMOTION_DENIED',
			});
			expect(queueCalls).toBe(0);
			await sleep(5200);
			forgeReview = false;
			expect(await integrated.dispatchPromotion(worker)).toMatchObject({
				id: canonicalRun.id,
				status: 'promotion_queued',
				promotionId: 'canonical-promotion',
			});
			expect((await integrated.getById(p, canonicalRun.id)).status).toBe('promotion_queued');
			expect(queueCalls).toBe(1);
			await sleep(5200);
			expect(await integrated.dispatchPromotion(worker)).toMatchObject({
				status: 'promotion_queued',
			});
			expect((await integrated.getById(p, canonicalRun.id)).promotionDigest).toBeNull();
			await sleep(5200);
			applied = true;
			expect(await integrated.dispatchPromotion(worker)).toMatchObject({
				status: 'promoted',
				promotionId: 'canonical-promotion',
			});
			expect(await integrated.getById(p, canonicalRun.id)).toMatchObject({
				status: 'promoted',
				promotion: {
					receipt: {
						status: 'applied',
						receiptDigest: '4'.repeat(64),
						currentActiveDigest: candidateDigest,
					},
				},
			});
			expect(queueCalls).toBe(1);
			expect(statusCalls).toBe(2);
			expect(
				(await db.query(`SELECT active_revision FROM ${fixture} WHERE workflow_id='workflow'`))
					.rows[0],
			).toMatchObject({ active_revision: 'draft' });
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	}, 180_000);
});
