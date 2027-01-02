import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { context, propagation, trace } from '@opentelemetry/api';
import { InMemorySpanExporter, SimpleSpanProcessor } from '@opentelemetry/sdk-trace-base';
import { NodeTracerProvider } from '@opentelemetry/sdk-trace-node';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	OtelAttributionService,
	traceSigningBytes,
	parseTraceparent,
	withNrj8nSpan,
	injectNrj8nTraceContext,
	extractNrj8nTraceContext,
	type TraceAuthority,
	type TraceExporter,
	type TraceBatchEvidence,
	type TraceSpanEvidence,
	type SignedTraceBatch,
	type TraceExportRequest,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';

describe('F64 durable measured trace graph and export evidence', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('verifies signed trace revisions, reports real partial continuity and exact metered costs, and deduplicates R07 exporter receipts', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			other = { tenantId, actorId: 'other' },
			collector = { tenantId, actorId: 'collector' };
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
		const keys = generateKeyPairSync('ed25519'),
			now = Date.now(),
			traceId = 'a'.repeat(32),
			ids = Array.from({ length: 5 }, (_, i) => (i + 1).toString(16).padStart(16, '0'));
		const span = (
			index: number,
			parent: number | null,
			service: TraceSpanEvidence['service'] = 'r03_worker',
		): TraceSpanEvidence => ({
			spanId: ids[index],
			parentSpanId: parent === null ? null : ids[parent],
			traceId,
			nodeId: 'node-' + index,
			service,
			startedAtMs: now - 100,
			endedAtMs: now,
			status: 'ok',
		});
		const batch: TraceBatchEvidence = {
			tenantId,
			workflowId: 'workflow',
			executionId: 'execution',
			departmentId: 'dept',
			traceId,
			rootSpanId: ids[0],
			upstreamParentId: null,
			revision: 1,
			expectedSpanIds: ids,
			spans: [span(0, null), span(1, 0), span(2, 1, 'r38_llm'), span(3, 4, 'downstream_api')],
			costs: [
				{
					source: 'r38-ai',
					eventId: 'same-event',
					eventDigest: 'a'.repeat(64),
					spanId: ids[2],
					kind: 'llm',
					costMicros: '1000000000000000',
				},
				{
					source: 'connector',
					eventId: 'same-event',
					eventDigest: 'b'.repeat(64),
					spanId: ids[3],
					kind: 'api',
					costMicros: '123',
				},
			],
		};
		const signTrace = (evidence: TraceBatchEvidence): SignedTraceBatch => ({
			evidence,
			keyId: 'fixture',
			signatureHex: sign(null, traceSigningBytes(evidence), keys.privateKey).toString('hex'),
		});
		const signed = new Map([
			[1, signTrace(batch)],
			[2, signTrace({ ...batch, revision: 2, spans: [...batch.spans, span(4, 0)] })],
		]);
		let costValid = true;
		const authority: TraceAuthority = {
			authorize: async (p, r, action) =>
				p.tenantId === tenantId &&
				r.workflowId === batch.workflowId &&
				(action === 'export' ? p.actorId === 'collector' : p.actorId !== 'collector'),
			resolveExecution: async (p, r) =>
				p.tenantId === tenantId
					? {
							tenantId,
							departmentId: 'dept',
							workflowId: r.workflowId,
							executionId: r.executionId,
							traceId: r.traceId,
						}
					: null,
			readTrace: async (_p, r) => signed.get(r.revision) ?? null,
			resolveSigner: async (p, id) =>
				p.tenantId === tenantId && id === 'fixture' ? keys.publicKey : null,
			resolveMeasuredCost: async (p, r, cost) =>
				costValid
					? {
							...cost,
							tenantId: p.tenantId,
							traceId: r.traceId,
							executionId: r.executionId,
							currency: 'USD',
							verified: true,
						}
					: null,
		};
		const receipts = new Map<
			string,
			TraceExportRequest & { receiptId: string; accepted: true; observedAtMs: number }
		>();
		let sends = 0;
		const exporter: TraceExporter = {
			lookup: async (_p, r) => receipts.get(r.eventKey) ?? null,
			send: async (_p, r, evidence) => {
				sends++;
				expect(evidence.batch.tenantId).toBe(tenantId);
				expect(evidence.metrics.totalCostMicros).toBe('1000000000000123');
				expect(JSON.stringify(evidence)).not.toContain('AlphanumericSecretPrompt');
				const receipt = {
					...r,
					receiptId: 'receipt-' + sends,
					accepted: true as const,
					observedAtMs: Date.now(),
				};
				receipts.set(r.eventKey, receipt);
				if (sends === 1) throw new Error('simulated accepted receipt lost');
				return receipt;
			},
		};
		const service = new OtelAttributionService(db, coordinator, authority, exporter);
		const request = {
			workflowId: batch.workflowId,
			executionId: batch.executionId,
			traceId,
			revision: 1,
		};
		await expect(
			service.create(owner, 'fake', { ...request, spans: batch.spans, totalCostUsd: 0 }),
		).rejects.toThrow();
		await expect(
			service.create({ ...owner, tenantId: randomUUID() }, 'cross', request),
		).rejects.toMatchObject({ code: 'TRACE_ACCESS_DENIED' });
		costValid = false;
		await expect(service.create(owner, 'missing-cost', request)).rejects.toMatchObject({
			code: 'TRACE_COST_EVIDENCE_UNAVAILABLE',
		});
		costValid = true;
		const created = await Promise.all(
			Array.from(
				{ length: 12 },
				async (_, i) => await service.create(i % 2 ? owner : other, 'batch-' + i, request),
			),
		);
		expect(created.filter((r) => !r.result.eventDeduplicated)).toHaveLength(1);
		const id = created[0].result.id;
		expect(new Set(created.map((r) => r.result.id)).size).toBe(1);
		expect(await service.getById(owner, id)).toMatchObject({
			status: 'pending',
			receipt: null,
			payload: {
				metrics: {
					continuityBasisPoints: 6000,
					expectedSpanCount: 5,
					observedSpanCount: 4,
					connectedSpanCount: 3,
					rootWallTimeMs: 100,
					totalObservedWorkMs: 400,
					totalCostMicros: '1000000000000123',
					missingSpanIds: [ids[4]],
					disconnectedSpanIds: [ids[3]],
				},
			},
		});
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, id)).toBeNull();
		const next = await service.create(owner, 'later', { ...request, revision: 2 });
		expect(next.result.continuityBasisPoints).toBe(10000);
		expect(await service.latest(owner, batch.executionId, traceId)).toMatchObject({
			id: next.result.id,
			payload: { metrics: { continuityBasisPoints: 10000 } },
		});
		signed.set(3, signTrace({ ...batch, revision: 3, spans: batch.spans }));
		await expect(service.create(owner, 'shrink', { ...request, revision: 3 })).rejects.toThrow(
			'Prior verified trace evidence cannot be removed or changed',
		);
		signed.set(
			1,
			signTrace({
				...batch,
				spans: [span(0, null), span(1, 0), span(2, 0, 'r38_llm'), span(3, 4, 'downstream_api')],
			}),
		);
		await expect(service.create(owner, 'rewrite', request)).rejects.toMatchObject({
			code: 'TRACE_REVISION_CONFLICT',
		});
		expect(await service.dispatch(collector)).toEqual({ status: 'buffered_retry' });
		expect(sends).toBe(1);
		const outboxTable = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${outboxTable} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND event_key=$2`,
			[tenantId, 'r07-trace:' + id],
		);
		expect(await service.dispatch(collector)).toMatchObject({
			result: { id, status: 'exported_r07', receiptId: 'receipt-1' },
		});
		expect(sends).toBe(1);
		const row = await service.getById(owner, id);
		if (!row) throw new Error('Missing trace');
		expect(
			(
				await service.update(owner, id, 'archive', {
					action: 'archive_exported',
					version: row.version,
				})
			).result.status,
		).toBe('archived');
		await expect(service.remove(owner, id)).rejects.toMatchObject({
			code: 'TRACE_HISTORY_IMMUTABLE',
		});
		const table = '"' + (prefix + 'nrj8n_otel_cost_attribution_f64').replace(/"/g, '""') + '"';
		await expect(
			db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND id=$2`, [tenantId, id]),
		).rejects.toThrow('Trace evidence is immutable');
	}, 90_000);
});

describe('F64 native OpenTelemetry span context', () => {
	it('emits real root/node/LLM/API spans with one trace and propagates W3C parent context without baggage', async () => {
		const exporter = new InMemorySpanExporter(),
			provider = new NodeTracerProvider({ spanProcessors: [new SimpleSpanProcessor(exporter)] });
		provider.register();
		const tracer = provider.getTracer('nrj8n-fixture');
		try {
			await withNrj8nSpan(
				{ kind: 'workflow', workflowId: 'workflow', executionId: 'execution' },
				async () => {
					const root = parseTraceparent(injectNrj8nTraceContext().traceparent);
					if (!root) throw new Error('Missing real workflow trace context');
					await withNrj8nSpan(
						{
							kind: 'node',
							workflowId: 'workflow',
							executionId: 'execution',
							nodeId: 'node',
							runIndex: 0,
						},
						async () => {
							const node = parseTraceparent(injectNrj8nTraceContext().traceparent);
							expect(node?.traceId).toBe(root.traceId);
							expect(node?.parentSpanId).not.toBe(root.parentSpanId);
							const outgoing = injectNrj8nTraceContext();
							expect(outgoing.baggage).toBeUndefined();
							const remote = extractNrj8nTraceContext({
								...outgoing,
								baggage: 'secret=AlphanumericSecretPrompt',
							});
							await context.with(
								remote,
								async () =>
									await withNrj8nSpan(
										{ kind: 'llm' },
										async () => {
											const downstream = parseTraceparent(injectNrj8nTraceContext().traceparent);
											expect(downstream?.traceId).toBe(root.traceId);
											await withNrj8nSpan(
												{ kind: 'api' },
												async () => {
													throw new Error('AlphanumericSecretPrompt');
												},
												tracer,
											).catch(() => undefined);
										},
										tracer,
									),
							);
						},
						tracer,
					);
				},
				tracer,
			);
			const spans = exporter.getFinishedSpans();
			expect(spans).toHaveLength(4);
			expect(new Set(spans.map((s) => s.spanContext().traceId)).size).toBe(1);
			const root = spans.find((s) => s.name === 'nrj8n.workflow'),
				node = spans.find((s) => s.name === 'nrj8n.node'),
				llm = spans.find((s) => s.name === 'nrj8n.llm'),
				api = spans.find((s) => s.name === 'nrj8n.api');
			expect(node?.parentSpanContext?.spanId).toBe(root?.spanContext().spanId);
			expect(llm?.parentSpanContext?.spanId).toBe(node?.spanContext().spanId);
			expect(api?.parentSpanContext?.spanId).toBe(llm?.spanContext().spanId);
			expect(
				JSON.stringify(
					spans.map((s) => ({ attributes: s.attributes, events: s.events, status: s.status })),
				),
			).not.toContain('AlphanumericSecretPrompt');
		} finally {
			await provider.shutdown();
			trace.disable();
			context.disable();
			propagation.disable();
		}
	});
});
