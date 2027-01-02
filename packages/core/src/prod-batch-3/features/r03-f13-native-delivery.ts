import { z } from 'zod';

import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	type Nrj8nOutboxEvent,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch3FeatureRepository } from '../db/batch3-postgres-repository';
import {
	CloudEventsBridgeError,
	R03_F13_EVENT_TYPE,
	R03_F13_FEATURE_ID,
	assertBridgeRuleIntegrity,
	canonicalBridgeEvent,
	matchesBridgeFilter,
	type BridgePrincipal,
	type CloudEventsBridgePayload,
	InboundBridgeEventSchema,
} from './r03-f13-cloudevents-bridge';

const TOPIC = 'nrj8n.cloudevents.bridge.dispatch';
const Ref = z.string().min(1).max(255);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Payload = z.strictObject({
	ruleId: z.string().uuid(),
	actorId: Ref,
	eventDigest: Digest,
	targetWorkflowId: Ref,
	maxRetries: z.number().int().min(0).max(20),
	deadLetterEnabled: z.boolean(),
	event: InboundBridgeEventSchema,
});
type Event = z.infer<typeof InboundBridgeEventSchema>;
export type BridgeHandoffRequest = {
	tenantId: string;
	ruleId: string;
	workflowId: string;
	actorId: string;
	operationId: string;
	eventDigest: string;
	event: Event;
};
export type BridgeHandoffReceipt = {
	tenantId: string;
	workflowId: string;
	operationId: string;
	executionId: string;
};
export interface BridgeDispatchAuthority {
	workerAllowed(worker: BridgePrincipal, workflowId: string): Promise<boolean>;
	actorAllowed(actor: BridgePrincipal, workflowId: string): Promise<boolean>;
	lookup(
		worker: BridgePrincipal,
		request: BridgeHandoffRequest,
	): Promise<BridgeHandoffReceipt | null>;
	/** Must use a durable native execution deduplication key derived from operationId. */
	submit(worker: BridgePrincipal, request: BridgeHandoffRequest): Promise<BridgeHandoffReceipt>;
}
type Terminal = 'accepted' | 'dead_letter' | 'exhausted' | 'cancelled';
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f13_dispatch_receipts');
const repo = (db: SqlQueryExecutor) =>
	new PostgresBatch3FeatureRepository<CloudEventsBridgePayload>(db, 'nrj8n_cloudevents_bridge_f13');
const fail = (code: string, message: string, status = 409) =>
	new CloudEventsBridgeError(status, code, message);
function checkedReceipt(request: BridgeHandoffRequest, receipt: BridgeHandoffReceipt) {
	if (
		receipt.tenantId !== request.tenantId ||
		receipt.workflowId !== request.workflowId ||
		receipt.operationId !== request.operationId ||
		!Ref.safeParse(receipt.executionId).success
	)
		throw fail('BRIDGE_HANDOFF_SCOPE', 'Native execution receipt scope mismatch.');
	return receipt;
}
async function lease(db: SqlQueryExecutor, worker: BridgePrincipal, event: Nrj8nOutboxEvent) {
	const active = await db.query(
		`SELECT id FROM ${qualifyNrj8nTable(db, 'nrj8n_mutation_outbox')}
		WHERE id=$1 AND tenant_id=$2 AND lease_id=$3 AND topic=$4 AND event_key=$5
		AND delivered_at IS NULL AND lease_until>clock_timestamp() FOR UPDATE`,
		[event.id, worker.tenantId, event.leaseId, TOPIC, event.eventKey],
	);
	if (active.rowCount !== 1) throw fail('BRIDGE_LEASE_LOST', 'Bridge dispatch lease expired.');
}
export async function listBridgeDispatchReceipts(
	db: SqlQueryExecutor,
	tenant: string,
	ruleId: string,
	limit = 25,
	offset = 0,
) {
	if (
		!Number.isSafeInteger(limit) ||
		limit < 1 ||
		limit > 100 ||
		!Number.isSafeInteger(offset) ||
		offset < 0 ||
		offset > 1000000
	)
		throw fail('INVALID_PAGE', 'Invalid bridge receipt page.', 400);
	const result = await db.query<{
		operation_id: string;
		event_digest: string;
		status: Terminal;
		execution_id: string | null;
		attempts: number;
		reason: string;
		created_at: Date | string;
	}>(
		`SELECT operation_id,event_digest,status,execution_id,attempts,reason,created_at FROM ${table(db)}
		WHERE tenant_id=$1 AND rule_id=$2 ORDER BY created_at DESC,operation_id DESC LIMIT $3 OFFSET $4`,
		[tenant, ruleId, limit, offset],
	);
	return result.rows.map((r) => ({
		operationId: r.operation_id,
		eventDigest: r.event_digest,
		status: r.status,
		executionId: r.execution_id,
		attempts: r.attempts,
		reason: r.reason,
		createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
	}));
}
async function finish(
	coordinator: Nrj8nMutationCoordinator,
	worker: BridgePrincipal,
	event: Nrj8nOutboxEvent,
	payload: z.infer<typeof Payload>,
	request: BridgeHandoffRequest,
	status: Terminal,
	receipt: BridgeHandoffReceipt | null,
	reason: string,
	authority: BridgeDispatchAuthority,
) {
	const executionId = receipt?.executionId ?? null;
	return (
		await coordinator.execute(
			{
				...worker,
				operation: 'nrj8n.bridge.finish',
				idempotencyKey: event.id,
				request: {
					eventKey: event.eventKey,
					operationId: request.operationId,
					status,
					executionId,
					reason,
				},
			},
			async (db) => {
				await lease(db, worker, event);
				if (!(await authority.workerAllowed(worker, request.workflowId)))
					throw fail('WORKFLOW_TARGET_FORBIDDEN', 'Bridge worker denied.', 403);
				const ruleTable = qualifyNrj8nTable(db, 'nrj8n_cloudevents_bridge_f13');
				await db.query(`SELECT id FROM ${ruleTable} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, [
					worker.tenantId,
					payload.ruleId,
				]);
				const row = await repo(db).findById(worker.tenantId, payload.ruleId);
				if (row) assertBridgeRuleIntegrity(row);
				if (row && row.payload.targetWorkflowId !== request.workflowId)
					throw fail('BRIDGE_RULE_CHANGED', 'Bridge target changed.');
				const inserted = await db.query(
					`INSERT INTO ${table(db)}(tenant_id,outbox_id,rule_id,operation_id,event_digest,status,execution_id,attempts,reason)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING RETURNING outbox_id`,
					[
						worker.tenantId,
						event.id,
						payload.ruleId,
						request.operationId,
						request.eventDigest,
						status,
						executionId,
						event.attempts,
						reason,
					],
				);
				if (inserted.rowCount !== 1)
					throw fail('BRIDGE_RECEIPT_CONFLICT', 'Bridge delivery receipt already exists.');
				if (row && status === 'accepted') {
					const next = {
						...row.payload,
						dispatchedCount: row.payload.dispatchedCount + 1,
						degradedFallbackUsed: false,
						cloudEvent: buildCloudEventEnvelope({
							type: R03_F13_EVENT_TYPE,
							source: '/nrj8n/bridge/dispatch',
							tenantId: worker.tenantId,
							subject: row.id,
							data: {
								ruleId: row.id,
								workflowId: request.workflowId,
								executionId,
								operationId: request.operationId,
								dispatchOutcome: 'native-handoff-recorded',
							},
						}),
					};
					await repo(db).updateWithOptimisticLock({
						tenantId: worker.tenantId,
						id: row.id,
						expectedVersion: row.version,
						status: row.status,
						payload: next,
						auditChecksum: sha256Canonical({
							tenantId: worker.tenantId,
							id: row.id,
							expectedVersion: row.version,
							status: row.status,
							payload: next,
						}),
					});
				}
				await new PostgresUsageLedgerRepository(db).append({
					...worker,
					featureId: R03_F13_FEATURE_ID,
					entityId: payload.ruleId,
					action: 'bridge_' + status,
					latencyMs: 0,
				});
				if (!(await new PostgresNrj8nOutbox(db).complete(worker.tenantId, event.id, event.leaseId)))
					throw fail('BRIDGE_LEASE_LOST', 'Bridge dispatch lease expired.');
				return {
					ruleId: payload.ruleId,
					operationId: request.operationId,
					status,
					executionId,
					reason,
				};
			},
		)
	).result;
}
/** Native execution handoff, not a claim that the workflow has finished successfully.
 * Unknown receipt state never becomes success or DLQ; stable native dedup permits
 * retries only after a confirmed absent execution. */
export async function dispatchBridgeEvent(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	worker: BridgePrincipal,
	authority: BridgeDispatchAuthority,
) {
	const box = new PostgresNrj8nOutbox(db),
		[event] = await box.claim(worker.tenantId, 1, 120, TOPIC);
	if (!event) return null;
	const retry = async () => {
		await box.retry(
			worker.tenantId,
			event.id,
			event.leaseId,
			Math.min(300, 5 * Math.max(1, event.attempts)),
		);
		return { status: 'held_retry' };
	};
	try {
		const payload = Payload.parse(event.payload),
			verified = canonicalBridgeEvent(payload.event),
			actor = { tenantId: worker.tenantId, actorId: payload.actorId };
		if (
			event.tenantId !== worker.tenantId ||
			verified.event.tenantid !== worker.tenantId ||
			verified.eventDigest !== payload.eventDigest ||
			event.eventKey !==
				'bridge:' +
					sha256Canonical({
						ruleId: payload.ruleId,
						source: verified.event.source,
						id: verified.event.id,
					})
		)
			throw fail('BRIDGE_EVENT_SCOPE', 'Bridge event evidence inconsistent.');
		const request = {
			tenantId: worker.tenantId,
			ruleId: payload.ruleId,
			workflowId: payload.targetWorkflowId,
			actorId: payload.actorId,
			operationId: sha256Canonical({
				tenantId: worker.tenantId,
				eventKey: event.eventKey,
				workflowId: payload.targetWorkflowId,
			}),
			eventDigest: verified.eventDigest,
			event: verified.event,
		};
		if (!(await authority.workerAllowed(worker, request.workflowId))) return await retry();
		let receipt = await authority.lookup(worker, request);
		if (receipt)
			return await finish(
				coordinator,
				worker,
				event,
				payload,
				request,
				'accepted',
				checkedReceipt(request, receipt),
				'native-existing-handoff',
				authority,
			);
		const row = await repo(db).findById(worker.tenantId, payload.ruleId);
		if (row) assertBridgeRuleIntegrity(row);
		if (
			!row ||
			!['active', 'draining'].includes(row.status) ||
			row.payload.targetWorkflowId !== request.workflowId ||
			verified.event.type !== row.payload.sourceEventType ||
			!matchesBridgeFilter(verified.event.data, row.payload.filterExpression) ||
			!(await authority.actorAllowed(actor, request.workflowId))
		)
			return await finish(
				coordinator,
				worker,
				event,
				payload,
				request,
				'cancelled',
				null,
				'current-rule-or-actor-denied',
				authority,
			);
		if (event.attempts > payload.maxRetries + 1)
			return await finish(
				coordinator,
				worker,
				event,
				payload,
				request,
				payload.deadLetterEnabled ? 'dead_letter' : 'exhausted',
				null,
				'retry-budget-exhausted',
				authority,
			);
		await lease(db, worker, event);
		try {
			receipt = checkedReceipt(request, await authority.submit(worker, request));
		} catch {
			receipt = await authority.lookup(worker, request);
			if (!receipt) {
				if (event.attempts >= payload.maxRetries + 1)
					return await finish(
						coordinator,
						worker,
						event,
						payload,
						request,
						payload.deadLetterEnabled ? 'dead_letter' : 'exhausted',
						null,
						'confirmed-absent-after-retries',
						authority,
					);
				return await retry();
			}
		}
		return await finish(
			coordinator,
			worker,
			event,
			payload,
			request,
			'accepted',
			checkedReceipt(request, receipt),
			'native-handoff-recorded',
			authority,
		);
	} catch {
		return await retry();
	}
}
