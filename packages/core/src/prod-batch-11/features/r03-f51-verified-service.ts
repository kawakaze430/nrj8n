import { createHmac } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
	type FeatureStateRow,
} from '../../prod-batch-1/db/postgres-repository';
import { PostgresBatch11FeatureRepository } from '../db/batch11-postgres-repository';
import {
	AgentHandoffError,
	createAgentHandoffTransaction,
	handoffService,
	type AgentHandoffPayload,
	type HandoffKeys,
} from './r03-f51-agent-handoff';
import {
	ConfiguredAgentHandoffRuntime,
	ProviderSuspendSchema,
	VerifiedHandoffDecisionSchema,
} from './r03-f51-configured-runtime';
import {
	handoffRuntimeDigest,
	type HandoffPrincipal,
	type HandoffRuntimeReceipt,
	type HandoffRuntimeAction,
} from './r03-f51-runtime-protocol';
const fail = (code: string, message: string, status = 409) =>
	new AgentHandoffError(status, code, message);
const Id = z.string().uuid();
type Row = FeatureStateRow<AgentHandoffPayload>;
type StoredReceipt = { receipt_json: HandoffRuntimeReceipt; signature: string };
const receipts = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f51_provider_receipts');
const table = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_agent_checkpoint_handoffs_f51');
function repo(db: SqlQueryExecutor) {
	return new PostgresBatch11FeatureRepository<AgentHandoffPayload>(
		db,
		'nrj8n_agent_checkpoint_handoffs_f51',
	);
}
async function load(db: SqlQueryExecutor, p: HandoffPrincipal, id: string, lock = false) {
	Id.parse(id);
	if (lock) {
		const r = await db.query(
			`SELECT id FROM ${table(db)} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
			[p.tenantId, id],
		);
		if (r.rowCount !== 1) throw fail('HANDOFF_NOT_FOUND', 'Handoff unavailable.', 404);
	}
	const row = await repo(db).findById(p.tenantId, id);
	if (!row) throw fail('HANDOFF_NOT_FOUND', 'Handoff unavailable.', 404);
	return row;
}
export class VerifiedAgentHandoffService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: ConfiguredAgentHandoffRuntime,
		private readonly keys: HandoffKeys,
	) {}
	async register(raw: z.input<typeof ProviderSuspendSchema>, token: string) {
		const intent = await this.authority.register(raw, token, this.keys.clock?.() ?? Date.now());
		const created = await createAgentHandoffTransaction(
			this.coordinator,
			intent.principal,
			intent.idempotencyKey,
			intent.input,
			this.keys,
			intent.evidence,
		);
		const row = await load(this.db, intent.principal, created.result.handoffId);
		if (!(await this.authority.authorize(intent.principal, row, 'register')))
			throw fail('HANDOFF_RUNTIME_DENIED', 'Verified canonical checkpoint required.', 403);
		return {
			handoffId: row.id,
			version: row.version,
			status: row.payload.status,
			expiresAtMs: row.payload.callbackExpiresAtMs,
			vmStoppedAtMs: row.payload.providerEvidence?.proof.body.vmStoppedAtMs,
			deduplicated: created.deduplicated,
		};
	}
	async decide(
		p: HandoffPrincipal,
		id: string,
		key: string,
		raw: z.input<typeof VerifiedHandoffDecisionSchema>,
	) {
		const input = VerifiedHandoffDecisionSchema.parse(raw),
			row = await load(this.db, p, id);
		// A cached idempotency result must not bypass reauthorization.
		if (!(await this.authority.authorize(p, row, 'approve')))
			throw fail('HANDOFF_PROVIDER_APPROVER_DENIED', 'Assigned human approver required.', 403);
		const requestDigest = createHmac('sha256', this.keys.signingSecret)
			.update(canonicalNrj8nJson([id, input]))
			.digest('hex');
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f51.verified-decision',
				idempotencyKey: key,
				request: { id, requestDigest },
			},
			async (db) => {
				const current = await load(db, p, id, true);
				if (!(await this.authority.authorize(p, current, 'approve')))
					throw fail(
						'HANDOFF_PROVIDER_APPROVER_DENIED',
						'Current assigned human approver required.',
						403,
					);
				const decision = await handoffService(db, this.keys).decideVerified(p, current, input),
					record = decision.record;
				if (!record) throw fail('HANDOFF_NOT_FOUND', 'Handoff unavailable.', 404);
				if (record.payload.status === 'resume_requested' || record.payload.status === 'cancelled')
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: 'handoff-decision:' + record.id,
						topic:
							record.payload.status === 'resume_requested'
								? 'nrj8n.agent-handoff.resume'
								: 'nrj8n.agent-handoff.cancel',
						payload: { handoffId: record.id, sourceSystem: record.payload.sourceSystem },
					});
				return {
					handoffId: record.id,
					version: record.version,
					status: record.payload.status,
					approvals: record.payload.approvalActorIds.length,
				};
			},
		);
	}
	private async readRow(p: HandoffPrincipal, row: Row) {
		if (!(await this.authority.authorize(p, row, 'read')))
			throw fail('HANDOFF_NOT_FOUND', 'Handoff unavailable.', 404);
		const stored = (
			await this.db.query<StoredReceipt>(
				`SELECT receipt_json,signature FROM ${receipts(this.db)} WHERE tenant_id=$1 AND handoff_id=$2`,
				[p.tenantId, row.id],
			)
		).rows[0];
		const receipt = stored
			? await this.authority.verifyStoredReceipt(p, row, stored.receipt_json, stored.signature)
			: null;
		const ownApproval = row.payload.approvalActorIds.includes(p.actorId);
		const awaiting =
			row.payload.status === 'suspended' &&
			(this.keys.clock?.() ?? Date.now()) < row.payload.callbackExpiresAtMs;
		const canCancel = awaiting && (await this.authority.authorize(p, row, 'approve'));
		return {
			handoffId: row.id,
			version: row.version,
			status: row.payload.status,
			sourceSystem: row.payload.sourceSystem,
			agentSessionId: row.payload.agentSessionId,
			requiredApprovals: row.payload.requiredApprovals,
			approvals: row.payload.approvalActorIds.length,
			ownApproval,
			canApprove: canCancel && !ownApproval,
			canCancel,
			callbackExpiresAtMs: row.payload.callbackExpiresAtMs,
			vmStoppedAtMs: row.payload.providerEvidence?.proof.body.vmStoppedAtMs,
			receiptStatus: receipt?.outcome ?? null,
			resumedAt: row.payload.resumedAt,
			idleVmMinutesBurned: receipt?.idleVmMinutesBurned ?? null,
			zeroIdleTargetMet: receipt ? receipt.idleVmMinutesBurned === 0 : null,
		};
	}
	async read(p: HandoffPrincipal, id: string) {
		return await this.readRow(p, await load(this.db, p, id));
	}
	async list(p: HandoffPrincipal, after?: string) {
		if (after !== undefined) Id.parse(after);
		const bindings = await this.authority.visibleBindings(p);
		if (bindings.length === 0) return { entries: [], nextCursor: null };
		const ids = (
			await this.db.query<{ id: string }>(
				`SELECT id FROM ${table(this.db)} WHERE tenant_id=$1 AND id>$2 AND payload ? 'providerEvidence' AND EXISTS(SELECT 1 FROM jsonb_array_elements($3::jsonb) b WHERE b->>'sourceSystem'=payload->>'sourceSystem' AND b->>'agentSessionId'=payload->>'agentSessionId' AND b->>'revision'=payload#>>'{providerEvidence,proof,body,revision}') ORDER BY id LIMIT 51`,
				[p.tenantId, after ?? '', canonicalNrj8nJson(bindings)],
			)
		).rows;
		const page = ids.slice(0, 50),
			entries = [];
		for (const { id } of page) {
			const row = await repo(this.db).findById(p.tenantId, id);
			if (!row) continue;
			let permitted: boolean;
			try {
				permitted = await this.authority.authorize(p, row, 'read');
			} catch (error) {
				if (error instanceof AgentHandoffError && error.code === 'HANDOFF_RUNTIME_DENIED') continue;
				throw error;
			}
			if (permitted) entries.push(await this.readRow(p, row));
		}
		return { entries, nextCursor: ids.length > 50 ? (page.at(-1)?.id ?? null) : null };
	}
	/** Only verified provider checkpoint intents are delivered. Exact signed
	 * lookup first; uncertain response never authorizes a second restore. */
	async dispatch(p: HandoffPrincipal, action: HandoffRuntimeAction) {
		if (!(await this.authority.authorizeWorker(p)))
			throw fail('HANDOFF_RUNTIME_DENIED', 'Project runtime worker not authorized.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 120, 'nrj8n.agent-handoff.' + action);
		if (!claim) return null;
		try {
			const payload = z
					.object({ handoffId: Id, sourceSystem: z.enum(['r38_open_jarvis', 'r40_plane_agent']) })
					.strict()
					.parse(claim.payload),
				row = await load(this.db, p, payload.handoffId);
			if (!row.payload.providerEvidence) {
				// Legacy logical handoff has no proof the VM ever stopped; leave
				// visible as unverified and postpone, never make a provider call.
				await box.retry(p.tenantId, claim.id, claim.leaseId, 3600);
				return { handoffId: row.id, status: 'blocked_unverified' as const };
			}
			if (row.payload.sourceSystem !== payload.sourceSystem)
				throw fail('HANDOFF_RECEIPT_CONFLICT', 'Provider source changed.');
			const scope = await this.authority.scope(p, row, action),
				proof = row.payload.providerEvidence.proof.body;
			const plaintext = handoffService(this.db, this.keys).decryptCheckpoint(row);
			if (
				plaintext !==
				canonicalNrj8nJson({
					checkpointRef: proof.checkpointRef,
					checkpointArtifactSha256: proof.checkpointArtifactSha256,
					revision: proof.revision,
				})
			)
				throw fail('CHECKPOINT_DIGEST_MISMATCH', 'Signed checkpoint manifest changed.');
			const lookup = await this.authority.lookup(p, row, scope);
			if (lookup.state === 'unknown')
				throw fail(
					'HANDOFF_OUTCOME_UNKNOWN',
					'Runtime restore outcome unknown; recover receipt before another effect.',
					503,
				);
			const signed =
				lookup.state === 'found' ? lookup : await this.authority.execute(p, row, scope);
			const receipt = signed.receipt;
			return (
				await this.coordinator.execute(
					{
						...p,
						operation: 'f51.provider-settle',
						idempotencyKey: scope.operationId,
						request: { id: row.id, receiptDigest: handoffRuntimeDigest(receipt) },
					},
					async (db) => {
						const current = await load(db, p, row.id, true);
						if (
							handoffRuntimeDigest(await this.authority.scope(p, current, action)) !==
							handoffRuntimeDigest(scope)
						)
							throw fail('HANDOFF_RECEIPT_CONFLICT', 'Provider operation scope changed.');
						const inserted = await db.query(
							`INSERT INTO ${receipts(db)}(tenant_id,handoff_id,operation_id,receipt_json,signature) VALUES($1,$2,$3,$4::jsonb,$5) ON CONFLICT DO NOTHING RETURNING handoff_id`,
							[
								p.tenantId,
								row.id,
								scope.operationId,
								canonicalNrj8nJson(receipt),
								signed.signature,
							],
						);
						if (inserted.rowCount !== 1) {
							const prior = (
								await db.query<StoredReceipt>(
									`SELECT receipt_json,signature FROM ${receipts(db)} WHERE tenant_id=$1 AND handoff_id=$2`,
									[p.tenantId, row.id],
								)
							).rows[0];
							if (
								!prior ||
								handoffRuntimeDigest(prior.receipt_json) !== handoffRuntimeDigest(receipt) ||
								prior.signature !== signed.signature
							)
								throw fail('HANDOFF_RECEIPT_CONFLICT', 'Provider receipt changed.');
						}
						if (action === 'resume')
							await handoffService(db, this.keys).settleResume(p, current, receipt);
						else
							await new PostgresUsageLedgerRepository(db).append({
								tenantId: p.tenantId,
								actorId: p.actorId,
								featureId: 'R03-F51',
								entityId: row.id,
								action: 'provider_cancelled',
								latencyMs: 0,
							});
						if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
							throw fail('HANDOFF_LEASE_LOST', 'Provider receipt lease changed.');
						return {
							handoffId: row.id,
							status: receipt.outcome,
							idleVmMinutesBurned: receipt.idleVmMinutesBurned,
							zeroIdleTargetMet: receipt.idleVmMinutesBurned === 0,
						};
					},
				)
			).result;
		} catch (error) {
			await box.retry(
				p.tenantId,
				claim.id,
				claim.leaseId,
				Math.min(300, 2 ** Math.min(claim.attempts, 8)),
			);
			throw error;
		}
	}
}
