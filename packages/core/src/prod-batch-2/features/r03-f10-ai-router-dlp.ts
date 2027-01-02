import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	Nrj8nIdempotencyConflict,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	selectAiQuote,
	canReserveAiBudget,
	verifyGuardedDlp,
	classifyAiReceipt,
	scopedAiDigest,
	type AiRouteScope,
	type AiRouteQuote,
	type AiRouteLimits,
	type GuardedDlpReceipt,
	type ModelExecutionReceipt,
} from './r03-f10-routing-contract';

export const AI_ROUTER_DLP_EVENT_TYPE = 'com.kestrel.r03.r38_unified_ai_router_dlp_guardrails.v1';
export const AiModelTierSchema = z.enum(['fast-slm', 'balanced', 'reasoning', 'byok-local']);
export type AiModelTier = z.infer<typeof AiModelTierSchema>;
export const CreateAiRouteSchema = z
	.object({
		workflowId: z.string().regex(/^[a-zA-Z0-9_.:-]{1,128}$/),
		tier: AiModelTierSchema.default('balanced'),
		prompt: z.string().min(1).max(32_000),
		maxCostMicros: z.number().int().min(0).max(100_000_000).default(500_000),
		maxLatencyMs: z.number().int().min(50).max(60_000).default(5000),
		maxOutputTokens: z.number().int().min(1).max(100_000).default(2000),
		allowLocalFallback: z.boolean().default(false),
	})
	.strict();
export const UpdateAiRouteSchema = z
	.object({ version: z.number().int().min(1).max(2_147_483_646), action: z.literal('cancel') })
	.strict();
export type CreateAiRouteInput = z.infer<typeof CreateAiRouteSchema>;
export type UpdateAiRouteInput = z.infer<typeof UpdateAiRouteSchema>;
export type AiRouterDlpPrincipal = { tenantId: string; actorId: string };
type Action = 'route' | 'read' | 'dispatch' | 'read_output' | 'cancel';
export type AiRouteAuthorizer = (
	p: AiRouterDlpPrincipal,
	workflowId: string,
	action: Action,
) => Promise<boolean>;
export type AiQuoteProvider = (
	p: AiRouterDlpPrincipal,
	scope: AiRouteScope,
	limits: AiRouteLimits,
) => Promise<AiRouteQuote[]>;
export type AiBudgetProvider = (tenantId: string, utcDay: string) => Promise<number>;
/** Bind to the single canonical F56/R08 local DLP provider, not a second
 * permissive regex implementation. This provider may not send raw prompts
 * to an unapproved external scanner. */
export interface AiDlpProvider {
	prepare(
		p: AiRouterDlpPrincipal,
		scope: AiRouteScope,
		operationId: string,
		purpose: 'input' | 'output',
		text: string,
	): Promise<GuardedDlpReceipt>;
	readSanitized(p: AiRouterDlpPrincipal, receipt: GuardedDlpReceipt): Promise<Buffer>;
}
export interface AiGatewayRequest extends AiRouteScope {
	operationId: string;
	quote: AiRouteQuote;
	maxCostMicros: number;
	maxLatencyMs: number;
	maxOutputTokens: number;
}
/** Gateway must deduplicate operationId at the billing/execution boundary and
 * enforce hard spend/output/deadline limits, not merely estimate them. */
export interface R38Gateway {
	lookup(p: AiRouterDlpPrincipal, request: AiGatewayRequest): Promise<ModelExecutionReceipt | null>;
	apply(
		p: AiRouterDlpPrincipal,
		request: AiGatewayRequest,
		sanitizedPrompt: Buffer,
		signal: AbortSignal,
	): Promise<ModelExecutionReceipt>;
}
type Status =
	| 'queued'
	| 'blocked_dlp'
	| 'no_route'
	| 'blocked_budget'
	| 'completed'
	| 'blocked_output'
	| 'review_required'
	| 'expired'
	| 'cancelled';
type MetricReceipt = ReturnType<typeof classifyAiReceipt>;
export interface AiRouterDlpPayload {
	workflowId: string;
	requestedBy: string;
	limits: AiRouteLimits;
	inputGuard: GuardedDlpReceipt | null;
	outputGuard: GuardedDlpReceipt | null;
	quote: AiRouteQuote | null;
	budgetDay: string;
	reservedMicros: number;
	receipt: MetricReceipt | null;
	receiptDigest: string | null;
	reason: string;
}
interface RouteRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: Status;
	version: number;
	payload_json: AiRouterDlpPayload;
	audit_checksum: string;
	lease_id: string | null;
	lease_until: string | Date | null;
	dispatched_at: string | Date | null;
}
interface BudgetRow extends Record<string, unknown> {
	spent_micros: string | number;
	reserved_micros: string | number;
}
export class DlpGuardrailError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'DlpGuardrailError';
	}
}
const routes = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_ai_routing_traces_f10');
const budgets = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_ai_daily_budget_f10');
const checksum = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
async function find(db: SqlQueryExecutor, p: AiRouterDlpPrincipal, id: string, lock = false) {
	const result = await db.query<RouteRow>(
		`SELECT * FROM ${routes(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	const row = result.rows[0] ?? null;
	if (row) assertRouteIntegrity(row);
	return row;
}
function assertRouteIntegrity(row: RouteRow) {
	const expected =
		row.version === 1
			? checksum({
					id: row.id,
					tenantId: row.tenant_id,
					status: row.status,
					payload: row.payload_json,
				})
			: checksum({
					id: row.id,
					status: row.status,
					payload: row.payload_json,
					version: row.version,
				});
	if (expected !== row.audit_checksum)
		throw new DlpGuardrailError(
			409,
			'AI_ROUTE_INTEGRITY_FAILED',
			'AI route evidence inconsistent.',
		);
}
function metadata(row: RouteRow) {
	assertRouteIntegrity(row);
	const p = row.payload_json;
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		workflowId: p.workflowId,
		modelId: p.quote?.modelId ?? null,
		budgetDay: p.budgetDay,
		reservedMicros: p.reservedMicros,
		receipt: p.receipt ? { ...p.receipt } : null,
		reason: p.reason,
		inputDlpRunId: p.inputGuard?.runId ?? null,
		outputDlpRunId: p.outputGuard?.runId ?? null,
	};
}
async function audit(db: SqlQueryExecutor, p: AiRouterDlpPrincipal, id: string, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F10',
		entityId: id,
		action,
		latencyMs: 0,
	});
}
async function record(
	db: SqlQueryExecutor,
	p: AiRouterDlpPrincipal,
	row: RouteRow,
	action: string,
) {
	await audit(db, p, row.id, action);
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f10:' + row.id + ':' + row.version,
		topic: AI_ROUTER_DLP_EVENT_TYPE,
		payload: {
			routeId: row.id,
			workflowId: row.payload_json.workflowId,
			status: row.status,
			version: row.version,
			reason: row.payload_json.reason,
			reservedMicros: row.payload_json.reservedMicros,
			billedMicros: row.payload_json.receipt?.billedMicros ?? null,
		},
	});
}
async function lockBudget(db: SqlQueryExecutor, tenantId: string, day: string) {
	const res = await db.query<BudgetRow>(
		`SELECT spent_micros,reserved_micros FROM ${budgets(db)} WHERE tenant_id=$1 AND budget_day=$2::date FOR UPDATE`,
		[tenantId, day],
	);
	if (!res.rows[0]) throw new Error('AI reservation budget missing.');
	return { spent: Number(res.rows[0].spent_micros), reserved: Number(res.rows[0].reserved_micros) };
}
async function budgetUnderReview(db: SqlQueryExecutor, tenantId: string, day: string) {
	const result = await db.query(
		`SELECT id FROM ${routes(db)} WHERE tenant_id=$1 AND status='review_required' AND payload_json->>'budgetDay'=$2 AND payload_json->'receipt'->>'overBudget'='true' LIMIT 1`,
		[tenantId, day],
	);
	return result.rowCount > 0;
}
async function finishBudget(
	db: SqlQueryExecutor,
	tenantId: string,
	day: string,
	reservation: number,
	actual: number,
) {
	if (
		!Number.isSafeInteger(reservation) ||
		!Number.isSafeInteger(actual) ||
		reservation < 0 ||
		actual < 0 ||
		actual > reservation
	)
		throw new Error('Invalid AI budget settlement.');
	const res = await db.query(
		`UPDATE ${budgets(db)} SET reserved_micros=reserved_micros-$3,spent_micros=spent_micros+$4
	 WHERE tenant_id=$1 AND budget_day=$2::date AND reserved_micros >= $3 RETURNING tenant_id`,
		[tenantId, day, reservation, actual],
	);
	if (res.rowCount !== 1) throw new Error('AI budget reservation disappeared.');
}

/** Actual route orchestration without a synthetic model, caller-supplied DLP
 * mode or fake estimate. Prompt/output bodies stay within canonical F56.
 * Durable budget reservation occurs before a leased gateway dispatch. */
export class AiRouterDlpService {
	private readonly requestKey: Buffer;
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: AiRouteAuthorizer,
		private readonly dlp: AiDlpProvider,
		private readonly quotes: AiQuoteProvider,
		private readonly budget: AiBudgetProvider,
		private readonly gateway: R38Gateway,
		requestKey: Buffer,
	) {
		if (!Buffer.isBuffer(requestKey) || requestKey.length !== 32)
			throw new Error('R38 separate persistent request HMAC key required.');
		this.requestKey = Buffer.from(requestKey);
	}
	private async access(p: AiRouterDlpPrincipal, workflowId: string, action: Action) {
		if (!p.tenantId || !p.actorId || !(await this.authorize(p, workflowId, action)))
			throw new DlpGuardrailError(403, 'AI_ROUTE_DENIED', 'AI route access denied.');
	}
	async create(p: AiRouterDlpPrincipal, idempotencyKey: string, raw: unknown) {
		const input = CreateAiRouteSchema.parse(raw),
			{ workflowId, prompt, ...limits } = input,
			scope = { tenantId: p.tenantId, workflowId };
		await this.access(p, workflowId, 'route');
		const promptDigest = scopedAiDigest(this.requestKey, scope, p.actorId, 'input', prompt);
		const guardOperation = scopedAiDigest(
			this.requestKey,
			scope,
			p.actorId,
			'guard-input',
			JSON.stringify([idempotencyKey, promptDigest]),
		);
		const request = { workflowId, ...limits, promptDigest };
		const requestChecksum = checksum(request);
		const previous = await this.db.query<{
			request_checksum: string;
			result_text: string | null;
			completed_at: string | Date | null;
		}>(
			`SELECT request_checksum,result_json::text AS result_text,completed_at
			FROM ${qualifyNrj8nTable(this.db, 'nrj8n_idempotency_results')}
			WHERE tenant_id=$1 AND actor_id=$2 AND operation='f10.route' AND idempotency_key=$3`,
			[p.tenantId, p.actorId, idempotencyKey],
		);
		const persisted = previous.rows[0];
		if (persisted) {
			if (persisted.request_checksum !== requestChecksum) throw new Nrj8nIdempotencyConflict();
			if (!persisted.completed_at || typeof persisted.result_text !== 'string')
				throw new Error('Incomplete AI route request.');
			const result = JSON.parse(persisted.result_text) as ReturnType<typeof metadata>;
			const existing = await find(this.db, p, result.id);
			if (!existing || existing.payload_json.requestedBy !== p.actorId)
				throw new Error('AI route evidence missing.');
			return { result, deduplicated: true };
		}
		// Reserve the exact request before local DLP sees data or any quote is requested.
		// Concurrent equal requests share the canonical DLP operation ID.
		await this.coordinator.execute(
			{ ...p, operation: 'f10.preflight', idempotencyKey, request },
			async () => {
				await this.access(p, workflowId, 'route');
				return { accepted: true };
			},
		);
		const day = new Date().toISOString().slice(0, 10);
		let guard: GuardedDlpReceipt | null = null,
			quote: AiRouteQuote | null = null,
			cap: number | null = null,
			reason = 'dlp_unavailable';
		try {
			guard = verifyGuardedDlp(
				scope,
				guardOperation,
				'input',
				await this.dlp.prepare(p, scope, guardOperation, 'input', prompt),
				Date.now(),
			);
			reason = guard.status === 'ready' ? 'route_unavailable' : 'dlp_blocked';
		} catch {
			guard = null;
		}
		if (guard?.status === 'ready') {
			try {
				quote = selectAiQuote(scope, limits, await this.quotes(p, scope, limits), Date.now());
				if (quote) {
					cap = await this.budget(p.tenantId, day);
					if (!canReserveAiBudget(0, 0, 0, cap)) throw new Error('Invalid cap');
					reason = 'budget_required';
				}
			} catch {
				quote = null;
				cap = null;
				reason = 'route_or_budget_unavailable';
			}
		}
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f10.route',
				idempotencyKey,
				request,
			},
			async (db) => {
				await this.access(p, workflowId, 'route');
				const id = randomUUID();
				let status: Status = guard?.status === 'ready' ? 'no_route' : 'blocked_dlp',
					reservedMicros = 0;
				if (quote && cap !== null && guard?.status === 'ready') {
					if (quote.expiresAtMs <= Date.now() || guard.expiresAtMs <= Date.now()) {
						status = 'expired';
						reason = 'quote_or_dlp_expired';
					} else {
						await db.query(
							`INSERT INTO ${budgets(db)}(tenant_id,budget_day,spent_micros,reserved_micros,limit_micros)
					 VALUES($1,$2::date,0,0,$3) ON CONFLICT(tenant_id,budget_day) DO NOTHING`,
							[p.tenantId, day, cap],
						);
						const current = await lockBudget(db, p.tenantId, day);
						if (
							!(await budgetUnderReview(db, p.tenantId, day)) &&
							canReserveAiBudget(current.spent, current.reserved, quote.costCeilingMicros, cap)
						) {
							reservedMicros = quote.costCeilingMicros;
							await db.query(
								`UPDATE ${budgets(db)} SET reserved_micros=reserved_micros+$3,limit_micros=$4 WHERE tenant_id=$1 AND budget_day=$2::date`,
								[p.tenantId, day, reservedMicros, cap],
							);
							status = 'queued';
							reason = 'budget_reserved';
						} else {
							status = 'blocked_budget';
							reason = 'daily_budget_exhausted';
						}
					}
				}
				const payload: AiRouterDlpPayload = {
					workflowId,
					requestedBy: p.actorId,
					limits,
					inputGuard: guard,
					outputGuard: null,
					quote,
					budgetDay: day,
					reservedMicros,
					receipt: null,
					receiptDigest: null,
					reason,
				};
				const result = await db.query<RouteRow>(
					`INSERT INTO ${routes(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum)
			 VALUES($1,$2,$3,$4,$5::jsonb,$6) RETURNING *`,
					[
						id,
						p.tenantId,
						id,
						status,
						canonicalNrj8nJson(payload),
						checksum({ id, tenantId: p.tenantId, status, payload }),
					],
				);
				if (!result.rows[0]) throw new Error('AI route insert failed.');
				await record(db, p, result.rows[0], 'ai_route_' + status);
				return metadata(result.rows[0]);
			},
		);
	}
	async listOwn(p: AiRouterDlpPrincipal, limit = 25, offset = 0) {
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(offset) ||
			offset < 0 ||
			offset > 1000000
		)
			throw new DlpGuardrailError(400, 'INVALID_PAGE', 'Invalid AI route page.');
		const rows = await this.db.query<RouteRow>(
			`SELECT * FROM ${routes(this.db)} WHERE tenant_id=$1 AND payload_json->>'requestedBy'=$2
			ORDER BY updated_at DESC,id DESC LIMIT $3 OFFSET $4`,
			[p.tenantId, p.actorId, limit, offset],
		);
		const result: Array<ReturnType<typeof metadata>> = [];
		for (const row of rows.rows) {
			if (await this.authorize(p, row.payload_json.workflowId, 'read')) result.push(metadata(row));
		}
		return result;
	}

	async dispatchCandidates(p: AiRouterDlpPrincipal, limit = 10) {
		if (!Number.isSafeInteger(limit) || limit < 1 || limit > 50)
			throw new DlpGuardrailError(400, 'INVALID_PAGE', 'Invalid dispatcher page.');
		const rows = await this.db.query<RouteRow>(
			`SELECT * FROM ${routes(this.db)} WHERE tenant_id=$1 AND status='queued'
			AND (lease_until IS NULL OR lease_until<=clock_timestamp()) ORDER BY updated_at,id LIMIT $2`,
			[p.tenantId, limit],
		);
		const ids: string[] = [];
		for (const row of rows.rows) {
			assertRouteIntegrity(row);
			if (await this.authorize(p, row.payload_json.workflowId, 'dispatch')) ids.push(row.id);
		}
		return ids;
	}
	async getById(p: AiRouterDlpPrincipal, id: string) {
		const row = await find(this.db, p, id);
		if (!row || row.payload_json.requestedBy !== p.actorId) return null;
		await this.access(p, row.payload_json.workflowId, 'read');
		return metadata(row);
	}
	private async stopUnstarted(
		p: AiRouterDlpPrincipal,
		id: string,
		key: string,
		status: 'cancelled' | 'expired' | 'blocked_dlp',
		expectedVersion: number | null,
	) {
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f10.stop',
				idempotencyKey: key,
				request: { id, status, expectedVersion },
			},
			async (db) => {
				const row = await find(db, p, id, true);
				if (
					!row ||
					row.status !== 'queued' ||
					row.dispatched_at !== null ||
					(expectedVersion !== null && row.version !== expectedVersion)
				) {
					throw new DlpGuardrailError(
						409,
						'AI_ROUTE_NOT_CANCELLABLE',
						'Route changed or has an ambiguous provider dispatch.',
					);
				}
				if (status === 'cancelled') {
					if (row.payload_json.requestedBy !== p.actorId)
						throw new DlpGuardrailError(403, 'AI_ROUTE_DENIED', 'AI route access denied.');
					await this.access(p, row.payload_json.workflowId, 'cancel');
				} else await this.access(p, row.payload_json.workflowId, 'dispatch');
				await lockBudget(db, p.tenantId, row.payload_json.budgetDay);
				await finishBudget(
					db,
					p.tenantId,
					row.payload_json.budgetDay,
					row.payload_json.reservedMicros,
					0,
				);
				const payload = { ...row.payload_json, reservedMicros: 0, reason: status };
				const changed = await db.query<RouteRow>(
					`UPDATE ${routes(db)} SET status=$3,payload_json=$4::jsonb,audit_checksum=$5,version=version+1,
			 updated_at=clock_timestamp(),lease_id=NULL,lease_until=NULL WHERE tenant_id=$1 AND id=$2 RETURNING *`,
					[
						p.tenantId,
						id,
						status,
						canonicalNrj8nJson(payload),
						checksum({ id, status, payload, version: row.version + 1 }),
					],
				);
				if (!changed.rows[0]) throw new Error('AI route stop failed.');
				await record(db, p, changed.rows[0], 'ai_route_' + status);
				return metadata(changed.rows[0]);
			},
		);
	}
	async update(p: AiRouterDlpPrincipal, id: string, idempotencyKey: string, raw: unknown) {
		const input = UpdateAiRouteSchema.parse(raw),
			row = await find(this.db, p, id);
		if (!row || row.payload_json.requestedBy !== p.actorId) return null;
		await this.access(p, row.payload_json.workflowId, 'cancel');
		return await this.stopUnstarted(p, id, idempotencyKey, 'cancelled', input.version);
	}
	async remove(p: AiRouterDlpPrincipal, id: string, idempotencyKey: string, version: number) {
		return await this.update(p, id, idempotencyKey, { version, action: 'cancel' });
	}
	async dispatch(p: AiRouterDlpPrincipal, id: string) {
		const visible = await find(this.db, p, id);
		if (!visible || visible.status !== 'queued') return null;
		const workflowId = visible.payload_json.workflowId,
			scope = { tenantId: p.tenantId, workflowId };
		await this.access(p, workflowId, 'dispatch');
		const leaseId = randomUUID();
		const result = await this.db.query<RouteRow>(
			`UPDATE ${routes(this.db)} SET lease_id=$3,lease_until=clock_timestamp()+interval '120 seconds'
		 WHERE tenant_id=$1 AND id=$2 AND status='queued' AND (lease_until IS NULL OR lease_until<=clock_timestamp()) RETURNING *`,
			[p.tenantId, id, leaseId],
		);
		const row = result.rows[0];
		if (!row) return null;
		assertRouteIntegrity(row);
		const { quote, inputGuard, limits, budgetDay, requestedBy } = row.payload_json;
		const requester = { tenantId: p.tenantId, actorId: requestedBy };
		if (!quote || !inputGuard || inputGuard.status !== 'ready')
			throw new Error('Queued AI route lacks DLP or quote.');
		const request: AiGatewayRequest = {
			...scope,
			operationId: id,
			quote,
			maxCostMicros: quote.costCeilingMicros,
			maxLatencyMs: limits.maxLatencyMs,
			maxOutputTokens: quote.maxOutputTokens,
		};
		const requesterAllowed = async () => await this.authorize(requester, workflowId, 'route');
		if (!(await requesterAllowed()) && row.dispatched_at === null)
			return (await this.stopUnstarted(p, id, 'access-stop:' + id, 'blocked_dlp', row.version))
				.result;
		let receipt = row.dispatched_at === null ? null : await this.gateway.lookup(p, request);
		if (!receipt) {
			if (!(await requesterAllowed())) return { id, status: 'awaiting_provider_receipt' };
			if (this.inputExpired(quote, inputGuard, budgetDay)) {
				if (row.dispatched_at === null)
					return (await this.stopUnstarted(p, id, 'expire:' + id, 'expired', row.version)).result;
				return { id, status: 'awaiting_provider_receipt' };
			}
			let sanitized: Buffer | null = null;
			try {
				sanitized = await this.dlp.readSanitized(p, inputGuard);
				if (!Buffer.isBuffer(sanitized) || !sanitized.length || sanitized.length > 131072)
					throw new Error('Invalid sanitized prompt');
			} catch {
				if (Buffer.isBuffer(sanitized)) sanitized.fill(0);
				if (row.dispatched_at === null)
					return (await this.stopUnstarted(p, id, 'dlp-stop:' + id, 'blocked_dlp', row.version))
						.result;
				return { id, status: 'awaiting_provider_receipt' };
			}
			try {
				const cap = await this.budget(p.tenantId, budgetDay);
				await this.access(p, workflowId, 'dispatch');
				const marked = await this.coordinator.execute(
					{ ...p, operation: 'f10.mark', idempotencyKey: leaseId, request: { id, leaseId } },
					async (db) => {
						const current = await find(db, p, id, true);
						if (!current || current.status !== 'queued' || current.lease_id !== leaseId)
							throw new DlpGuardrailError(409, 'AI_LEASE_CHANGED', 'AI route lease changed.');
						const budget = await lockBudget(db, p.tenantId, budgetDay);
						if (
							!(await requesterAllowed()) ||
							!(await this.authorize(p, workflowId, 'dispatch')) ||
							quote.expiresAtMs <= Date.now() ||
							inputGuard.expiresAtMs <= Date.now() ||
							!canReserveAiBudget(budget.spent, budget.reserved, 0, cap) ||
							(await budgetUnderReview(db, p.tenantId, budgetDay))
						)
							return { allowed: false };
						const updated = await db.query(
							`UPDATE ${routes(db)} SET dispatched_at=COALESCE(dispatched_at,clock_timestamp())
					 WHERE tenant_id=$1 AND id=$2 AND status='queued' AND lease_id=$3 AND lease_until>clock_timestamp() RETURNING id`,
							[p.tenantId, id, leaseId],
						);
						if (updated.rowCount !== 1)
							throw new DlpGuardrailError(409, 'AI_LEASE_CHANGED', 'AI route lease expired.');
						await audit(db, p, id, 'ai_provider_dispatch_authorized');
						return { allowed: true };
					},
				);
				if (!marked.result.allowed) {
					if (row.dispatched_at === null)
						return (await this.stopUnstarted(p, id, 'budget-stop:' + id, 'expired', row.version))
							.result;
					return { id, status: 'awaiting_provider_receipt' };
				}
				if (!(await requesterAllowed()) || !(await this.authorize(p, workflowId, 'dispatch')))
					return { id, status: 'awaiting_provider_receipt' };
				receipt = await this.applyWithDeadline(p, request, sanitized, limits.maxLatencyMs);
			} finally {
				sanitized?.fill(0);
			}
		}
		if (!receipt) throw new Error('AI gateway receipt unavailable.');
		return await this.settleReceipt({
			p,
			id,
			leaseId,
			scope,
			quote,
			limits,
			budgetDay,
			requestedBy,
			requesterAllowed,
			receipt,
		});
	}
	private async applyWithDeadline(
		p: AiRouterDlpPrincipal,
		request: AiGatewayRequest,
		sanitized: Buffer,
		maxLatencyMs: number,
	) {
		const controller = new AbortController();
		let timer: ReturnType<typeof setTimeout> | undefined;
		try {
			const timeout = new Promise<never>((_resolve, reject) => {
				timer = setTimeout(() => {
					controller.abort();
					reject(new Error('Gateway deadline exceeded'));
				}, maxLatencyMs);
			});
			return await Promise.race([
				this.gateway.apply(p, request, sanitized, controller.signal),
				timeout,
			]);
		} finally {
			if (timer !== undefined) clearTimeout(timer);
		}
	}
	private async settleReceipt(input: {
		p: AiRouterDlpPrincipal;
		id: string;
		leaseId: string;
		scope: AiRouteScope;
		quote: AiRouteQuote;
		limits: AiRouteLimits;
		budgetDay: string;
		requestedBy: string;
		requesterAllowed: () => Promise<boolean>;
		receipt: ModelExecutionReceipt;
	}) {
		const {
			p,
			id,
			leaseId,
			scope,
			quote,
			limits,
			budgetDay,
			requestedBy,
			requesterAllowed,
			receipt,
		} = input;
		const metrics = classifyAiReceipt(scope, id, quote, limits, receipt);
		const outputDigest = scopedAiDigest(
			this.requestKey,
			scope,
			requestedBy,
			'output',
			receipt.outputText,
		);
		const receiptDigest = checksum({
			metrics,
			outputDigest,
			quoteId: quote.quoteId,
			operationId: id,
		});
		let outputGuard: GuardedDlpReceipt | null = null;
		if (
			!metrics.overBudget &&
			!metrics.overLatency &&
			!metrics.overTokens &&
			(await requesterAllowed())
		) {
			try {
				outputGuard = verifyGuardedDlp(
					scope,
					id,
					'output',
					await this.dlp.prepare(p, scope, id, 'output', receipt.outputText),
					Date.now(),
				);
			} catch {
				outputGuard = null;
			}
		}
		return (
			await this.coordinator.execute(
				{ ...p, operation: 'f10.settle', idempotencyKey: id, request: { id, receiptDigest } },
				async (db) => {
					const current = await find(db, p, id, true);
					if (!current || current.status !== 'queued' || current.lease_id !== leaseId)
						throw new DlpGuardrailError(409, 'AI_LEASE_CHANGED', 'AI settlement lease changed.');
					let status: Status = 'blocked_output',
						reservedMicros = current.payload_json.reservedMicros,
						reason = 'output_dlp_blocked';
					await lockBudget(db, p.tenantId, budgetDay);
					if (metrics.overBudget) {
						status = 'review_required';
						reason = 'provider_over_budget';
					} else {
						await finishBudget(db, p.tenantId, budgetDay, reservedMicros, metrics.billedMicros);
						reservedMicros = 0;
						if (metrics.overLatency || metrics.overTokens) {
							status = 'review_required';
							reason = 'provider_limit_exceeded';
						} else if (outputGuard?.status === 'ready' && (await requesterAllowed())) {
							status = 'completed';
							reason = 'output_guarded';
						}
					}
					const payload = {
						...current.payload_json,
						outputGuard,
						reservedMicros,
						receipt: metrics,
						receiptDigest,
						reason,
					};
					const changed = await db.query<RouteRow>(
						`UPDATE ${routes(db)} SET status=$3,payload_json=$4::jsonb,audit_checksum=$5,version=version+1,
			 updated_at=clock_timestamp(),lease_id=NULL,lease_until=NULL WHERE tenant_id=$1 AND id=$2 AND lease_id=$6 AND lease_until>clock_timestamp() RETURNING *`,
						[
							p.tenantId,
							id,
							status,
							canonicalNrj8nJson(payload),
							checksum({ id, status, payload, version: current.version + 1 }),
							leaseId,
						],
					);
					if (!changed.rows[0])
						throw new DlpGuardrailError(409, 'AI_LEASE_CHANGED', 'AI settlement lease expired.');
					await record(db, p, changed.rows[0], 'ai_route_' + status);
					return metadata(changed.rows[0]);
				},
			)
		).result;
	}
	private inputExpired(quote: AiRouteQuote, inputGuard: GuardedDlpReceipt, budgetDay: string) {
		const now = Date.now();
		return (
			quote.expiresAtMs <= now ||
			inputGuard.expiresAtMs <= now ||
			new Date(now).toISOString().slice(0, 10) !== budgetDay
		);
	}
	/** Internal safe output retrieval through F56, never raw provider output. */
	async readOutput(p: AiRouterDlpPrincipal, id: string) {
		const row = await find(this.db, p, id);
		if (
			!row ||
			row.payload_json.requestedBy !== p.actorId ||
			row.status !== 'completed' ||
			row.payload_json.outputGuard?.status !== 'ready'
		)
			throw new DlpGuardrailError(404, 'AI_OUTPUT_UNAVAILABLE', 'Guarded AI output unavailable.');
		await this.access(p, row.payload_json.workflowId, 'read_output');
		const guard = row.payload_json.outputGuard;
		verifyGuardedDlp(
			{ tenantId: p.tenantId, workflowId: row.payload_json.workflowId },
			id,
			'output',
			guard,
			Date.now(),
		);
		const safe = await this.dlp.readSanitized(p, guard);
		try {
			if (!Buffer.isBuffer(safe) || !safe.length || safe.length > 131072)
				throw new Error('Invalid guarded output.');
			await this.access(p, row.payload_json.workflowId, 'read_output');
			const current = await find(this.db, p, id);
			if (
				!current ||
				current.version !== row.version ||
				current.status !== 'completed' ||
				current.payload_json.requestedBy !== p.actorId ||
				guard.expiresAtMs <= Date.now()
			)
				throw new DlpGuardrailError(404, 'AI_OUTPUT_UNAVAILABLE', 'Guarded AI output unavailable.');
			return safe;
		} catch (error) {
			if (Buffer.isBuffer(safe)) safe.fill(0);
			throw error;
		}
	}
}
export { selectAiQuote, canReserveAiBudget, verifyGuardedDlp, classifyAiReceipt, scopedAiDigest };
export type { AiRouteQuote, AiRouteLimits, GuardedDlpReceipt, ModelExecutionReceipt };
