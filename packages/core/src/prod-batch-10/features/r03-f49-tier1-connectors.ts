import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
import {
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
	type MutationResult,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { buildCloudEventEnvelope } from '../../prod-batch-1/shared/resilience-and-crypto';
import {
	PROPOSED_TIER1_MATRIX,
	ConnectorProtocolError,
	connectorDigest,
	validateConnectorContract,
	verifyConnectorObservation,
	summarizeConnector,
	aggregateNightly,
	reconcileRateWindow,
	type ConnectorContract,
	type ConnectorObservation,
	type Tier1Id,
} from './r03-f49-connector-protocol';

export const TIER1_CONNECTOR_EVENT_TYPE =
	'com.kestrel.r03.tier1_certified_connector_matrix_health_telemetry.v1';
/** Provisional matrix is not proof of actual certification. */
export const TIER1_CERTIFIED_CONNECTORS = PROPOSED_TIER1_MATRIX.map((row) => row.id);
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Time = z.number().int().positive();
const Connector = z.custom<Tier1Id>(
	(v) => typeof v === 'string' && PROPOSED_TIER1_MATRIX.some((r) => r.id === v),
);
const Scope = z.object({ workspaceId: Ref, connectionRef: Ref }).strict();
export const CreateTier1ConnectorSchema = Scope.extend({
	connectorId: Connector,
	profileRef: Ref,
	version: z.number().int().nonnegative(),
}).strict();
export const UpdateTier1ConnectorSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('deprecate-to-mcp') })
	.strict();
export const SignedConnectorObservationSchema = z
	.object({
		body: z
			.object({
				contractDigest: Digest,
				tenantId: Ref,
				workspaceId: Ref,
				connectionRef: Ref,
				connectorId: Connector,
				suiteDigest: Digest,
				caseResults: z
					.array(
						z
							.object({
								caseId: Ref,
								outcome: z.enum(['pass', 'fail', 'unavailable']),
								latencyMs: z.number().min(0).max(60000).nullable(),
							})
							.strict(),
					)
					.min(3)
					.max(100),
				rateLimit: z
					.object({
						windowId: Ref,
						limit: z.number().int().min(1).max(10000000),
						remaining: z.number().int().nonnegative(),
						resetAtMs: Time,
					})
					.strict()
					.nullable(),
				observedAtMs: Time,
				runId: Ref,
				keyId: Ref,
			})
			.strict(),
		signature: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
export const ReserveConnectorRateSchema = z
	.object({ operationId: Ref, requestDigest: Digest, units: z.number().int().min(1).max(10000) })
	.strict();
type Scope = z.infer<typeof Scope>;
type P = { tenantId: string; actorId: string };
export type ConnectorAction =
	| 'configure'
	| 'observe'
	| 'read'
	| 'reserve'
	| 'nightly'
	| 'deprecate';
export interface ConnectorAuthority {
	authorize(p: P, scope: Scope, action: ConnectorAction): Promise<boolean>;
	resolveContract(
		p: P,
		scope: Scope,
		connectorId: Tier1Id,
		profileRef: string,
	): Promise<ConnectorContract | null>;
	resolveSigner(p: P, contract: ConnectorContract, keyId: string): Promise<KeyObject | null>;
	/** Native R08/connector ownership check on every observation/reservation.
	 * The caller never supplies or receives a raw API token. */
	authorizeCredential(
		p: P,
		contract: ConnectorContract,
		action: 'observe' | 'read' | 'reserve',
	): Promise<boolean>;
	resolveNightlyCohort(
		p: P,
		workspaceId: string,
	): Promise<Array<{ connectorId: Tier1Id; connectionRef: string }> | null>;
}
export class Tier1ConnectorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'Tier1ConnectorError';
	}
}
const deny = () =>
	new Tier1ConnectorError(404, 'CONNECTOR_SCOPE_DENIED', 'Connector connection unavailable.');
const conflict = (message: string) =>
	new Tier1ConnectorError(409, 'CONNECTOR_EVIDENCE_CONFLICT', message);
const unavailable = () =>
	new Tier1ConnectorError(
		503,
		'CONNECTOR_OBSERVATION_UNAVAILABLE',
		'Current verified connector evidence or upstream budget unavailable.',
	);
const json = (v: unknown) => JSON.parse(canonicalNrj8nJson(v)) as Nrj8nJson;
type Head = {
	workspace_id: string;
	connector_id: Tier1Id;
	current_revision: number;
	tier: 'tier-1' | 'mcp-http';
	contract_json: ConnectorContract;
	contract_digest: string;
};
type ObservationRow = {
	body: ConnectorObservation;
	signature: string;
	digest: string;
	observed_at_ms: string;
};
type RateRow = {
	window_id: string;
	reset_at_ms: string;
	observed_at_ms: string;
	rate_limit: number;
	remaining: number;
};
type Health = {
	connectorId: Tier1Id;
	connectionRef: string;
	revision: number;
	tier: 'tier-1' | 'mcp-http';
	health: 'unavailable' | 'degraded' | 'rate-limited' | 'observed-healthy' | 'deprecated-to-mcp';
	passed: number | null;
	failed: number | null;
	unavailable: number | null;
	total: number | null;
	passRate: number | null;
	p95Ms: number | null;
	observedAtMs: number | null;
	rateLimit: { windowId: string; limit: number; remaining: number; resetAtMs: number } | null;
	nightlyTargetMet: boolean;
};
export class Tier1ConnectorService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly tx: Nrj8nMutationCoordinator,
		private readonly authority: ConnectorAuthority,
	) {}
	private async permit(p: P, s: Scope, action: ConnectorAction) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		Scope.parse(s);
		if (!(await this.authority.authorize(p, s, action))) throw deny();
	}
	private async now(db: SqlQueryExecutor) {
		const r = (
			await db.query<{ now_ms: string }>(
				'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint::text AS now_ms',
			)
		).rows[0];
		const now = Number(r?.now_ms);
		if (!Number.isSafeInteger(now) || now <= 0) throw Error('Database clock unavailable.');
		return now;
	}
	private async current(db: SqlQueryExecutor, p: P, s: Scope, lock = false) {
		const heads = qualifyNrj8nTable(db, 'nrj8n_tier1_connector_health_f49'),
			contracts = qualifyNrj8nTable(db, 'nrj8n_f49_contracts');
		const row = (
			await db.query<Head>(
				`SELECT h.workspace_id,h.connector_id,h.current_revision,h.tier,c.contract_json,c.contract_digest FROM ${heads} h JOIN ${contracts} c ON c.tenant_id=h.tenant_id AND c.connection_ref=h.connection_ref AND c.revision=h.current_revision WHERE h.tenant_id=$1 AND h.workspace_id=$2 AND h.connection_ref=$3 ${lock ? 'FOR UPDATE OF h' : ''}`,
				[p.tenantId, s.workspaceId, s.connectionRef],
			)
		).rows[0];
		if (
			!row ||
			row.contract_json.tenantId !== p.tenantId ||
			row.contract_json.workspaceId !== s.workspaceId ||
			row.contract_json.connectionRef !== s.connectionRef ||
			row.contract_json.connectorId !== row.connector_id ||
			connectorDigest(row.contract_json) !== row.contract_digest
		)
			throw deny();
		validateConnectorContract(row.contract_json);
		return row;
	}
	private async observation(
		db: SqlQueryExecutor,
		p: P,
		s: Scope,
		revision: number,
		runId?: string,
	) {
		const table = qualifyNrj8nTable(db, 'nrj8n_f49_observations');
		return (
			(
				await db.query<ObservationRow>(
					`SELECT body,signature,digest,observed_at_ms::text FROM ${table} WHERE tenant_id=$1 AND connection_ref=$2 AND revision=$3 ${runId === undefined ? '' : 'AND run_id=$4'} ORDER BY observed_at_ms DESC LIMIT 1`,
					runId === undefined
						? [p.tenantId, s.connectionRef, revision]
						: [p.tenantId, s.connectionRef, revision, runId],
				)
			).rows[0] ?? null
		);
	}
	private async budget(db: SqlQueryExecutor, p: P, s: Scope, lock = false) {
		const table = qualifyNrj8nTable(db, 'nrj8n_f49_rate_budgets');
		return (
			(
				await db.query<RateRow>(
					`SELECT window_id,reset_at_ms::text,observed_at_ms::text,rate_limit,remaining FROM ${table} WHERE tenant_id=$1 AND connection_ref=$2 ${lock ? 'FOR UPDATE' : ''}`,
					[p.tenantId, s.connectionRef],
				)
			).rows[0] ?? null
		);
	}
	private async verified(p: P, c: ConnectorContract, row: ObservationRow, now: number) {
		if (
			connectorDigest(row.body) !== row.digest ||
			Number(row.observed_at_ms) !== row.body.observedAtMs
		)
			throw conflict('Stored connector observation binding mismatch.');
		const key = await this.authority.resolveSigner(p, c, row.body.keyId);
		if (!key) throw unavailable();
		return verifyConnectorObservation(row.body, c, now, row.signature, key);
	}
	private async event(
		db: SqlQueryExecutor,
		p: P,
		id: string,
		kind: string,
		data: Nrj8nJson,
		started: number,
	) {
		const event = buildCloudEventEnvelope({
			type: TIER1_CONNECTOR_EVENT_TYPE,
			source: '/nrj8n/connectors/tier1-matrix',
			subject: id,
			tenantId: p.tenantId,
			data: { kind, detail: data },
		});
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: 'f49:' + connectorDigest([id, kind, data]),
			topic: TIER1_CONNECTOR_EVENT_TYPE,
			payload: json(event),
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F49',
			entityId: id,
			action: kind,
			latencyMs: Math.max(0, Date.now() - started),
		});
	}
	async create(
		p: P,
		key: string,
		raw: unknown,
	): Promise<MutationResult<{ connectionRef: string; revision: number; contractDigest: string }>> {
		const i = CreateTier1ConnectorSchema.parse(raw),
			s = { workspaceId: i.workspaceId, connectionRef: i.connectionRef };
		await this.permit(p, s, 'configure');
		const c = await this.authority.resolveContract(p, s, i.connectorId, i.profileRef);
		if (!c) throw deny();
		validateConnectorContract(c);
		if (!(await this.authority.authorizeCredential(p, c, 'read'))) throw deny();
		if (
			c.tenantId !== p.tenantId ||
			c.workspaceId !== s.workspaceId ||
			c.connectionRef !== s.connectionRef ||
			c.connectorId !== i.connectorId
		)
			throw conflict('Native contract scope mismatch.');
		const digest = connectorDigest(c);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f49.register',
				idempotencyKey: key,
				request: json(i),
			},
			async (db) => {
				const started = Date.now(),
					heads = qualifyNrj8nTable(db, 'nrj8n_tier1_connector_health_f49'),
					contracts = qualifyNrj8nTable(db, 'nrj8n_f49_contracts');
				const previous = (
					await db.query<{
						current_revision: number;
						workspace_id: string;
						connector_id: Tier1Id;
						tier: string;
					}>(
						`SELECT current_revision,workspace_id,connector_id,tier FROM ${heads} WHERE tenant_id=$1 AND connection_ref=$2 FOR UPDATE`,
						[p.tenantId, s.connectionRef],
					)
				).rows[0];
				if (!previous) {
					if (i.version !== 0) throw conflict('Initial connector revision must use version zero.');
					const inserted = await db.query(
						`INSERT INTO ${heads}(tenant_id,connection_ref,workspace_id,connector_id,current_revision,tier) VALUES($1,$2,$3,$4,1,'tier-1') ON CONFLICT DO NOTHING RETURNING connection_ref`,
						[p.tenantId, s.connectionRef, s.workspaceId, i.connectorId],
					);
					if (inserted.rowCount !== 1) throw conflict('Concurrent connector registration.');
				} else {
					if (
						previous.current_revision !== i.version ||
						previous.tier !== 'tier-1' ||
						previous.workspace_id !== s.workspaceId ||
						previous.connector_id !== i.connectorId
					)
						throw conflict('Connector revision, tier or relationship changed.');
					const current = await this.current(db, p, s, true);
					if (
						current.contract_json.credentialRef !== c.credentialRef ||
						current.contract_json.keyScope !== c.keyScope
					)
						throw conflict('Credential/quota identity requires a new connection reference.');
					if (current.contract_digest === digest)
						throw conflict('Identical connector revision already registered.');
				}
				const revision = i.version + 1;
				await db.query(
					`INSERT INTO ${contracts}(tenant_id,connection_ref,revision,contract_digest,contract_json) VALUES($1,$2,$3,$4,$5::jsonb)`,
					[p.tenantId, s.connectionRef, revision, digest, canonicalNrj8nJson(c)],
				);
				if (previous)
					await db.query(
						`UPDATE ${heads} SET current_revision=$3 WHERE tenant_id=$1 AND connection_ref=$2`,
						[p.tenantId, s.connectionRef, revision],
					);
				await this.event(
					db,
					p,
					s.connectionRef,
					'contract_registered',
					{ revision, digest, connectorId: c.connectorId },
					started,
				);
				return { connectionRef: s.connectionRef, revision, contractDigest: digest };
			},
		);
	}
	async recordObservation(
		p: P,
		key: string,
		rawScope: unknown,
		raw: unknown,
	): Promise<MutationResult<{ digest: string; revision: number; passed: number; total: number }>> {
		const s = Scope.parse(rawScope),
			signed = SignedConnectorObservationSchema.parse(raw),
			o = signed.body;
		await this.permit(p, s, 'observe');
		const initial = await this.current(this.db, p, s);
		if (
			initial.tier !== 'tier-1' ||
			!(await this.authority.authorizeCredential(p, initial.contract_json, 'observe'))
		)
			throw deny();
		const signer = await this.authority.resolveSigner(p, initial.contract_json, o.keyId);
		if (!signer) throw unavailable();
		verifyConnectorObservation(
			o,
			initial.contract_json,
			await this.now(this.db),
			signed.signature,
			signer,
		);
		const digest = connectorDigest(o);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f49.observe',
				idempotencyKey: key,
				request: json({ s, signed }),
			},
			async (db) => {
				const started = Date.now(),
					current = await this.current(db, p, s, true),
					now = await this.now(db);
				if (current.tier !== 'tier-1' || current.contract_digest !== initial.contract_digest)
					throw conflict('Connector contract changed during observation.');
				verifyConnectorObservation(o, current.contract_json, now, signed.signature, signer);
				const table = qualifyNrj8nTable(db, 'nrj8n_f49_observations'),
					previous = await this.observation(db, p, s, current.current_revision);
				const existing = (
					await db.query<{ digest: string }>(
						`SELECT digest FROM ${table} WHERE tenant_id=$1 AND connection_ref=$2 AND revision=$3 AND (run_id=$4 OR observed_at_ms=$5)`,
						[p.tenantId, s.connectionRef, current.current_revision, o.runId, o.observedAtMs],
					)
				).rows;
				if (existing.some((r) => r.digest !== digest))
					throw conflict('Signed connector observation equivocation.');
				if (!existing.length) {
					await db.query(
						`INSERT INTO ${table}(tenant_id,connection_ref,revision,run_id,observed_at_ms,digest,body,signature) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8)`,
						[
							p.tenantId,
							s.connectionRef,
							current.current_revision,
							o.runId,
							o.observedAtMs,
							digest,
							canonicalNrj8nJson(o),
							signed.signature,
						],
					);
					if (
						(!previous || o.observedAtMs > Number(previous.observed_at_ms)) &&
						o.rateLimit !== null &&
						o.rateLimit.resetAtMs > now
					) {
						const previousBudget = await this.budget(db, p, s, true),
							budgetTable = qualifyNrj8nTable(db, 'nrj8n_f49_rate_budgets');
						if (!previousBudget || o.observedAtMs > Number(previousBudget.observed_at_ms)) {
							try {
								const reconciled = reconcileRateWindow(
									previousBudget
										? {
												windowId: previousBudget.window_id,
												remaining: previousBudget.remaining,
												resetAtMs: Number(previousBudget.reset_at_ms),
											}
										: null,
									o.rateLimit,
									now,
								);
								await db.query(
									`INSERT INTO ${budgetTable}(tenant_id,connection_ref,window_id,reset_at_ms,observed_at_ms,rate_limit,remaining) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(tenant_id,connection_ref) DO UPDATE SET window_id=EXCLUDED.window_id,reset_at_ms=EXCLUDED.reset_at_ms,observed_at_ms=EXCLUDED.observed_at_ms,rate_limit=EXCLUDED.rate_limit,remaining=EXCLUDED.remaining`,
									[
										p.tenantId,
										s.connectionRef,
										reconciled.windowId,
										reconciled.resetAtMs,
										o.observedAtMs,
										reconciled.limit,
										reconciled.remaining,
									],
								);
							} catch (error) {
								if (!(error instanceof ConnectorProtocolError))
									throw error; /* Persist the signed observation, but deny reservation until a trusted window reconciles. */
							}
						}
					}
					await this.event(
						db,
						p,
						s.connectionRef,
						'observation_recorded',
						{
							revision: current.current_revision,
							digest,
							runId: o.runId,
							observedAtMs: o.observedAtMs,
						},
						started,
					);
				}
				const summary = summarizeConnector(o, now);
				return {
					digest,
					revision: current.current_revision,
					passed: summary.passed,
					total: summary.total,
				};
			},
		);
	}
	private empty(r: Head, s: Scope): Health {
		return {
			connectorId: r.connector_id,
			connectionRef: s.connectionRef,
			revision: r.current_revision,
			tier: r.tier,
			health: r.tier === 'mcp-http' ? 'deprecated-to-mcp' : 'unavailable',
			passed: null,
			failed: null,
			unavailable: null,
			total: null,
			passRate: null,
			p95Ms: null,
			observedAtMs: null,
			rateLimit: null,
			nightlyTargetMet: false,
		};
	}
	async health(p: P, raw: unknown): Promise<Health> {
		const s = Scope.parse(raw);
		await this.permit(p, s, 'read');
		const r = await this.current(this.db, p, s);
		if (!(await this.authority.authorizeCredential(p, r.contract_json, 'read'))) throw deny();
		const empty = this.empty(r, s);
		if (r.tier === 'mcp-http') return empty;
		const row = await this.observation(this.db, p, s, r.current_revision);
		if (!row) return empty;
		const now = await this.now(this.db);
		let o: ConnectorObservation;
		try {
			o = await this.verified(p, r.contract_json, row, now);
		} catch {
			return empty;
		}
		const summary = summarizeConnector(o, now),
			budget = await this.budget(this.db, p, s);
		const rateLimit =
			summary.rateLimit &&
			budget &&
			budget.window_id === summary.rateLimit.windowId &&
			Number(budget.reset_at_ms) === summary.rateLimit.resetAtMs &&
			Number(budget.observed_at_ms) === o.observedAtMs
				? {
						...summary.rateLimit,
						remaining: Math.min(summary.rateLimit.remaining, budget.remaining),
					}
				: null;
		const latest = await this.current(this.db, p, s);
		if (latest.contract_digest !== r.contract_digest || latest.tier !== r.tier)
			return this.empty(latest, s);
		return {
			...empty,
			...summary,
			rateLimit,
			health:
				summary.health === 'observed-healthy' && rateLimit?.remaining === 0
					? 'rate-limited'
					: summary.health,
		};
	}
	async reserve(
		p: P,
		key: string,
		rawScope: unknown,
		raw: unknown,
	): Promise<
		MutationResult<{ operationId: string; windowId: string; remaining: number; replayed: boolean }>
	> {
		const s = Scope.parse(rawScope),
			i = ReserveConnectorRateSchema.parse(raw);
		await this.permit(p, s, 'reserve');
		const initial = await this.current(this.db, p, s);
		if (
			initial.tier !== 'tier-1' ||
			!(await this.authority.authorizeCredential(p, initial.contract_json, 'reserve'))
		)
			throw deny();
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f49.reserve',
				idempotencyKey: key,
				request: json({ s, i }),
			},
			async (db) => {
				const started = Date.now(),
					current = await this.current(db, p, s, true),
					now = await this.now(db);
				if (current.tier !== 'tier-1' || current.contract_digest !== initial.contract_digest)
					throw unavailable();
				const row = await this.observation(db, p, s, current.current_revision);
				if (!row) throw unavailable();
				const o = await this.verified(p, current.contract_json, row, now),
					summary = summarizeConnector(o, now);
				if (summary.health !== 'observed-healthy' || !summary.rateLimit) throw unavailable();
				const table = qualifyNrj8nTable(db, 'nrj8n_f49_rate_budgets'),
					reservations = qualifyNrj8nTable(db, 'nrj8n_f49_reservations'),
					budget = await this.budget(db, p, s, true);
				if (
					!budget ||
					budget.window_id !== summary.rateLimit.windowId ||
					Number(budget.reset_at_ms) !== summary.rateLimit.resetAtMs ||
					Number(budget.observed_at_ms) !== o.observedAtMs ||
					budget.remaining > summary.rateLimit.remaining
				)
					throw new Tier1ConnectorError(
						429,
						'CONNECTOR_RATE_EXHAUSTED',
						'Current signed upstream budget exhausted.',
					);
				const prior = (
					await db.query<{
						request_digest: string;
						units: number;
						window_id: string;
						remaining_after: number;
						revision: number;
					}>(
						`SELECT request_digest,units,window_id,remaining_after,revision FROM ${reservations} WHERE tenant_id=$1 AND connection_ref=$2 AND operation_id=$3`,
						[p.tenantId, s.connectionRef, i.operationId],
					)
				).rows[0];
				if (prior) {
					if (
						prior.request_digest !== i.requestDigest ||
						prior.units !== i.units ||
						prior.window_id !== budget.window_id ||
						prior.revision !== current.current_revision
					)
						throw conflict(
							'Connector operation reference already used for another request or window.',
						);
					return {
						operationId: i.operationId,
						windowId: prior.window_id,
						remaining: prior.remaining_after,
						replayed: true,
					};
				}
				const changed = (
					await db.query<{ remaining: number }>(
						`UPDATE ${table} SET remaining=remaining-$3 WHERE tenant_id=$1 AND connection_ref=$2 AND remaining>=$3 AND reset_at_ms>floor(extract(epoch FROM clock_timestamp())*1000)::bigint RETURNING remaining`,
						[p.tenantId, s.connectionRef, i.units],
					)
				).rows[0];
				if (!changed)
					throw new Tier1ConnectorError(
						429,
						'CONNECTOR_RATE_EXHAUSTED',
						'Current signed upstream budget exhausted.',
					);
				await db.query(
					`INSERT INTO ${reservations}(tenant_id,connection_ref,revision,operation_id,window_id,units,request_digest,remaining_after) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
					[
						p.tenantId,
						s.connectionRef,
						current.current_revision,
						i.operationId,
						budget.window_id,
						i.units,
						i.requestDigest,
						changed.remaining,
					],
				);
				await this.event(
					db,
					p,
					s.connectionRef,
					'rate_reserved',
					{
						operationId: i.operationId,
						windowId: budget.window_id,
						units: i.units,
						remaining: changed.remaining,
					},
					started,
				);
				return {
					operationId: i.operationId,
					windowId: budget.window_id,
					remaining: changed.remaining,
					replayed: false,
				};
			},
		);
	}
	async update(
		p: P,
		key: string,
		rawScope: unknown,
		raw: unknown,
	): Promise<MutationResult<{ connectionRef: string; tier: 'mcp-http'; revision: number }>> {
		const s = Scope.parse(rawScope),
			i = UpdateTier1ConnectorSchema.parse(raw);
		await this.permit(p, s, 'deprecate');
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f49.deprecate',
				idempotencyKey: key,
				request: json({ s, i }),
			},
			async (db) => {
				const started = Date.now(),
					current = await this.current(db, p, s, true);
				if (current.current_revision !== i.version || current.tier !== 'tier-1')
					throw conflict('Connector tier or revision changed.');
				await db.query(
					`UPDATE ${qualifyNrj8nTable(db, 'nrj8n_tier1_connector_health_f49')} SET tier='mcp-http' WHERE tenant_id=$1 AND connection_ref=$2`,
					[p.tenantId, s.connectionRef],
				);
				await this.event(
					db,
					p,
					s.connectionRef,
					'deprecated_to_mcp_http',
					{ revision: current.current_revision, connectorId: current.connector_id },
					started,
				);
				return {
					connectionRef: s.connectionRef,
					tier: 'mcp-http',
					revision: current.current_revision,
				};
			},
		);
	}
	async nightly(p: P, workspaceId: string, runId: string) {
		Ref.parse(workspaceId);
		Ref.parse(runId);
		await this.permit(p, { workspaceId, connectionRef: 'nightly-cohort' }, 'nightly');
		const expected = PROPOSED_TIER1_MATRIX.map((x) => x.id),
			cohort = await this.authority.resolveNightlyCohort(p, workspaceId);
		const now = await this.now(this.db),
			observed: ConnectorObservation[] = [];
		if (cohort === null)
			return { ...aggregateNightly(expected, observed, now), runId, configured: false };
		if (
			cohort.length > expected.length ||
			new Set(cohort.map((c) => c.connectorId)).size !== cohort.length ||
			new Set(cohort.map((c) => c.connectionRef)).size !== cohort.length ||
			cohort.some((c) => !expected.includes(c.connectorId))
		)
			throw unavailable();
		for (const item of cohort) {
			try {
				const scope = { workspaceId, connectionRef: item.connectionRef };
				await this.permit(p, scope, 'read');
				const current = await this.current(this.db, p, scope);
				if (
					current.tier !== 'tier-1' ||
					current.connector_id !== item.connectorId ||
					!(await this.authority.authorizeCredential(p, current.contract_json, 'read'))
				)
					continue;
				const row = await this.observation(this.db, p, scope, current.current_revision, runId);
				if (row) observed.push(await this.verified(p, current.contract_json, row, now));
			} catch {
				/* Unavailable or unauthorized certification evidence is missing, not pass. */
			}
		}
		return {
			...aggregateNightly(expected, observed, now),
			runId,
			configured: cohort.length === expected.length,
		};
	}
}
