import { randomUUID, type KeyObject } from 'node:crypto';
import { z } from 'zod';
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
	PLATFORM_WORKFLOW_REPOS,
	platformDigest,
	inspectPlatformJwt,
	verifyPlatformOidc,
	verifyPlatformAuthorization,
	verifyPlatformReceipt,
	verifyPlatformDispatch,
	validateP3Contract,
	boundedPlatformProbe,
	validPlatformTraceparent,
	type PlatformPrincipal,
	type PlatformStage,
	type PlatformBindingReceipt,
	type PlatformAuthorizationReceipt,
	type PlatformOidcClaims,
	type PlatformDispatchReceipt,
	type PipelineRepo,
} from './r03-f40-platform-protocol';
export { validateIntegrationPipelineDag } from './r03-f40-platform-protocol';
export const PLATFORM_INTEGRATION_EVENT_TYPE =
	'com.kestrel.r03.final_platform_integration_p3_kestrel_agentic_os.v1';
const DispatchTopic = 'nrj8n.f40.platform-dispatch';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Trace = z.string().refine(validPlatformTraceparent);
const Stage = z
	.object({
		repo: z.enum(PLATFORM_WORKFLOW_REPOS),
		dependsOn: z.array(z.enum(PLATFORM_WORKFLOW_REPOS)).max(7),
		contractRef: Ref,
	})
	.strict();
export const CreatePlatformBindingSchema = z
	.object({ profileRef: Ref, traceparent: Trace })
	.strict();
export const UpdatePlatformBindingSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('detach') })
	.strict();
export const PlatformInvocationSchema = z
	.object({
		bindingId: Id,
		workflowRef: Ref,
		inputRef: Ref,
		inputDigest: Digest,
		traceparent: Trace,
	})
	.strict();
type Signed<T> = { body: T; signature: string };
type Principal = { tenantId: string; actorId: string; workspaceId: string };
export type BindingStatus = 'bound' | 'standalone-local-fallback' | 'blocked' | 'detached';
type ProbeResult = { repo: PipelineRepo; receipt: Signed<PlatformBindingReceipt> };
export type PlatformInvocation = z.infer<typeof PlatformInvocationSchema>;
export type PlatformOperation = {
	tenantId: string;
	workspaceId: string;
	bindingId: string;
	operationId: string;
	requestDigest: string;
	traceparent: string;
	workflowRef: string;
	inputRef: string;
	inputDigest: string;
	grantRef: string;
	authorizationDigest: string;
	expiresAtMs: number;
	planDigest: string;
};
type Lookup =
	| { state: 'absent' | 'unknown' }
	| ({ state: 'found' } & Signed<PlatformDispatchReceipt>);
export interface PlatformAuthority {
	/** Frozen developer-owned trust configuration; never use a URL/key chosen by the request. */
	issuer: string;
	resolveOidcKey(keyId: string, signal: AbortSignal): Promise<KeyObject | null>;
	authorizeOidc(
		token: string,
		claims: PlatformOidcClaims,
		action: PlatformAuthorizationReceipt['action'],
		requestDigest: string,
		signal: AbortSignal,
	): Promise<Signed<PlatformAuthorizationReceipt> | null>;
	resolveRebacSigner(keyId: string, signal: AbortSignal): Promise<KeyObject | null>;
	resolveProfile(
		p: PlatformPrincipal,
		profileRef: string,
		signal: AbortSignal,
	): Promise<PlatformStage[] | null>;
	/** Must check real local n8n readiness without calling P3 siblings. */
	localReady(p: PlatformPrincipal, signal: AbortSignal): Promise<boolean>;
	probe(
		p: PlatformPrincipal,
		stage: PlatformStage,
		planDigest: string,
		traceparent: string,
		signal: AbortSignal,
	): Promise<Signed<PlatformBindingReceipt> | null>;
	resolveRepoSigner(
		repo: PipelineRepo,
		keyId: string,
		signal: AbortSignal,
	): Promise<KeyObject | null>;
	authorizeWorker(p: { tenantId: string; actorId: string }, workspaceId?: string): Promise<boolean>;
	checkGrant(
		operation: PlatformOperation,
		signal: AbortSignal,
	): Promise<'valid' | 'revoked' | 'unavailable'>;
	/** Absence is authoritative only if the provider has no pending operation with this exact stable key. */
	lookup(operation: PlatformOperation, signal: AbortSignal): Promise<Lookup>;
	canDispatchIdempotently(operation: PlatformOperation, signal: AbortSignal): Promise<boolean>;
	/** The native provider must revalidate scope and grant atomically with its idempotent acceptance. */
	dispatch(
		operation: PlatformOperation,
		signal: AbortSignal,
	): Promise<Signed<PlatformDispatchReceipt>>;
}
export class PlatformIntegrationError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'PlatformIntegrationError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new PlatformIntegrationError(status, code, message);
function asJson(v: unknown): Nrj8nJson {
	return JSON.parse(canonicalNrj8nJson(v)) as Nrj8nJson;
}
function assertScope(expected: Principal, p: PlatformPrincipal) {
	if (
		expected.tenantId !== p.tenantId ||
		expected.actorId !== p.actorId ||
		expected.workspaceId !== p.workspaceId
	)
		throw fail(
			'PLATFORM_SCOPE_DENIED',
			'Platform identity does not match native authenticated workspace.',
			403,
		);
}
function validPrincipal(p: Principal) {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
	Ref.parse(p.workspaceId);
}
async function deadline<T>(work: (signal: AbortSignal) => Promise<T>, ms: number): Promise<T> {
	const c = new AbortController();
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			Promise.resolve().then(async () => await work(c.signal)),
			new Promise<never>((_, reject) => {
				timer = setTimeout(() => {
					c.abort();
					reject(fail('OWNxx_PROVIDER_UNAVAILABLE', 'Native platform provider unavailable.', 503));
				}, ms);
			}),
		]);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
		c.abort();
	}
}
export type PlatformBootstrapResult = {
	principal: PlatformPrincipal;
	authorization: Signed<PlatformAuthorizationReceipt>;
	profileRef: string;
	stages: PlatformStage[];
	planDigest: string;
	traceparent: string;
	status: Exclude<BindingStatus, 'detached'>;
	localReady: boolean;
	probeElapsedMs: number;
	receipts: ProbeResult[];
	missing: PipelineRepo[];
	expiresAtMs: number;
};
/** Thin P3 adapter. An OIDC token goes only to the trusted R22 authority, is
 * verified locally and is neither persisted nor included in a CloudEvent. */
export class PlatformAdapter {
	constructor(
		private readonly authority: PlatformAuthority,
		private readonly clock = () => Date.now(),
	) {}
	async authorize(
		token: string,
		action: PlatformAuthorizationReceipt['action'],
		request: unknown,
		expected?: Principal,
	) {
		const digest = platformDigest(request),
			{ keyId } = inspectPlatformJwt(token);
		return await deadline(async (signal) => {
			const key = await this.authority.resolveOidcKey(keyId, signal);
			if (!key)
				throw fail('PLATFORM_OIDC_KEY_DENIED', 'Trusted OIDC signing key unavailable.', 403);
			const { claims, tokenDigest } = verifyPlatformOidc(
				token,
				this.authority.issuer,
				key,
				this.clock(),
			);
			if (
				expected &&
				(claims.tenantId !== expected.tenantId ||
					claims.sub !== expected.actorId ||
					claims.workspaceId !== expected.workspaceId)
			)
				throw fail(
					'PLATFORM_SCOPE_DENIED',
					'Platform identity does not match native authenticated workspace.',
					403,
				);
			const auth = await this.authority.authorizeOidc(token, claims, action, digest, signal);
			if (!auth) throw fail('PLATFORM_R22_DENIED', 'Exact R22 authorization required.', 403);
			const signer = await this.authority.resolveRebacSigner(auth.body.keyId, signal);
			if (!signer) throw fail('PLATFORM_R22_SIGNER_DENIED', 'Trusted R22 signer unavailable.', 403);
			const p = verifyPlatformAuthorization(
				auth.body,
				claims,
				tokenDigest,
				action,
				digest,
				this.clock(),
				auth.signature,
				signer,
			);
			if (expected) assertScope(expected, p);
			return { principal: p, authorization: auth };
		}, 450);
	}
	async bootstrap(
		oidcToken: string,
		raw: unknown,
		expected?: Principal,
	): Promise<PlatformBootstrapResult> {
		const input = CreatePlatformBindingSchema.parse(raw);
		const { principal, authorization } = await this.authorize(
			oidcToken,
			'bootstrap',
			input,
			expected,
		);
		const stages = await deadline(
			async (signal) => await this.authority.resolveProfile(principal, input.profileRef, signal),
			450,
		);
		if (!stages)
			throw fail('PLATFORM_PROFILE_DENIED', 'Native frozen contract profile unavailable.', 403);
		const validated = Stage.array().min(1).max(8).parse(stages);
		validateP3Contract(validated);
		const ordered = [...validated]
				.sort((a, b) => (a.repo < b.repo ? -1 : a.repo > b.repo ? 1 : 0))
				.map((s) => ({ ...s, dependsOn: [...s.dependsOn].sort() })),
			planDigest = platformDigest(ordered);
		let localReady = false;
		const observed: ProbeResult[] = [];
		const result = await boundedPlatformProbe(async (signal) => {
			await Promise.all([
				(async () => {
					try {
						const ready = await this.authority.localReady(principal, signal);
						if (!signal.aborted) localReady = Object.is(ready, true);
					} catch {
						/* Local failure is explicit. */
					}
				})(),
				...ordered.map(async (stage) => {
					try {
						const signed = await this.authority.probe(
							principal,
							stage,
							planDigest,
							input.traceparent,
							signal,
						);
						if (!signed) return;
						const key = await this.authority.resolveRepoSigner(
							stage.repo,
							signed.body.keyId,
							signal,
						);
						if (!key || signal.aborted) return;
						verifyPlatformReceipt(
							signed.body,
							principal,
							stage,
							planDigest,
							input.traceparent,
							this.clock(),
							signed.signature,
							key,
						);
						if (!signal.aborted) observed.push({ repo: stage.repo, receipt: signed });
					} catch {
						/* Invalid or unavailable signed peers never make a binding active. */
					}
				}),
			]);
			return true;
		}, 450);
		const receipts = [...observed].sort((a, b) => (a.repo < b.repo ? -1 : a.repo > b.repo ? 1 : 0)),
			missing = ordered
				.filter(
					(s) => !receipts.some((r) => r.repo === s.repo && r.receipt.body.status === 'available'),
				)
				.map((s) => s.repo);
		const status = !localReady
			? 'blocked'
			: result.state === 'available' && missing.length === 0
				? 'bound'
				: 'standalone-local-fallback';
		const expiresAtMs =
			status === 'bound'
				? Math.min(principal.expiresAtMs, ...receipts.map((r) => r.receipt.body.expiresAtMs))
				: principal.expiresAtMs;
		return {
			principal,
			authorization,
			profileRef: input.profileRef,
			stages: ordered,
			planDigest,
			traceparent: input.traceparent,
			status,
			localReady,
			probeElapsedMs: result.elapsedMs,
			receipts,
			missing,
			expiresAtMs,
		};
	}
}
type BindingRow = {
	id: string;
	workspace_id: string;
	actor_id: string;
	profile_ref: string;
	plan_json: PlatformStage[];
	plan_digest: string;
	authorization_digest: string;
	binding_status: BindingStatus;
	version: number;
	traceparent: string;
	expires_at_ms: string;
	local_ready: boolean;
	probe_elapsed_ms: number;
	missing_json: PipelineRepo[];
};
type OperationRow = {
	id: string;
	tenant_id: string;
	workspace_id: string;
	binding_id: string;
	operation_id: string;
	request_digest: string;
	traceparent: string;
	request_json: PlatformInvocation;
	grant_ref: string;
	authorization_digest: string;
	expires_at_ms: string;
	plan_digest: string;
	status: 'queued' | 'accepted' | 'cancelled';
	receipt_json: PlatformDispatchReceipt | null;
	receipt_signature: string | null;
};
export class PlatformIntegrationService {
	private readonly adapter: PlatformAdapter;
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly tx: Nrj8nMutationCoordinator,
		private readonly authority: PlatformAuthority,
	) {
		this.adapter = new PlatformAdapter(authority);
	}
	private async binding(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
		const table = qualifyNrj8nTable(db, 'nrj8n_platform_integration_bindings_f40'),
			r = (
				await db.query<BindingRow>(
					`SELECT *,expires_at_ms::text FROM ${table} WHERE tenant_id=$1 AND id=$2 ${lock ? 'FOR UPDATE' : ''}`,
					[tenantId, id],
				)
			).rows[0];
		if (!r) throw fail('PLATFORM_NOT_FOUND', 'Platform binding unavailable.', 404);
		return r;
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
	private async event(
		db: SqlQueryExecutor,
		p: { tenantId: string; actorId: string },
		id: string,
		kind: string,
		data: Nrj8nJson,
		started: number,
	) {
		const event = buildCloudEventEnvelope({
			type: PLATFORM_INTEGRATION_EVENT_TYPE,
			source: '/nrj8n/platform/p3-kestrel-agentic-os',
			subject: id,
			tenantId: p.tenantId,
			data: { kind, details: data },
		});
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: 'f40:' + id + ':' + kind + ':' + platformDigest(data),
			topic: PLATFORM_INTEGRATION_EVENT_TYPE,
			payload: asJson(event),
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F40',
			entityId: id,
			action: kind,
			latencyMs: Math.max(0, Date.now() - started),
		});
	}
	async create(
		native: Principal,
		idempotencyKey: string,
		token: string,
		raw: unknown,
	): Promise<
		MutationResult<{
			id: string;
			status: Exclude<BindingStatus, 'detached'>;
			version: number;
			probeElapsedMs: number;
			missing: PipelineRepo[];
			localReady: boolean;
		}>
	> {
		validPrincipal(native);
		const input = CreatePlatformBindingSchema.parse(raw),
			result = await this.adapter.bootstrap(token, input, native),
			p = result.principal;
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f40.create',
				idempotencyKey,
				request: asJson({ workspaceId: p.workspaceId, input }),
			},
			async (db) => {
				const started = Date.now(),
					id = randomUUID(),
					table = qualifyNrj8nTable(db, 'nrj8n_platform_integration_bindings_f40'),
					proof = qualifyNrj8nTable(db, 'nrj8n_f40_probe_receipts');
				if (result.expiresAtMs <= (await this.now(db)))
					throw fail(
						'PLATFORM_EVIDENCE_EXPIRED',
						'Live capability evidence expired before commit.',
					);
				await db.query(
					`INSERT INTO ${table}(tenant_id,id,actor_id,workspace_id,profile_ref,plan_json,plan_digest,authorization_json,authorization_signature,authorization_digest,binding_status,traceparent,expires_at_ms,local_ready,probe_elapsed_ms,missing_json,version) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8::jsonb,$9,$10,$11,$12,$13,$14,$15,$16::jsonb,1)`,
					[
						p.tenantId,
						id,
						p.actorId,
						p.workspaceId,
						result.profileRef,
						canonicalNrj8nJson(result.stages),
						result.planDigest,
						canonicalNrj8nJson(result.authorization.body),
						result.authorization.signature,
						p.rebacDecisionDigest,
						result.status,
						result.traceparent,
						result.expiresAtMs,
						result.localReady,
						result.probeElapsedMs,
						canonicalNrj8nJson(result.missing),
					],
				);
				for (const receipt of result.receipts)
					await db.query(
						`INSERT INTO ${proof}(tenant_id,binding_id,repo,receipt_json,signature,digest) VALUES($1,$2,$3,$4::jsonb,$5,$6)`,
						[
							p.tenantId,
							id,
							receipt.repo,
							canonicalNrj8nJson(receipt.receipt.body),
							receipt.receipt.signature,
							platformDigest(receipt.receipt.body),
						],
					);
				await this.event(
					db,
					p,
					id,
					'binding_created',
					{
						status: result.status,
						planDigest: result.planDigest,
						traceparent: result.traceparent,
						probeElapsedMs: result.probeElapsedMs,
						missing: result.missing,
						localReady: result.localReady,
					},
					started,
				);
				return {
					id,
					status: result.status,
					version: 1,
					probeElapsedMs: result.probeElapsedMs,
					missing: result.missing,
					localReady: result.localReady,
				};
			},
		);
	}
	async getById(p: Principal, id: string) {
		validPrincipal(p);
		Id.parse(id);
		const row = await this.binding(this.db, p.tenantId, id);
		if (row.workspace_id !== p.workspaceId || row.actor_id !== p.actorId)
			throw fail('PLATFORM_NOT_FOUND', 'Platform binding unavailable.', 404);
		return {
			id,
			status: row.binding_status,
			version: row.version,
			planDigest: row.plan_digest,
			traceparent: row.traceparent,
			localReady: row.local_ready,
			probeElapsedMs: row.probe_elapsed_ms,
			missing: row.missing_json,
			expiresAtMs: Number(row.expires_at_ms),
			localBindingCurrent:
				row.binding_status === 'bound' && Number(row.expires_at_ms) > (await this.now(this.db)),
		};
	}
	async detach(
		native: Principal,
		idempotencyKey: string,
		token: string,
		id: string,
		raw: unknown,
	): Promise<MutationResult<{ id: string; status: 'detached'; version: number }>> {
		validPrincipal(native);
		Id.parse(id);
		const input = UpdatePlatformBindingSchema.parse(raw),
			{ principal: p } = await this.adapter.authorize(token, 'detach', { id, ...input }, native);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f40.detach',
				idempotencyKey,
				request: asJson({ workspaceId: p.workspaceId, id, input }),
			},
			async (db) => {
				const started = Date.now(),
					row = await this.binding(db, p.tenantId, id, true);
				if (row.workspace_id !== p.workspaceId || row.actor_id !== p.actorId)
					throw fail('PLATFORM_NOT_FOUND', 'Platform binding unavailable.', 404);
				if (row.version !== input.version || row.binding_status === 'detached')
					throw fail('PLATFORM_VERSION_CONFLICT', 'Binding version or state changed.');
				await db.query(
					`UPDATE ${qualifyNrj8nTable(db, 'nrj8n_platform_integration_bindings_f40')} SET binding_status='detached',version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id],
				);
				await this.event(db, p, id, 'binding_detached', { version: row.version + 1 }, started);
				return { id, status: 'detached', version: row.version + 1 };
			},
		);
	}
	async requestInvocation(
		native: Principal,
		idempotencyKey: string,
		token: string,
		raw: unknown,
	): Promise<MutationResult<{ id: string; operationId: string; status: 'queued' }>> {
		validPrincipal(native);
		const input = PlatformInvocationSchema.parse(raw),
			{ principal: p, authorization } = await this.adapter.authorize(
				token,
				'invoke',
				input,
				native,
			);
		const r = await this.binding(this.db, p.tenantId, input.bindingId);
		if (r.workspace_id !== p.workspaceId || r.actor_id !== p.actorId)
			throw fail('PLATFORM_NOT_FOUND', 'Platform binding unavailable.', 404);
		if (r.binding_status !== 'bound' || Number(r.expires_at_ms) <= (await this.now(this.db)))
			throw fail(
				'OWNxx_PROVIDER_UNAVAILABLE',
				'P3 binding is not live. Native standalone workflows remain independent.',
				503,
			);
		const requestDigest = platformDigest(input),
			operationId = platformDigest([
				p.tenantId,
				p.workspaceId,
				p.actorId,
				input.bindingId,
				idempotencyKey,
				requestDigest,
			]);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f40.invoke',
				idempotencyKey,
				request: asJson({ workspaceId: p.workspaceId, input }),
			},
			async (db) => {
				const started = Date.now(),
					current = await this.binding(db, p.tenantId, input.bindingId, true),
					expiresAtMs = Math.min(p.expiresAtMs, Number(current.expires_at_ms));
				if (
					current.binding_status !== 'bound' ||
					current.version !== r.version ||
					current.plan_digest !== r.plan_digest ||
					expiresAtMs <= (await this.now(db))
				)
					throw fail('PLATFORM_BINDING_CHANGED', 'P3 binding or authorization expired.');
				const id = randomUUID(),
					table = qualifyNrj8nTable(db, 'nrj8n_f40_invocations');
				await db.query(
					`INSERT INTO ${table}(tenant_id,id,workspace_id,binding_id,operation_id,request_digest,traceparent,request_json,grant_ref,authorization_json,authorization_signature,authorization_digest,expires_at_ms,plan_digest,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10::jsonb,$11,$12,$13,$14,'queued')`,
					[
						p.tenantId,
						id,
						p.workspaceId,
						input.bindingId,
						operationId,
						requestDigest,
						input.traceparent,
						canonicalNrj8nJson(input),
						authorization.body.grantRef,
						canonicalNrj8nJson(authorization.body),
						authorization.signature,
						p.rebacDecisionDigest,
						expiresAtMs,
						r.plan_digest,
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f40:dispatch:' + operationId,
					topic: DispatchTopic,
					payload: { invocationId: id },
				});
				await this.event(
					db,
					p,
					id,
					'invocation_queued',
					{
						bindingId: input.bindingId,
						operationId,
						requestDigest,
						traceparent: input.traceparent,
					},
					started,
				);
				return { id, operationId, status: 'queued' };
			},
		);
	}
	private async invocation(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
		const table = qualifyNrj8nTable(db, 'nrj8n_f40_invocations'),
			r = (
				await db.query<OperationRow>(
					`SELECT *,expires_at_ms::text FROM ${table} WHERE tenant_id=$1 AND id=$2 ${lock ? 'FOR UPDATE' : ''}`,
					[tenantId, id],
				)
			).rows[0];
		if (!r) throw fail('PLATFORM_INVOCATION_NOT_FOUND', 'Platform invocation unavailable.', 404);
		return r;
	}
	private operation(r: OperationRow): PlatformOperation {
		const input = PlatformInvocationSchema.parse(r.request_json);
		if (
			platformDigest(input) !== r.request_digest ||
			input.bindingId !== r.binding_id ||
			input.traceparent !== r.traceparent
		)
			throw fail('PLATFORM_INVOCATION_CORRUPT', 'Persisted platform request binding mismatch.');
		return {
			tenantId: r.tenant_id,
			workspaceId: r.workspace_id,
			bindingId: r.binding_id,
			operationId: r.operation_id,
			requestDigest: r.request_digest,
			traceparent: r.traceparent,
			workflowRef: input.workflowRef,
			inputRef: input.inputRef,
			inputDigest: input.inputDigest,
			grantRef: r.grant_ref,
			authorizationDigest: r.authorization_digest,
			expiresAtMs: Number(r.expires_at_ms),
			planDigest: r.plan_digest,
		};
	}
	private async resolveDispatch(
		worker: { tenantId: string; actorId: string },
		op: PlatformOperation,
		binding: BindingRow,
		signal: AbortSignal,
	): Promise<{ receipt: Signed<PlatformDispatchReceipt> | null; cancelled: boolean }> {
		const existing = await this.authority.lookup(op, signal);
		if (existing.state === 'unknown')
			throw fail(
				'PLATFORM_OUTCOME_UNKNOWN',
				'Native platform outcome unknown; no blind re-submit.',
				503,
			);
		if (existing.state === 'found') return { receipt: existing, cancelled: false };
		const current = await this.binding(this.db, worker.tenantId, binding.id),
			now = await this.now(this.db);
		if (
			current.binding_status !== 'bound' ||
			current.plan_digest !== op.planDigest ||
			Number(current.expires_at_ms) <= now ||
			op.expiresAtMs <= now
		)
			return { receipt: null, cancelled: true };
		const grant = await this.authority.checkGrant(op, signal);
		if (grant === 'revoked') return { receipt: null, cancelled: true };
		if (
			grant !== 'valid' ||
			!Object.is(await this.authority.canDispatchIdempotently(op, signal), true)
		)
			throw fail(
				'PLATFORM_DISPATCH_DENIED',
				'Native idempotent provider or current grant unavailable.',
				503,
			);
		if (signal.aborted)
			throw fail('OWNxx_PROVIDER_UNAVAILABLE', 'Platform dispatch deadline expired.', 503);
		return { receipt: await this.authority.dispatch(op, signal), cancelled: false };
	}
	async dispatchNext(worker: { tenantId: string; actorId: string }) {
		Ref.parse(worker.tenantId);
		Ref.parse(worker.actorId);
		if (!(await this.authority.authorizeWorker(worker)))
			throw fail('PLATFORM_WORKER_DENIED', 'Native platform worker denied.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(worker.tenantId, 1, 60, DispatchTopic);
		if (!claim) return null;
		try {
			const { invocationId } = z.object({ invocationId: Id }).strict().parse(claim.payload),
				r = await this.invocation(this.db, worker.tenantId, invocationId),
				op = this.operation(r),
				b = await this.binding(this.db, worker.tenantId, r.binding_id);
			if (!(await this.authority.authorizeWorker(worker, r.workspace_id)))
				throw fail('PLATFORM_WORKER_DENIED', 'Native workspace worker denied.', 403);
			if (r.status !== 'queued') {
				await box.complete(worker.tenantId, claim.id, claim.leaseId);
				return { id: r.id, status: r.status };
			}
			const resolved = await deadline(async (signal) => {
				const result = await this.resolveDispatch(worker, op, b, signal);
				if (result.receipt) {
					const key = await this.authority.resolveRepoSigner(
						'R40',
						result.receipt.body.keyId,
						signal,
					);
					if (!key)
						throw fail(
							'PLATFORM_RECEIPT_DENIED',
							'Trusted native dispatcher signer unavailable.',
							403,
						);
					verifyPlatformDispatch(
						result.receipt.body,
						{
							tenantId: op.tenantId,
							workspaceId: op.workspaceId,
							bindingId: op.bindingId,
							operationId: op.operationId,
							requestDigest: op.requestDigest,
							traceparent: op.traceparent,
						},
						Date.now(),
						result.receipt.signature,
						key,
					);
				}
				return result;
			}, 10000);
			const state = resolved.cancelled ? 'cancelled' : 'accepted',
				receipt = resolved.receipt;
			if (!receipt && !resolved.cancelled)
				throw fail('PLATFORM_OUTCOME_UNKNOWN', 'Native dispatch has no verified receipt.', 503);
			const answer = await this.tx.execute(
				{
					tenantId: worker.tenantId,
					actorId: worker.actorId,
					operation: 'f40.dispatch',
					idempotencyKey: platformDigest([claim.id, claim.leaseId]),
					request: asJson({ invocationId, state, receipt }),
				},
				async (db) => {
					const started = Date.now(),
						current = await this.invocation(db, worker.tenantId, r.id, true);
					if (
						current.status !== 'queued' ||
						current.operation_id !== op.operationId ||
						!(await new PostgresNrj8nOutbox(db).complete(worker.tenantId, claim.id, claim.leaseId))
					)
						throw fail('PLATFORM_LEASE_LOST', 'Dispatch intent or worker lease changed.');
					await db.query(
						`UPDATE ${qualifyNrj8nTable(db, 'nrj8n_f40_invocations')} SET status=$3,receipt_json=$4::jsonb,receipt_signature=$5 WHERE tenant_id=$1 AND id=$2`,
						[
							worker.tenantId,
							r.id,
							state,
							receipt ? canonicalNrj8nJson(receipt.body) : null,
							receipt?.signature ?? null,
						],
					);
					await this.event(
						db,
						worker,
						r.id,
						'invocation_' + state,
						{
							operationId: op.operationId,
							traceparent: op.traceparent,
							receiptDigest: receipt ? platformDigest(receipt.body) : null,
						},
						started,
					);
					return { id: r.id, status: state };
				},
			);
			return answer.result;
		} catch (error) {
			await box.retry(
				worker.tenantId,
				claim.id,
				claim.leaseId,
				Math.min(300, 2 ** Math.min(claim.attempts, 8)),
			);
			throw error;
		}
	}
}
