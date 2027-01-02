import {
	createCipheriv,
	createDecipheriv,
	randomBytes,
	randomUUID,
	type KeyObject,
} from 'node:crypto';
import { z } from 'zod';
import {
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	PostgresTenantRateLimiter,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { buildCloudEventEnvelope } from '../../prod-batch-1/shared/resilience-and-crypto';
import {
	BrowserScopeSchema,
	SignedR15EventSchema,
	initialR15State,
	r15Digest,
	validatePortal,
	verifyR15Event,
	advanceR15State,
	verifyR15Artifact,
	type BrowserScope,
	type R15State,
	type SignedR15Event,
	type R15Artifact,
	type R15Event,
} from './r03-f60-r15-protocol';
export {
	BROWSER_ACTUATION_PAUSED_EVENT_TYPE,
	BROWSER_ACTUATION_SUCCEEDED_EVENT_TYPE,
} from './r03-f60-r15-protocol';
const Key = z.string().min(1).max(255),
	Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Dispatch = 'nrj8n.f60.dispatch',
	Sync = 'nrj8n.f60.native-sync';
export const CreateBrowserActuationSchema = z
	.object({
		workspaceId: Ref,
		workflowId: Ref,
		executionId: Ref,
		nodeId: Ref,
		profileRef: Ref,
		nativeResumeUrl: z.string().url().max(4096),
		targetPortalUrl: z.string().url().max(2048),
		actuationGoal: z.string().min(5).max(1000),
		initialInput: z.array(z.record(z.string(), z.unknown())).min(1).max(100),
	})
	.strict();
export const UpdateBrowserActuationSchema = SignedR15EventSchema;
export type BrowserProfile = {
	profileRef: string;
	portalOrigin: string;
	pathPrefix: string;
	nativeResumeOrigin: string;
	nativeResumePathPrefix: string;
	mode: 'read-only' | 'human-approved';
	policyRef: string;
	signingKeyId: string;
	approvalKeyId: string;
};
export type BrowserIntent = {
	scope: BrowserScope;
	operationId: string;
	callbackRef: string;
	targetPortalUrl: string;
	actuationGoal: string;
	mode: BrowserProfile['mode'];
	policyRef: string;
	inputDigest: string;
};
export type NativeWaitReceipt = { resumeRef: string; inputDigest: string; status: 'registered' };
export type R15NativeReceipt = {
	operationId: string;
	providerTaskId: string;
	sequence: number;
	checkpointDigest: string;
	eventDigest: string;
	status: 'paused' | 'continued' | 'failed';
	inputDigest: string;
};
export type NativeOutput = { artifact: R15Artifact; data: unknown; encodedBytes: string };
export interface R15Provider {
	lookup(operationId: string): Promise<SignedR15Event | null>;
	start(intent: BrowserIntent): Promise<SignedR15Event>;
	artifact(providerTaskId: string, ref: R15Artifact): Promise<Buffer>;
}
export interface BrowserActuationAuthority {
	authorize(
		p: { tenantId: string; actorId: string },
		scope: BrowserScope,
		action: 'create' | 'read' | 'observe' | 'worker',
	): Promise<boolean>;
	resolveProfile(scope: BrowserScope, ref: string): Promise<BrowserProfile | null>;
	reserveNativeWait(
		scope: BrowserScope,
		operationId: string,
		inputDigest: string,
		profile: BrowserProfile,
		nativeResumeUrl: string,
	): Promise<NativeWaitReceipt>;
	verifyGoal(
		scope: BrowserScope,
		profile: BrowserProfile,
		target: string,
		goal: string,
	): Promise<boolean>;
	provider(scope: BrowserScope, profile: BrowserProfile): Promise<R15Provider | null>;
	eventKey(scope: BrowserScope, profile: BrowserProfile, keyId: string): Promise<KeyObject | null>;
	approvalKey(
		scope: BrowserScope,
		profile: BrowserProfile,
		keyId: string,
	): Promise<KeyObject | null>;
	syncNative(
		scope: BrowserScope,
		request: {
			resumeRef: string;
			operationId: string;
			event: R15Event;
			inputDigest: string;
			initialInput: unknown;
			outputs: NativeOutput[];
		},
	): Promise<R15NativeReceipt>;
}
export class BrowserActuationError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'BrowserActuationError';
	}
}
const denied = () =>
	new BrowserActuationError(
		403,
		'BROWSER_SCOPE_DENIED',
		'Native browser scope or portal policy denied.',
	);
const unavailable = () =>
	new BrowserActuationError(
		503,
		'BROWSER_NATIVE_UNAVAILABLE',
		'Native R15 or wait authority unavailable.',
	);
const conflict = () =>
	new BrowserActuationError(
		409,
		'BROWSER_STATE_CONFLICT',
		'Native browser event or state conflict.',
	);
const json = (v: unknown) => JSON.parse(canonicalNrj8nJson(v)) as Nrj8nJson;
type Row = {
	id: string;
	scope_json: BrowserScope;
	profile_json: BrowserProfile;
	profile_digest: string;
	operation_id: string;
	sealed_intent: string;
	input_digest: string;
	resume_ref: string;
	state_json: R15State;
	version: number;
	status: R15State['status'];
};
type EventRow = {
	sequence: number;
	event_digest: string;
	event_json: SignedR15Event;
	state_json: R15State;
	needs_sync: boolean;
	native_receipt: R15NativeReceipt | null;
};
function seal(value: unknown, key: Buffer, aad: string) {
	const iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', key, iv);
	cipher.setAAD(Buffer.from(aad));
	const bytes = Buffer.concat([cipher.update(canonicalNrj8nJson(value), 'utf8'), cipher.final()]);
	return [iv, cipher.getAuthTag(), bytes].map((b) => b.toString('hex')).join('.');
}
function open(value: string, key: Buffer, aad: string) {
	const parts = value.split('.');
	if (parts.length !== 3 || parts.some((v) => !/^(?:[a-f0-9]{2})+$/.test(v))) throw conflict();
	const [iv, tag, bytes] = parts.map((v) => Buffer.from(v, 'hex')),
		cipher = createDecipheriv('aes-256-gcm', key, iv);
	cipher.setAAD(Buffer.from(aad));
	cipher.setAuthTag(tag);
	return JSON.parse(
		Buffer.concat([cipher.update(bytes), cipher.final()]).toString('utf8'),
	) as unknown;
}
const IntentSchema = z
	.object({
		scope: BrowserScopeSchema,
		operationId: Digest,
		callbackRef: Id,
		targetPortalUrl: z.string().url(),
		actuationGoal: z.string(),
		mode: z.enum(['read-only', 'human-approved']),
		policyRef: Ref,
		inputDigest: Digest,
	})
	.strict();
const SealedSchema = z
	.object({
		intent: IntentSchema,
		initialInput: z.array(z.record(z.string(), z.unknown())).min(1).max(100),
	})
	.strict();
const needsSync = (e: R15Event) =>
	['paused_hitl', 'succeeded', 'failed', 'aborted'].includes(e.data.kind);
export class BrowserActuationService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly tx: Nrj8nMutationCoordinator,
		private readonly authority: BrowserActuationAuthority,
		private readonly encryptionKey: Buffer,
	) {
		if (encryptionKey.length !== 32) throw unavailable();
	}
	private table(db: SqlQueryExecutor, name: string) {
		return qualifyNrj8nTable(db, name);
	}
	private async read(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
		Id.parse(id);
		const r = (
			await db.query<Row>(
				`SELECT * FROM ${this.table(db, 'nrj8n_browser_actuation_r15_f60')} WHERE tenant_id=$1 AND id=$2 ${lock ? 'FOR UPDATE' : ''}`,
				[tenantId, id],
			)
		).rows[0];
		if (
			!r ||
			r.scope_json.tenantId !== tenantId ||
			r.profile_digest !== r15Digest(r.profile_json) ||
			r.status !== r.state_json.status
		)
			throw denied();
		return r;
	}
	private secret(r: Row) {
		const value = SealedSchema.parse(open(r.sealed_intent, this.encryptionKey, r.operation_id));
		if (
			value.intent.operationId !== r.operation_id ||
			value.intent.callbackRef !== r.id ||
			r15Digest(value.intent.scope) !== r15Digest(r.scope_json) ||
			value.intent.inputDigest !== r.input_digest ||
			r15Digest(value.initialInput) !== r.input_digest ||
			value.intent.policyRef !== r.profile_json.policyRef ||
			value.intent.mode !== r.profile_json.mode ||
			validatePortal(
				value.intent.targetPortalUrl,
				r.profile_json.portalOrigin,
				r.profile_json.pathPrefix,
			) !== value.intent.targetPortalUrl
		)
			throw conflict();
		return value;
	}
	private async event(
		db: SqlQueryExecutor,
		p: { tenantId: string; actorId: string },
		id: string,
		kind: string,
		detail: Nrj8nJson,
	) {
		const started = Date.now(),
			event = buildCloudEventEnvelope({
				type: 'com.kestrel.r03.browser_actuation.v1',
				source: '/nrj8n/r15/browser-actuation',
				subject: id,
				tenantId: p.tenantId,
				data: { kind, detail },
			});
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: 'f60:' + id + ':' + kind + ':' + r15Digest(detail),
			topic: 'nrj8n.f60.audit',
			payload: json(event),
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F60',
			entityId: id,
			action: kind,
			latencyMs: Math.max(0, Date.now() - started),
		});
	}
	async create(p: { tenantId: string; actorId: string }, key: string, raw: unknown) {
		Key.parse(key);
		const i = CreateBrowserActuationSchema.parse(raw),
			scope = BrowserScopeSchema.parse({
				tenantId: p.tenantId,
				actorId: p.actorId,
				workspaceId: i.workspaceId,
				workflowId: i.workflowId,
				executionId: i.executionId,
				nodeId: i.nodeId,
			});
		if (!(await this.authority.authorize(p, scope, 'create'))) throw denied();
		const limiter = await new PostgresTenantRateLimiter(this.db, {
			capacity: 120,
			refillPerSecond: 2,
		}).consume(p.tenantId, 'f60:create');
		if (!limiter.allowed)
			throw new BrowserActuationError(
				429,
				'BROWSER_RATE_LIMIT',
				'Native browser request rate exceeded.',
			);
		const profile = await this.authority.resolveProfile(scope, i.profileRef);
		if (!profile || profile.profileRef !== i.profileRef) throw denied();
		const nativeResumeUrl = validatePortal(
				i.nativeResumeUrl,
				profile.nativeResumeOrigin,
				profile.nativeResumePathPrefix,
			),
			target = validatePortal(i.targetPortalUrl, profile.portalOrigin, profile.pathPrefix),
			inputDigest = r15Digest(i.initialInput);
		if (
			Buffer.byteLength(canonicalNrj8nJson(i.initialInput), 'utf8') > 262144 ||
			!(await this.authority.verifyGoal(scope, profile, target, i.actuationGoal))
		)
			throw denied();
		const operationId = r15Digest([
			scope,
			key,
			i.profileRef,
			target,
			r15Digest(i.actuationGoal),
			inputDigest,
			r15Digest(nativeResumeUrl),
		]);
		// Native registration is independently idempotent on exact operation.
		const native = await this.authority.reserveNativeWait(
			scope,
			operationId,
			inputDigest,
			profile,
			nativeResumeUrl,
		);
		if (
			native.status !== 'registered' ||
			native.inputDigest !== inputDigest ||
			!Ref.safeParse(native.resumeRef).success
		)
			throw unavailable();
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f60.create',
				idempotencyKey: key,
				request: json({
					scope,
					profileRef: i.profileRef,
					target,
					goalDigest: r15Digest(i.actuationGoal),
					inputDigest,
					nativeResumeDigest: r15Digest(nativeResumeUrl),
				}),
			},
			async (db) => {
				const id = randomUUID(),
					intent: BrowserIntent = {
						scope,
						operationId,
						callbackRef: id,
						targetPortalUrl: target,
						actuationGoal: i.actuationGoal,
						mode: profile.mode,
						policyRef: profile.policyRef,
						inputDigest,
					};
				await db.query(
					`INSERT INTO ${this.table(db, 'nrj8n_browser_actuation_r15_f60')}(tenant_id,id,scope_json,profile_json,profile_digest,operation_id,sealed_intent,input_digest,resume_ref,state_json,status,version) VALUES($1,$2,$3::jsonb,$4::jsonb,$5,$6,$7,$8,$9,$10::jsonb,'queued',1)`,
					[
						p.tenantId,
						id,
						canonicalNrj8nJson(scope),
						canonicalNrj8nJson(profile),
						r15Digest(profile),
						operationId,
						seal({ intent, initialInput: i.initialInput }, this.encryptionKey, operationId),
						inputDigest,
						native.resumeRef,
						canonicalNrj8nJson(initialR15State()),
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f60:dispatch:' + operationId,
					topic: Dispatch,
					payload: { id },
				});
				await this.event(db, p, id, 'actuation_queued', {
					operationId,
					inputDigest,
					mode: profile.mode,
				});
				return { id, status: 'queued', operationId };
			},
		);
	}
	async getById(p: { tenantId: string; actorId: string }, id: string) {
		const r = await this.read(this.db, p.tenantId, id);
		if (!(await this.authority.authorize(p, r.scope_json, 'read'))) throw denied();
		const pending = (
			await this.db.query<{ count: string }>(
				`SELECT count(*)::text AS count FROM ${this.table(this.db, 'nrj8n_f60_events')} WHERE tenant_id=$1 AND actuation_id=$2 AND needs_sync AND native_receipt IS NULL`,
				[p.tenantId, id],
			)
		).rows[0];
		return {
			id,
			scope: r.scope_json,
			status: r.status,
			version: r.version,
			sequence: r.state_json.sequence,
			checkpointDigest: r.state_json.checkpointDigest,
			artifacts: r.state_json.artifacts,
			pauseId: r.state_json.pauseId,
			challenge: r.state_json.challenge,
			nativePending: Number(pending?.count ?? 0),
		};
	}
	private async verify(r: Row, raw: unknown) {
		const signed = SignedR15EventSchema.parse(raw),
			key = await this.authority.eventKey(r.scope_json, r.profile_json, signed.event.keyId);
		if (!key) throw denied();
		const e = verifyR15Event(signed, r.scope_json, r.operation_id, key),
			approval =
				e.data.kind === 'resumed_hitl'
					? await this.authority.approvalKey(r.scope_json, r.profile_json, e.data.approval.keyId)
					: null;
		return { signed, e, approval: approval ?? undefined };
	}
	private async apply(
		db: SqlQueryExecutor,
		p: { tenantId: string; actorId: string },
		id: string,
		r: Row,
		signed: SignedR15Event,
		e: R15Event,
		approval?: KeyObject,
	) {
		const eventDigest = r15Digest(e),
			table = this.table(db, 'nrj8n_f60_events');
		if (e.sequence <= r.state_json.sequence) {
			const previous = (
				await db.query<{ event_digest: string }>(
					`SELECT event_digest FROM ${table} WHERE tenant_id=$1 AND actuation_id=$2 AND sequence=$3`,
					[p.tenantId, id, e.sequence],
				)
			).rows[0];
			if (!previous || previous.event_digest !== eventDigest) throw conflict();
			return { id, status: r.status, sequence: r.state_json.sequence };
		}
		const next = advanceR15State(r.state_json, e, approval),
			sync = needsSync(e);
		await db.query(
			`INSERT INTO ${table}(tenant_id,actuation_id,sequence,event_id,event_digest,event_json,state_json,needs_sync) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8)`,
			[
				p.tenantId,
				id,
				e.sequence,
				e.id,
				eventDigest,
				canonicalNrj8nJson(signed),
				canonicalNrj8nJson(next),
				sync,
			],
		);
		await db.query(
			`UPDATE ${this.table(db, 'nrj8n_browser_actuation_r15_f60')} SET status=$3,state_json=$4::jsonb,version=version+1 WHERE tenant_id=$1 AND id=$2`,
			[p.tenantId, id, next.status, canonicalNrj8nJson(next)],
		);
		if (sync)
			await new PostgresNrj8nOutbox(db).enqueue({
				tenantId: p.tenantId,
				eventKey: 'f60:sync:' + r.operation_id + ':' + e.sequence,
				topic: Sync,
				payload: { id, sequence: e.sequence },
			});
		await this.event(db, p, id, 'provider_' + e.data.kind, {
			sequence: e.sequence,
			eventDigest,
			checkpointDigest: next.checkpointDigest,
			artifactManifestDigest: e.artifactManifestDigest,
		});
		return { id, status: next.status, sequence: next.sequence };
	}
	async observe(p: { tenantId: string; actorId: string }, id: string, raw: unknown) {
		const r = await this.read(this.db, p.tenantId, id);
		if (!(await this.authority.authorize(p, r.scope_json, 'observe'))) throw denied();
		const { signed, e, approval } = await this.verify(r, raw);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f60.observe',
				idempotencyKey: e.id,
				request: json({ id, eventDigest: r15Digest(e) }),
			},
			async (db) =>
				await this.apply(db, p, id, await this.read(db, p.tenantId, id, true), signed, e, approval),
		);
	}
	async dispatchNext(worker: { tenantId: string; actorId: string }) {
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(worker.tenantId, 1, 120, Dispatch);
		if (!claim) return null;
		try {
			const { id } = z.object({ id: Id }).strict().parse(claim.payload),
				r = await this.read(this.db, worker.tenantId, id);
			if (!(await this.authority.authorize(worker, r.scope_json, 'worker'))) throw denied();
			if (r.status !== 'queued') {
				await box.complete(worker.tenantId, claim.id, claim.leaseId);
				return { id, status: r.status };
			}
			const { intent } = this.secret(r),
				provider = await this.authority.provider(r.scope_json, r.profile_json);
			if (
				!provider ||
				!(await this.authority.verifyGoal(
					r.scope_json,
					r.profile_json,
					intent.targetPortalUrl,
					intent.actuationGoal,
				))
			)
				throw unavailable();
			const raw = (await provider.lookup(r.operation_id)) ?? (await provider.start(intent)),
				{ signed, e, approval } = await this.verify(r, raw);
			if (e.data.kind !== 'accepted' || e.sequence !== 1) throw conflict();
			return (
				await this.tx.execute(
					{
						tenantId: worker.tenantId,
						actorId: worker.actorId,
						operation: 'f60.dispatch-result',
						idempotencyKey: r15Digest([claim.id, claim.leaseId]),
						request: json({ id, eventDigest: r15Digest(e) }),
					},
					async (db) => {
						const result = await this.apply(
							db,
							worker,
							id,
							await this.read(db, worker.tenantId, id, true),
							signed,
							e,
							approval,
						);
						if (
							!(await new PostgresNrj8nOutbox(db).complete(
								worker.tenantId,
								claim.id,
								claim.leaseId,
							))
						)
							throw conflict();
						return result;
					},
				)
			).result;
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
	private async outputs(r: Row, state: R15State) {
		const p = await this.authority.provider(r.scope_json, r.profile_json);
		if (!p || !state.providerTaskId) throw unavailable();
		const outputs: NativeOutput[] = [];
		for (const ref of state.artifacts) {
			const bytes = await p.artifact(state.providerTaskId, ref),
				result = verifyR15Artifact(ref, bytes);
			outputs.push({
				artifact: ref,
				data: result.kind === 'json' ? result.json : result.bytes.toString('base64'),
				encodedBytes: bytes.toString('base64'),
			});
		}
		return outputs;
	}
	async syncNext(worker: { tenantId: string; actorId: string }) {
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(worker.tenantId, 1, 120, Sync);
		if (!claim) return null;
		try {
			const { id, sequence } = z
					.object({ id: Id, sequence: z.number().int().positive() })
					.strict()
					.parse(claim.payload),
				r = await this.read(this.db, worker.tenantId, id);
			if (!(await this.authority.authorize(worker, r.scope_json, 'worker'))) throw denied();
			const table = this.table(this.db, 'nrj8n_f60_events'),
				prior = (
					await this.db.query<{ exists: boolean }>(
						`SELECT EXISTS(SELECT 1 FROM ${table} WHERE tenant_id=$1 AND actuation_id=$2 AND sequence<$3 AND needs_sync AND native_receipt IS NULL) AS exists`,
						[worker.tenantId, id, sequence],
					)
				).rows[0];
			if (prior?.exists) throw conflict();
			const row = (
				await this.db.query<EventRow>(
					`SELECT * FROM ${table} WHERE tenant_id=$1 AND actuation_id=$2 AND sequence=$3 AND needs_sync`,
					[worker.tenantId, id, sequence],
				)
			).rows[0];
			if (!row) throw conflict();
			if (row.native_receipt) {
				await box.complete(worker.tenantId, claim.id, claim.leaseId);
				return { id, status: row.native_receipt.status };
			}
			const { e } = await this.verify(r, row.event_json);
			if (row.event_digest !== r15Digest(e) || row.state_json.eventDigest !== row.event_digest)
				throw conflict();
			const original = this.secret(r),
				outputs = e.data.kind === 'succeeded' ? await this.outputs(r, row.state_json) : [];
			const receipt = await this.authority.syncNative(r.scope_json, {
				resumeRef: r.resume_ref,
				operationId: r.operation_id,
				event: e,
				inputDigest: r.input_digest,
				initialInput: original.initialInput,
				outputs,
			});
			const expected =
				e.data.kind === 'paused_hitl'
					? 'paused'
					: e.data.kind === 'succeeded'
						? 'continued'
						: 'failed';
			if (
				receipt.operationId !== r.operation_id ||
				receipt.providerTaskId !== e.providerTaskId ||
				receipt.sequence !== sequence ||
				receipt.checkpointDigest !== e.checkpointDigest ||
				receipt.eventDigest !== row.event_digest ||
				receipt.inputDigest !== r.input_digest ||
				receipt.status !== expected
			)
				throw unavailable();
			return (
				await this.tx.execute(
					{
						tenantId: worker.tenantId,
						actorId: worker.actorId,
						operation: 'f60.sync-result',
						idempotencyKey: r15Digest([claim.id, claim.leaseId]),
						request: json({ id, receipt }),
					},
					async (db) => {
						const q = await db.query(
							`UPDATE ${this.table(db, 'nrj8n_f60_events')} SET native_receipt=$4::jsonb WHERE tenant_id=$1 AND actuation_id=$2 AND sequence=$3 AND native_receipt IS NULL`,
							[worker.tenantId, id, sequence, canonicalNrj8nJson(receipt)],
						);
						if (
							q.rowCount !== 1 ||
							!(await new PostgresNrj8nOutbox(db).complete(
								worker.tenantId,
								claim.id,
								claim.leaseId,
							))
						)
							throw conflict();
						await this.event(db, worker, id, 'native_' + receipt.status, {
							sequence,
							eventDigest: receipt.eventDigest,
							inputDigest: receipt.inputDigest,
						});
						return { id, status: receipt.status };
					},
				)
			).result;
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
	async artifact(p: { tenantId: string; actorId: string }, id: string, artifactId: string) {
		const r = await this.read(this.db, p.tenantId, id);
		if (!(await this.authority.authorize(p, r.scope_json, 'read'))) throw denied();
		const ref = r.state_json.artifacts.find((a) => a.id === artifactId),
			provider = await this.authority.provider(r.scope_json, r.profile_json);
		if (!ref || !provider || !r.state_json.providerTaskId) throw denied();
		return verifyR15Artifact(ref, await provider.artifact(r.state_json.providerTaskId, ref));
	}
}
