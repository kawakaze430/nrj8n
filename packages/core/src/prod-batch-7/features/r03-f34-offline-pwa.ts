import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalOfflineJson,
	canonicalOfflineMutation,
	validateOfflineMutation,
	type OfflineDraftMutation,
	type OfflineMutationReceipt,
} from 'n8n-workflow';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
export const OFFLINE_PWA_EVENT_TYPE = 'com.kestrel.r03.offline_first_responsive_pwa_push_alerts.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Device = z
	.object({
		tenantId: Ref,
		actorId: Ref,
		workspaceId: Ref,
		deviceRef: Ref,
		deviceRevision: Ref,
		offlineKeyRef: Ref,
	})
	.strict();
const Push = z
	.object({
		tenantId: Ref,
		actorId: Ref,
		workspaceId: Ref,
		deviceRef: Ref,
		pushRef: Ref,
		subscriptionRevision: Ref,
		consentExpiresMs: z.number().int().positive(),
	})
	.strict();
export const CreateOfflinePwaSyncSchema = z
	.object({ workspaceId: Ref, deviceRef: Ref, storageEngine: z.enum(['indexeddb', 'opfs']) })
	.strict();
export const UpdateOfflinePwaSyncSchema = z
	.object({ version: z.number().int().positive(), pushRef: Ref.nullable() })
	.strict();
const Submit = z
	.object({
		mutations: z
			.array(z.object({ mutation: z.unknown(), digest: Hex }).strict())
			.min(1)
			.max(50),
	})
	.strict();
export type VerifiedOfflineDevice = z.infer<typeof Device>;
export type VerifiedPushConsent = z.infer<typeof Push>;
type P = { tenantId: string; actorId: string };
type Row = Record<string, unknown> & {
	id: string;
	actor_id: string;
	workspace_id: string;
	device_ref: string;
	device_json: VerifiedOfflineDevice;
	device_digest: string;
	storage_engine: 'indexeddb' | 'opfs';
	cursor_seq: string | number;
	version: number;
	push_json: VerifiedPushConsent | null;
	push_digest: string | null;
};
type PushBinding = {
	tenantId: string;
	actorId: string;
	deviceId: string;
	pushRef: string;
	operationId: string;
	consentDigest: string;
};
type PushReceipt = PushBinding & { state: 'accepted' | 'expired'; providerReceiptRef: string };
type PushLookup =
	| { state: 'unknown' }
	| { state: 'absent' }
	| { state: 'found'; receipt: PushReceipt };
export interface OfflinePwaAuthority {
	authorize(
		p: P,
		w: string,
		deviceRef: string,
		action: 'register' | 'read' | 'sync' | 'push',
	): Promise<boolean>;
	resolveDevice(p: P, w: string, deviceRef: string): Promise<VerifiedOfflineDevice | null>;
	/** Mutates only the canonical draft owner's database transaction with a
	 * matching expected revision. Never execute workflows, approvals or external I/O. */
	applyDraft(
		db: SqlQueryExecutor,
		p: P,
		device: VerifiedOfflineDevice,
		mutation: OfflineDraftMutation,
	): Promise<{
		tenantId: string;
		actorId: string;
		workspaceId: string;
		deviceRef: string;
		mutationId: string;
		resourceRef: string;
		newRevision: number;
	}>;
	resolvePushConsent(
		p: P,
		device: VerifiedOfflineDevice,
		pushRef: string,
	): Promise<VerifiedPushConsent | null>;
	authorizeWorker(p: P, device: VerifiedOfflineDevice): Promise<boolean>;
	authorizePushWorker(p: P): Promise<boolean>;
	authorizeAlert(p: P, device: VerifiedOfflineDevice, eventRef: string): Promise<boolean>;
	lookupPush(p: P, consent: VerifiedPushConsent, binding: PushBinding): Promise<PushLookup>;
	/** Canonical Web Push owner validates endpoint allowlist/egress and VAPID.
	 * Stable provider submission; accepted is not device delivery. */
	sendPushIdempotent(
		p: P,
		consent: VerifiedPushConsent,
		binding: PushBinding,
		payload: { kind: 'nrj8n-sync'; notificationId: string },
	): Promise<PushReceipt>;
}
export class OfflinePwaError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'OfflinePwaError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new OfflinePwaError(status, code, message);
const digest = (v: unknown) =>
	createHash('sha256').update(canonicalOfflineJson(v), 'utf8').digest('hex');
export function offlineMutationDigest(raw: unknown) {
	return createHash('sha256').update(canonicalOfflineMutation(raw), 'utf8').digest('hex');
}
const devices = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_mobile_sync_cursors_f34'),
	receipts = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f34_mutation_receipts'),
	pushes = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f34_push_receipts');
const topic = 'nrj8n.f34.push';
async function read(db: SqlQueryExecutor, p: P, id: string, lock = false, worker = false) {
	const r = (
		await db.query<Row>(
			`SELECT * FROM ${devices(db)} WHERE tenant_id=$1 AND id=$2${worker ? '' : ' AND actor_id=$3'}${lock ? ' FOR UPDATE' : ''}`,
			worker ? [p.tenantId, id] : [p.tenantId, id, p.actorId],
		)
	).rows[0];
	if (!r) throw fail('PWA_NOT_FOUND', 'Offline device unavailable.', 404);
	return r;
}
function cursor(r: Row) {
	const n = Number(r.cursor_seq);
	if (!Number.isSafeInteger(n) || n < 0)
		throw fail('PWA_CURSOR_CORRUPT', 'Cursor integrity error.', 503);
	return n;
}
export class OfflinePwaService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: OfflinePwaAuthority,
	) {}
	private async allow(p: P, w: string, d: string, action: 'register' | 'read' | 'sync' | 'push') {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, w, d, action), true))
			throw fail('PWA_ACCESS_DENIED', 'Offline device access denied.', 403);
	}
	private async device(p: P, w: string, ref: string) {
		const d = Device.parse(await this.authority.resolveDevice(p, w, ref));
		if (
			d.tenantId !== p.tenantId ||
			d.actorId !== p.actorId ||
			d.workspaceId !== w ||
			d.deviceRef !== ref
		)
			throw fail('PWA_DEVICE_SCOPE', 'Native device registration mismatch.', 403);
		return d;
	}
	private async live(p: P, r: Row, action: 'read' | 'sync' | 'push') {
		await this.allow(p, r.workspace_id, r.device_ref, action);
		const d = await this.device(p, r.workspace_id, r.device_ref);
		if (digest(d) !== r.device_digest)
			throw fail('PWA_DEVICE_CHANGED', 'Device or offline key changed; reauthenticate.', 403);
		return d;
	}
	private async consent(p: P, d: VerifiedOfflineDevice, ref: string) {
		const c = Push.parse(await this.authority.resolvePushConsent(p, d, ref));
		if (
			c.tenantId !== d.tenantId ||
			c.actorId !== d.actorId ||
			c.workspaceId !== d.workspaceId ||
			c.deviceRef !== d.deviceRef ||
			c.pushRef !== ref ||
			c.consentExpiresMs <= Date.now()
		)
			throw fail('PWA_PUSH_SCOPE', 'Verified Web Push consent unavailable.', 403);
		return c;
	}
	async create(p: P, key: string, raw: unknown) {
		const i = CreateOfflinePwaSyncSchema.parse(raw);
		await this.allow(p, i.workspaceId, i.deviceRef, 'register');
		const d = await this.device(p, i.workspaceId, i.deviceRef),
			dd = digest(d);
		return await this.coordinator.execute(
			{ ...p, operation: 'f34.register', idempotencyKey: key, request: { ...i, deviceDigest: dd } },
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${devices(db)}(tenant_id,id,actor_id,workspace_id,device_ref,device_json,device_digest,storage_engine,cursor_seq,version) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,0,1)`,
					[
						p.tenantId,
						id,
						p.actorId,
						i.workspaceId,
						i.deviceRef,
						canonicalNrj8nJson(d),
						dd,
						i.storageEngine,
					],
				);
				return { id, deviceRef: i.deviceRef, cursorSeq: 0, version: 1, pushEnabled: false };
			},
		);
	}
	async submit(p: P, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const input = Submit.parse(raw),
			r = await read(this.db, p, id),
			d = await this.live(p, r, 'sync');
		let batchBytes = 0;
		const list = input.mutations.map((e) => {
			const mutation = validateOfflineMutation(e.mutation);
			batchBytes += Buffer.byteLength(canonicalOfflineMutation(mutation), 'utf8');
			if (batchBytes > 524288)
				throw fail('PWA_BATCH_LIMIT', 'Offline batch byte budget exceeded.', 413);
			if (offlineMutationDigest(mutation) !== e.digest)
				throw fail('PWA_MUTATION_DIGEST', 'Offline mutation digest mismatch.', 400);
			return { mutation, digest: e.digest };
		});
		if (
			new Set(list.map((e) => e.mutation.mutationId)).size !== list.length ||
			list.some((x, i) => i > 0 && x.mutation.sequence !== list[i - 1].mutation.sequence + 1)
		)
			throw fail('PWA_BATCH_ORDER', 'Mutation batch must be contiguous and unique.', 400);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f34.sync',
				idempotencyKey: key,
				request: {
					id,
					deviceDigest: r.device_digest,
					entries: list.map((e) => ({
						sequence: e.mutation.sequence,
						mutationId: e.mutation.mutationId,
						digest: e.digest,
					})),
				},
			},
			async (db) => {
				const current = await read(db, p, id, true);
				if (current.device_digest !== r.device_digest)
					throw fail('PWA_DEVICE_CHANGED', 'Offline key changed.');
				let seq = cursor(current);
				const out: OfflineMutationReceipt[] = [];
				for (const { mutation: m, digest: md } of list) {
					if (m.sequence <= seq) {
						const old = (
							await db.query<{
								mutation_id: string;
								mutation_digest: string;
								new_revision: number | string;
							}>(
								`SELECT mutation_id,mutation_digest,new_revision FROM ${receipts(db)} WHERE tenant_id=$1 AND device_id=$2 AND sequence=$3`,
								[p.tenantId, id, m.sequence],
							)
						).rows[0];
						if (!old || old.mutation_id !== m.mutationId || old.mutation_digest !== md)
							throw fail('PWA_REPLAY_CONFLICT', 'Previously accepted mutation identity changed.');
						out.push({
							sequence: m.sequence,
							mutationId: m.mutationId,
							digest: md,
							newRevision: Number(old.new_revision),
						});
						continue;
					}
					if (m.sequence !== seq + 1)
						throw fail('PWA_CURSOR_GAP', 'Offline cursor gap; fetch authoritative state.');
					const used = await db.query(
						`SELECT sequence FROM ${receipts(db)} WHERE tenant_id=$1 AND device_id=$2 AND mutation_id=$3`,
						[p.tenantId, id, m.mutationId],
					);
					if (used.rows.length)
						throw fail(
							'PWA_MUTATION_REUSED',
							'Mutation identity already used at another sequence.',
						);
					const applied = await this.authority.applyDraft(db, p, d, m);
					if (
						applied.tenantId !== p.tenantId ||
						applied.actorId !== p.actorId ||
						applied.workspaceId !== d.workspaceId ||
						applied.deviceRef !== d.deviceRef ||
						applied.mutationId !== m.mutationId ||
						applied.resourceRef !== m.resourceRef ||
						applied.newRevision !== m.expectedRevision + 1
					)
						throw fail('PWA_DRAFT_SCOPE', 'Native draft revision or scope mismatch.', 403);
					await db.query(
						`INSERT INTO ${receipts(db)}(tenant_id,device_id,sequence,mutation_id,mutation_digest,new_revision) VALUES($1,$2,$3,$4,$5,$6)`,
						[p.tenantId, id, m.sequence, m.mutationId, md, applied.newRevision],
					);
					seq = m.sequence;
					out.push({
						sequence: seq,
						mutationId: m.mutationId,
						digest: md,
						newRevision: applied.newRevision,
					});
					await db.query(
						`UPDATE ${devices(db)} SET cursor_seq=$3,version=version+1 WHERE tenant_id=$1 AND id=$2`,
						[p.tenantId, id, seq],
					);
				}
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F34',
					entityId: id,
					action: 'sync',
					latencyMs: 0,
				});
				return {
					acceptedThrough: out[out.length - 1].sequence,
					serverCursor: seq,
					receipts: out.map((e) => ({ ...e })),
				};
			},
		);
	}
	async update(p: P, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const i = UpdateOfflinePwaSyncSchema.parse(raw),
			r = await read(this.db, p, id),
			d = await this.live(p, r, 'push'),
			c = i.pushRef === null ? null : await this.consent(p, d, i.pushRef),
			pd = c ? digest(c) : null;
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f34.pushConsent',
				idempotencyKey: key,
				request: { id, ...i, pushDigest: pd },
			},
			async (db) => {
				const changed = await db.query(
					`UPDATE ${devices(db)} SET push_json=$3::jsonb,push_digest=$4,version=version+1 WHERE tenant_id=$1 AND id=$2 AND version=$5 RETURNING id`,
					[p.tenantId, id, c ? canonicalNrj8nJson(c) : null, pd, i.version],
				);
				if (changed.rowCount !== 1) throw fail('PWA_VERSION_CONFLICT', 'Device version changed.');
				return { id, version: i.version + 1, pushEnabled: c !== null };
			},
		);
	}
	async queueAlert(p: P, id: string, eventRef: string) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		Id.parse(id);
		Ref.parse(eventRef);
		const r = await read(this.db, p, id, false, true),
			d = r.device_json;
		if (
			!Object.is(await this.authority.authorizeWorker(p, d), true) ||
			!Object.is(await this.authority.authorizeAlert(p, d, eventRef), true)
		)
			throw fail('PWA_ALERT_DENIED', 'Native alert scope denied.', 403);
		if (!r.push_json || !r.push_digest || r.push_json.consentExpiresMs <= Date.now())
			return { queued: false, mode: 'local-only' };
		const alertKey = digest(['f34-alert', p.tenantId, id, eventRef, r.push_digest]);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f34.queueAlert',
				idempotencyKey: alertKey,
				request: { id, eventRef, consentDigest: r.push_digest },
			},
			async (db) => {
				const notificationId = randomUUID();
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: alertKey,
					topic,
					payload: { id, notificationId, consentDigest: r.push_digest },
				});
				return { queued: true, notificationId };
			},
		);
	}
	async dispatchPush(p: P) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorizePushWorker(p), true))
			throw fail('PWA_PUSH_WORKER_DENIED', 'Push worker denied.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 60, topic);
		if (!claim) return null;
		try {
			const i = z
					.object({ id: Id, notificationId: Id, consentDigest: Hex })
					.strict()
					.parse(claim.payload),
				r = await read(this.db, p, i.id, false, true),
				d = r.device_json;
			if (!Object.is(await this.authority.authorizeWorker(p, d), true))
				throw fail('PWA_PUSH_WORKER_DENIED', 'Push worker denied.', 403);
			if (
				!r.push_json ||
				r.push_digest !== i.consentDigest ||
				r.push_json.consentExpiresMs <= Date.now()
			) {
				await box.complete(p.tenantId, claim.id, claim.leaseId);
				return { state: 'consent-expired' };
			}
			const c = await this.consent(p, d, r.push_json.pushRef);
			if (digest(c) !== r.push_digest)
				throw fail('PWA_PUSH_CHANGED', 'Push subscription changed.', 403);
			const b: PushBinding = {
				tenantId: d.tenantId,
				actorId: d.actorId,
				deviceId: r.id,
				pushRef: c.pushRef,
				operationId: digest(['f34-push', claim.eventKey]),
				consentDigest: i.consentDigest,
			};
			const prior = await this.authority.lookupPush(p, c, b);
			if (prior.state === 'unknown')
				throw fail('PWA_PUSH_UNKNOWN', 'Push outcome unknown; local queue still available.', 503);
			const receipt =
				prior.state === 'found'
					? prior.receipt
					: await this.authority.sendPushIdempotent(p, c, b, {
							kind: 'nrj8n-sync',
							notificationId: i.notificationId,
						});
			if (
				Object.keys(b).some((k) => receipt[k as keyof PushBinding] !== b[k as keyof PushBinding]) ||
				!['accepted', 'expired'].includes(receipt.state) ||
				!Ref.safeParse(receipt.providerReceiptRef).success
			)
				throw fail('PWA_PUSH_RECEIPT_SCOPE', 'Native push acknowledgement mismatch.', 403);
			return await this.coordinator.execute(
				{
					...p,
					operation: 'f34.pushReceipt',
					idempotencyKey: digest([claim.id, claim.leaseId]),
					request: { id: r.id, receiptDigest: digest(receipt) },
				},
				async (db) => {
					if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
						throw fail('PWA_PUSH_LEASE_LOST', 'Push lease expired.');
					await db.query(
						`INSERT INTO ${pushes(db)}(tenant_id,device_id,operation_id,receipt_json) VALUES($1,$2,$3,$4::jsonb)`,
						[p.tenantId, r.id, b.operationId, canonicalNrj8nJson(receipt)],
					);
					if (receipt.state === 'expired')
						await db.query(
							`UPDATE ${devices(db)} SET push_json=NULL,push_digest=NULL,version=version+1 WHERE tenant_id=$1 AND id=$2 AND push_digest=$3`,
							[p.tenantId, r.id, i.consentDigest],
						);
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: b.operationId,
						topic: OFFLINE_PWA_EVENT_TYPE,
						payload: { id: r.id, state: receipt.state, deviceDeliveryVerified: false },
					});
					return { state: receipt.state, deviceDeliveryVerified: false };
				},
			);
		} catch (e) {
			await box.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw e;
		}
	}
	async getById(p: P, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.live(p, r, 'read');
		return {
			id,
			deviceRef: r.device_ref,
			cursorSeq: cursor(r),
			version: r.version,
			pushEnabled: r.push_json !== null && r.push_json.consentExpiresMs > Date.now(),
		};
	}
}
