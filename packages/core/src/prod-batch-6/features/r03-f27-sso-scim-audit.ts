import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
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
import {
	mapScimGroupsToRebacTuples,
	appendImmutableAuditEntry,
	verifyAuditChainIntegrity,
	scimDigest,
	SCIM_GENESIS,
	verifyScimSyncReceipt,
	type RebacTuple,
	type ImmutableAuditEntry,
	type ScimSyncBinding,
	type ScimSyncReceipt,
} from './r03-f27-scim-protocol';

export const SSO_SCIM_AUDIT_EVENT_TYPE =
	'com.kestrel.r03.sso_saml_oidc_scim_immutable_audit_log.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Version = z.number().int().min(1).max(2147483646);
function safeHttps(value: string) {
	try {
		const parsed = new URL(value);
		return parsed.protocol === 'https:' && !parsed.username && !parsed.password && !parsed.hash;
	} catch {
		return false;
	}
}
const Endpoint = z.string().max(2048).refine(safeHttps);
export const ScimGroupMappingSchema = z
	.object({ groupId: Ref, role: z.enum(['editor', 'viewer']) })
	.strict();
const NativeSnapshot = z
	.object({
		tenantId: Ref,
		connectionId: Ref,
		snapshotId: Ref,
		sourceVersion: Version,
		protocol: z.enum(['saml2', 'oidc']),
		issuer: Endpoint,
		redirectUri: Endpoint,
		nativeSsoEnabled: z.literal(true),
		nativeScimEnabled: z.literal(true),
		groups: z
			.array(z.object({ groupId: Ref, memberExternalIds: z.array(Ref).max(200) }).strict())
			.max(50),
		members: z
			.array(z.object({ externalId: Ref, userId: Ref, active: z.boolean() }).strict())
			.max(10000),
		mappings: z.array(ScimGroupMappingSchema).max(50),
	})
	.strict();
export const CreateSsoScimSyncSchema = z.object({ connectionId: Ref, snapshotId: Ref }).strict();
export const UpdateSsoScimSyncSchema = z.discriminatedUnion('action', [
	z.object({ action: z.literal('sync'), version: Version, snapshotId: Ref }).strict(),
	z.object({ action: z.literal('suspend'), version: Version }).strict(),
]);
export type CreateSsoScimSyncInput = z.infer<typeof CreateSsoScimSyncSchema>;
export type UpdateSsoScimSyncInput = z.infer<typeof UpdateSsoScimSyncSchema>;
export type VerifiedNativeScimSnapshot = z.infer<typeof NativeSnapshot>;
type Principal = { tenantId: string; actorId: string };
type Action = 'create' | 'sync' | 'suspend' | 'read' | 'dispatch';
type SignedReceipt = { receipt: ScimSyncReceipt; signature: string };
type Lookup = { state: 'absent' } | { state: 'unknown' } | ({ state: 'found' } & SignedReceipt);
export interface SsoScimAuthority {
	authorize(p: Principal, connectionId: string, action: Action): Promise<boolean>;
	authorizeWorker(p: Principal): Promise<boolean>;
	/** Adapt native licensed SAML/OIDC assertion handling, SCIM directory and
	 * R22-approved mapping configuration. Do not parse assertion or trust role
	 * grants in inbound request bodies. Resolve active tenant member IDs. */
	readNativeSnapshot(
		p: Principal,
		connectionId: string,
		snapshotId: string,
	): Promise<VerifiedNativeScimSnapshot | null>;
	/** R22 must atomically replace ONLY the SCIM-managed namespace for this
	 * connection; never remove manual grants or other directory grants. Use
	 * expectedAppliedVersion CAS, durable operation-key idempotency and
	 * authoritative lookup. No blind resend after unknown provider state. */
	canReplaceManagedAtomically(p: Principal, binding: ScimSyncBinding): Promise<boolean>;
	lookup(p: Principal, binding: ScimSyncBinding): Promise<Lookup>;
	replaceManaged(
		p: Principal,
		binding: ScimSyncBinding,
		tuples: readonly RebacTuple[],
	): Promise<SignedReceipt>;
	resolveSigner(p: Principal, keyId: string): Promise<KeyObject | null>;
}
type Connection = Record<string, unknown> & {
	connection_id: string;
	protocol: 'saml2' | 'oidc';
	source_version: number;
	version: number;
	applied_version: number;
	phase: 'pending' | 'active' | 'suspended';
	audit_sequence: number;
	audit_head: string;
};
type Revision = Record<string, unknown> & {
	version: number;
	source_version: number;
	target_phase: 'active' | 'suspended';
	tuple_json: RebacTuple[];
	tuple_digest: string;
	operation_id: string;
	receipt_json: ScimSyncReceipt | null;
	receipt_signature: string | null;
};
type AuditRow = Record<string, unknown> & {
	sequence: number;
	action: string;
	actor_id: string;
	timestamp_ms: string | number;
	details_digest: string;
	previous_hash: string;
	entry_hash: string;
};
export class SsoScimAuditError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'SsoScimAuditError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new SsoScimAuditError(status, code, message);
const connections = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_scim_connections_f27');
const revisions = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_scim_revisions_f27');
const auditTable = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_scim_audit_f27');
async function readConnection(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	return (
		(
			await db.query<Connection>(
				`SELECT * FROM ${connections(db)} WHERE tenant_id=$1 AND connection_id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
}
async function readRevision(db: SqlQueryExecutor, p: Principal, id: string, version: number) {
	const r = (
		await db.query<Revision>(
			`SELECT * FROM ${revisions(db)} WHERE tenant_id=$1 AND connection_id=$2 AND version=$3`,
			[p.tenantId, id, version],
		)
	).rows[0];
	if (!r) throw fail('SCIM_REVISION_MISSING', 'Provisioning revision missing.');
	return r;
}
function dto(c: Connection, r: Revision) {
	return {
		connectionId: c.connection_id,
		protocol: c.protocol,
		sourceVersion: c.source_version,
		version: c.version,
		appliedVersion: c.applied_version,
		phase: c.phase,
		desiredTupleCount: r.tuple_json.length,
		confirmedCurrentTupleCount:
			c.phase === 'active' && c.applied_version === c.version ? r.tuple_json.length : 0,
		receiptDurationMs: r.receipt_json?.durationMs ?? null,
		auditHead: c.audit_head,
		auditSequence: c.audit_sequence,
	};
}
function binding(p: Principal, c: Connection, r: Revision): ScimSyncBinding {
	return {
		tenantId: p.tenantId,
		connectionId: c.connection_id,
		version: r.version,
		expectedAppliedVersion: r.version - 1,
		tupleDigest: r.tuple_digest,
		operationId: r.operation_id,
	};
}
async function appendAudit(
	db: SqlQueryExecutor,
	p: Principal,
	c: Connection,
	action: string,
	detailsDigest: string,
) {
	const now = (
		await db.query<{ ms: string | number }>(
			'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms',
		)
	).rows[0];
	const e = appendImmutableAuditEntry({
		tenantId: p.tenantId,
		connectionId: c.connection_id,
		sequence: c.audit_sequence + 1,
		action,
		actorId: p.actorId,
		timestampMs: Number(now?.ms),
		detailsDigest,
		previousHash: c.audit_head,
	});
	await db.query(
		`INSERT INTO ${auditTable(db)}(tenant_id,connection_id,sequence,action,actor_id,timestamp_ms,details_digest,previous_hash,entry_hash)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		[
			p.tenantId,
			c.connection_id,
			e.sequence,
			e.action,
			e.actorId,
			e.timestampMs,
			e.detailsDigest,
			e.previousHash,
			e.entryHash,
		],
	);
	const saved = await db.query(
		`UPDATE ${connections(db)} SET audit_sequence=$3,audit_head=$4 WHERE tenant_id=$1 AND connection_id=$2 AND audit_sequence=$5 RETURNING connection_id`,
		[p.tenantId, c.connection_id, e.sequence, e.entryHash, c.audit_sequence],
	);
	if (saved.rowCount !== 1) throw fail('SCIM_AUDIT_CONFLICT', 'Audit head advanced.');
	await new PostgresUsageLedgerRepository(db).append({
		tenantId: p.tenantId,
		actorId: p.actorId,
		featureId: 'R03-F27',
		entityId: c.connection_id,
		action,
		latencyMs: 0,
	});
}
export class SsoScimAuditService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: SsoScimAuthority,
	) {}
	private async authorize(p: Principal, id: string, action: Action) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		Ref.parse(id);
		if (!Object.is(await this.authority.authorize(p, id, action), true))
			throw fail('SCIM_ACCESS_DENIED', 'Directory connection access denied.', 403);
	}
	private async plan(p: Principal, id: string, snapshotId: string) {
		const source = NativeSnapshot.parse(await this.authority.readNativeSnapshot(p, id, snapshotId));
		if (
			source.tenantId !== p.tenantId ||
			source.connectionId !== id ||
			source.snapshotId !== snapshotId
		)
			throw fail('SCIM_SOURCE_SCOPE', 'Native directory scope mismatch.', 403);
		const tuples = mapScimGroupsToRebacTuples(
			p.tenantId,
			source.groups,
			source.members,
			source.mappings,
		);
		const digest = scimDigest({
			protocol: source.protocol,
			issuer: source.issuer,
			redirectUri: source.redirectUri,
			sourceVersion: source.sourceVersion,
			tupleDigest: scimDigest(tuples),
		});
		return { source, tuples, digest };
	}
	private async insertRevision(
		db: SqlQueryExecutor,
		p: Principal,
		id: string,
		version: number,
		sourceVersion: number,
		target: 'active' | 'suspended',
		tuples: RebacTuple[],
		snapshotDigest: string,
	) {
		const tupleDigest = scimDigest(tuples),
			operationId = scimDigest(['f27-replace', p.tenantId, id, version, tupleDigest]);
		await db.query(
			`INSERT INTO ${revisions(db)}(tenant_id,connection_id,version,source_version,target_phase,tuple_json,tuple_digest,snapshot_digest,operation_id)
		 VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9)`,
			[
				p.tenantId,
				id,
				version,
				sourceVersion,
				target,
				canonicalNrj8nJson(tuples),
				tupleDigest,
				snapshotDigest,
				operationId,
			],
		);
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: operationId,
			topic: 'nrj8n.scim.apply',
			payload: { connectionId: id, version },
		});
		return { tupleDigest, operationId };
	}
	async create(p: Principal, key: string, raw: unknown) {
		const i = CreateSsoScimSyncSchema.parse(raw);
		await this.authorize(p, i.connectionId, 'create');
		const plan = await this.plan(p, i.connectionId, i.snapshotId);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f27.create',
				idempotencyKey: key,
				request: { ...i, snapshotDigest: plan.digest },
			},
			async (db) => {
				const inserted = await db.query(
					`INSERT INTO ${connections(db)}(tenant_id,connection_id,protocol,source_version,version,applied_version,phase,audit_sequence,audit_head)
			 VALUES($1,$2,$3,$4,1,0,'pending',0,$5) ON CONFLICT DO NOTHING RETURNING connection_id`,
					[
						p.tenantId,
						i.connectionId,
						plan.source.protocol,
						plan.source.sourceVersion,
						SCIM_GENESIS,
					],
				);
				if (inserted.rowCount !== 1)
					throw fail('SCIM_CONNECTION_EXISTS', 'Directory connection already registered.');
				const c = await readConnection(db, p, i.connectionId, true);
				if (!c) throw Error('Connection missing.');
				const r = await this.insertRevision(
					db,
					p,
					i.connectionId,
					1,
					plan.source.sourceVersion,
					'active',
					plan.tuples,
					plan.digest,
				);
				await appendAudit(
					db,
					p,
					c,
					'scim.snapshot',
					scimDigest({ ...r, snapshotDigest: plan.digest }),
				);
				return { connectionId: i.connectionId, version: 1, phase: 'pending' };
			},
		);
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		const i = UpdateSsoScimSyncSchema.parse(raw);
		await this.authorize(p, id, i.action);
		const current = await readConnection(this.db, p, id);
		if (!current) throw fail('SCIM_NOT_FOUND', 'Connection missing.', 404);
		const plan = i.action === 'sync' ? await this.plan(p, id, i.snapshotId) : null;
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f27.update',
				idempotencyKey: key,
				request: { id, ...i, snapshotDigest: plan?.digest ?? null },
			},
			async (db) => {
				const c = await readConnection(db, p, id, true);
				if (!c || c.version !== i.version || c.version >= 2147483646 || c.phase === 'pending')
					throw fail('SCIM_VERSION_CONFLICT', 'Directory revision pending or changed.');
				if (
					plan &&
					(plan.source.sourceVersion <= c.source_version || plan.source.protocol !== c.protocol)
				)
					throw fail('SCIM_SOURCE_STALE', 'Native directory source stale or changed protocol.');
				if (i.action === 'suspend' && c.phase === 'suspended')
					throw fail('SCIM_ALREADY_SUSPENDED', 'Directory already suspended.');
				const version = c.version + 1,
					sourceVersion = plan?.source.sourceVersion ?? c.source_version,
					target = i.action === 'sync' ? 'active' : 'suspended';
				const r = await this.insertRevision(
					db,
					p,
					id,
					version,
					sourceVersion,
					target,
					plan?.tuples ?? [],
					plan?.digest ?? scimDigest(['suspend', id, version]),
				);
				await db.query(
					`UPDATE ${connections(db)} SET version=$3,source_version=$4,phase='pending' WHERE tenant_id=$1 AND connection_id=$2 AND version=$5`,
					[p.tenantId, id, version, sourceVersion, i.version],
				);
				await appendAudit(
					db,
					p,
					c,
					i.action === 'sync' ? 'scim.snapshot' : 'scim.suspend',
					scimDigest({ ...r, target, version }),
				);
				return { connectionId: id, version, phase: 'pending' };
			},
		);
	}
	async getById(p: Principal, id: string) {
		await this.authorize(p, id, 'read');
		const c = await readConnection(this.db, p, id);
		if (!c) return null;
		return dto(c, await readRevision(this.db, p, id, c.version));
	}
	async apply(p: Principal, id: string, version: number) {
		await this.authorize(p, id, 'dispatch');
		Version.parse(version);
		const c = await readConnection(this.db, p, id);
		if (!c) throw fail('SCIM_NOT_FOUND', 'Connection missing.', 404);
		if (c.version !== version) {
			if (c.applied_version >= version) return { connectionId: id, version, alreadyApplied: true };
			throw fail('SCIM_VERSION_CONFLICT', 'Requested revision changed.');
		}
		const r = await readRevision(this.db, p, id, version);
		if (c.phase !== 'pending') return dto(c, r);
		if (c.applied_version !== version - 1 || scimDigest(r.tuple_json) !== r.tuple_digest)
			throw fail('SCIM_REVISION_INVALID', 'Pending tuple scope or revision invalid.');
		const b = binding(p, c, r);
		const prior = await this.authority.lookup(p, b);
		if (prior.state !== 'found' && prior.state !== 'absent')
			throw fail('SCIM_PROVIDER_UNKNOWN', 'R22 replacement status unknown; no blind resend.', 503);
		if (
			prior.state === 'absent' &&
			!Object.is(await this.authority.canReplaceManagedAtomically(p, b), true)
		)
			throw fail('SCIM_PROVIDER_UNSAFE', 'Atomic managed tuple replacement unavailable.', 503);
		const signed =
			prior.state === 'found' ? prior : await this.authority.replaceManaged(p, b, r.tuple_json);
		const signer = await this.authority.resolveSigner(p, signed.receipt.keyId);
		if (!signer) throw fail('SCIM_SIGNER_UNAVAILABLE', 'R22 receipt signer unavailable.', 503);
		try {
			verifyScimSyncReceipt(signed.receipt, b, signed.signature, signer);
		} catch {
			throw fail('SCIM_RECEIPT_INVALID', 'R22 receipt signature or scope invalid.');
		}
		const receiptDigest = scimDigest({ receipt: signed.receipt, signature: signed.signature });
		await this.coordinator.execute(
			{
				...p,
				operation: 'f27.apply',
				idempotencyKey: b.operationId,
				request: { id, version, receiptDigest },
			},
			async (db) => {
				const latest = await readConnection(db, p, id, true);
				if (!latest || latest.version !== version)
					throw fail('SCIM_VERSION_CONFLICT', 'Provisioning version changed.');
				const current = await readRevision(db, p, id, version);
				if (current.receipt_json) {
					if (
						scimDigest({ receipt: current.receipt_json, signature: current.receipt_signature }) !==
						receiptDigest
					)
						throw fail('SCIM_RECEIPT_CONFLICT', 'Provider receipt changed.');
					return { id };
				}
				if (latest.phase !== 'pending' || latest.applied_version !== version - 1)
					throw fail('SCIM_VERSION_CONFLICT', 'Pending revision unavailable.');
				await db.query(
					`UPDATE ${revisions(db)} SET receipt_json=$4::jsonb,receipt_signature=$5 WHERE tenant_id=$1 AND connection_id=$2 AND version=$3 AND receipt_json IS NULL`,
					[p.tenantId, id, version, canonicalNrj8nJson(signed.receipt), signed.signature],
				);
				await db.query(
					`UPDATE ${connections(db)} SET applied_version=$3,phase=$4 WHERE tenant_id=$1 AND connection_id=$2 AND version=$3`,
					[p.tenantId, id, version, current.target_phase],
				);
				await appendAudit(db, p, latest, 'scim.applied', receiptDigest);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: b.operationId + ':applied',
					topic: SSO_SCIM_AUDIT_EVENT_TYPE,
					payload: { connectionId: id, version, receiptDigest },
				});
				return { id };
			},
		);
		const done = await readConnection(this.db, p, id);
		if (!done) throw Error('Connection missing.');
		return dto(done, await readRevision(this.db, p, id, done.version));
	}
	async dispatch(p: Principal) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorizeWorker(p), true))
			throw fail('SCIM_WORKER_DENIED', 'Directory worker access denied.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[event] = await box.claim(p.tenantId, 1, 30, 'nrj8n.scim.apply');
		if (!event) return null;
		try {
			const payload = z
					.object({ connectionId: Ref, version: Version })
					.strict()
					.parse(event.payload),
				result = await this.apply(p, payload.connectionId, payload.version);
			if (!(await box.complete(p.tenantId, event.id, event.leaseId)))
				throw fail('SCIM_LEASE_LOST', 'Directory worker lease expired.');
			return result;
		} catch (e) {
			await box.retry(p.tenantId, event.id, event.leaseId, 5);
			throw e;
		}
	}
	async audit(p: Principal, id: string) {
		await this.authorize(p, id, 'read');
		const c = await readConnection(this.db, p, id);
		if (!c) throw fail('SCIM_NOT_FOUND', 'Connection missing.', 404);
		const rows = await this.db.query<AuditRow>(
			`SELECT * FROM ${auditTable(this.db)} WHERE tenant_id=$1 AND connection_id=$2 ORDER BY sequence LIMIT 10001`,
			[p.tenantId, id],
		);
		if (rows.rows.length > 10000)
			throw fail('SCIM_AUDIT_LIMIT', 'Use the native paginated audit export.');
		const entries: ImmutableAuditEntry[] = rows.rows.map((e) => ({
			tenantId: p.tenantId,
			connectionId: id,
			sequence: e.sequence,
			action: e.action,
			actorId: e.actor_id,
			timestampMs: Number(e.timestamp_ms),
			detailsDigest: e.details_digest,
			previousHash: e.previous_hash,
			entryHash: e.entry_hash,
		}));
		if (
			entries.length !== c.audit_sequence ||
			!verifyAuditChainIntegrity(entries, p.tenantId, id, c.audit_head)
		)
			throw fail('SCIM_AUDIT_CHANGED', 'Audit integrity or consistent head verification failed.');
		return { entries, head: c.audit_head };
	}
}
export { mapScimGroupsToRebacTuples, appendImmutableAuditEntry, verifyAuditChainIntegrity };
