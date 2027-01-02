import { randomUUID, type KeyObject } from 'node:crypto';
import { z } from 'zod';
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
	verifySovereignManifest,
	verifySovereignBundle,
	sovereignDigest,
	verifySovereignReconcile,
	type SovereignManifest,
	type SovereignReader,
	type ReconcileBinding,
	type ReconcileReceipt,
} from './r03-f31-bundle-protocol';
export { validatePinnedOciDigests } from './r03-f31-bundle-protocol';
export const SOVEREIGN_BUNDLE_EVENT_TYPE =
	'com.kestrel.r03.air_gapped_sovereign_docker_helm_bundle.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Sha = z.string().regex(/^[a-f0-9]{40}$/);
export const CreateSovereignBundleSchema = z
	.object({ workspaceId: Ref, bundleRef: Ref, targetRef: Ref })
	.strict();
export const UpdateSovereignBundleSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('reconcile') })
	.strict();
const Target = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		targetRef: Ref,
		clusterRef: Ref,
		namespace: z.string().max(53),
		registry: z.string().max(253),
		scopeRevision: Ref,
		localRegistryOnly: z.literal(true),
	})
	.strict();
export type VerifiedSovereignTarget = z.infer<typeof Target>;
export type CreateSovereignBundleInput = z.infer<typeof CreateSovereignBundleSchema>;
type P = { tenantId: string; actorId: string };
type Signed = { receipt: ReconcileReceipt; signature: string };
type Lookup = { state: 'absent' } | { state: 'unknown' } | ({ state: 'found' } & Signed);
export interface SovereignBundleAuthority {
	authorize(
		p: P,
		w: string,
		bundleRef: string,
		targetRef: string,
		action: 'create' | 'read' | 'verify' | 'reconcile',
	): Promise<boolean>;
	authorizeWorker(p: P): Promise<boolean>;
	readManifest(
		p: P,
		w: string,
		bundleRef: string,
	): Promise<{ manifest: unknown; signature: string; keyId: string }>;
	resolveTarget(p: P, w: string, targetRef: string): Promise<VerifiedSovereignTarget | null>;
	resolveSigner(p: P, keyId: string, purpose: 'bundle' | 'reconcile'): Promise<KeyObject | null>;
	/** Authorized read-only immutable package. Paths select only signed inventory. */
	reader(
		p: P,
		bundleRef: string,
		manifestDigest: string,
		signal?: AbortSignal,
	): Promise<SovereignReader>;
	observeCurrentRevision(p: P, target: VerifiedSovereignTarget): Promise<string | null>;
	lookup(
		p: P,
		target: VerifiedSovereignTarget,
		binding: ReconcileBinding,
		signal?: AbortSignal,
	): Promise<Lookup>;
	/** Native isolated GitOps controller: stable op identity, CAS expected
	 * cluster revision, verified offline import, no public network or blind apply. */
	submitIdempotent(
		p: P,
		target: VerifiedSovereignTarget,
		binding: ReconcileBinding,
		bundleRef: string,
		manifest: SovereignManifest,
		signal?: AbortSignal,
	): Promise<Signed>;
}
type Proof = { manifestDigest: string; files: number; bytes: number; imageCount: number };
type Row = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	bundle_ref: string;
	target_ref: string;
	manifest_json: SovereignManifest;
	manifest_digest: string;
	signature: string;
	signer_key_id: string;
	target_json: VerifiedSovereignTarget;
	target_digest: string;
	state: 'queued' | 'verified' | 'reconcile_pending' | 'reconciled';
	version: number;
	proof_json: Proof | null;
	expected_revision: string | null;
	receipt_json: ReconcileReceipt | null;
	receipt_signature: string | null;
};
export class SovereignBundleError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'SovereignBundleError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new SovereignBundleError(status, code, message);
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_deployment_release_meta_f31');
const verifyTopic = 'nrj8n.f31.verify',
	reconcileTopic = 'nrj8n.f31.reconcile';
async function bounded<T>(work: Promise<T>, signal: AbortSignal) {
	if (signal.aborted) {
		void work.catch(() => {});
		throw fail('SOVEREIGN_DEADLINE', 'Offline worker deadline exceeded.', 503);
	}
	let cancel: () => void = () => {};
	const expired = new Promise<never>((_, reject) => {
		cancel = () => reject(fail('SOVEREIGN_DEADLINE', 'Offline worker deadline exceeded.', 503));
		signal.addEventListener('abort', cancel, { once: true });
	});
	try {
		return await Promise.race([work, expired]);
	} finally {
		signal.removeEventListener('abort', cancel);
	}
}
async function read(db: SqlQueryExecutor, p: P, id: string) {
	const r = (
		await db.query<Row>(`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2`, [p.tenantId, id])
	).rows[0];
	if (!r) throw fail('SOVEREIGN_NOT_FOUND', 'Release unavailable.', 404);
	return r;
}
function binding(p: P, r: Row): ReconcileBinding {
	return {
		tenantId: p.tenantId,
		workspaceId: r.workspace_id,
		releaseId: r.id,
		targetRef: r.target_ref,
		clusterRef: r.target_json.clusterRef,
		manifestDigest: r.manifest_digest,
		gitRevision: r.manifest_json.gitRevision,
		expectedRevision: r.expected_revision,
		operationId: sovereignDigest([
			'f31-op',
			p.tenantId,
			r.id,
			r.manifest_digest,
			r.target_digest,
			r.expected_revision,
		]),
	};
}
export class SovereignBundleService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: SovereignBundleAuthority,
	) {}
	private async allow(
		p: P,
		w: string,
		b: string,
		t: string,
		a: 'create' | 'read' | 'verify' | 'reconcile',
	) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, w, b, t, a), true))
			throw fail('SOVEREIGN_ACCESS_DENIED', 'Release/target access denied.', 403);
	}
	private async target(p: P, w: string, ref: string) {
		const t = Target.parse(await this.authority.resolveTarget(p, w, ref));
		if (t.tenantId !== p.tenantId || t.workspaceId !== w || t.targetRef !== ref)
			throw fail('SOVEREIGN_TARGET_SCOPE', 'Native cluster target scope mismatch.', 403);
		return t;
	}
	private async checkedTarget(p: P, r: Row) {
		const t = await this.target(p, r.workspace_id, r.target_ref);
		if (sovereignDigest(t) !== r.target_digest)
			throw fail('SOVEREIGN_TARGET_CHANGED', 'Cluster scope changed. Re-verify release.');
		return t;
	}
	async create(p: P, key: string, raw: unknown) {
		const i = CreateSovereignBundleSchema.parse(raw);
		await this.allow(p, i.workspaceId, i.bundleRef, i.targetRef, 'create');
		const signed = await this.authority.readManifest(p, i.workspaceId, i.bundleRef),
			keyId = Ref.parse(signed.keyId),
			signer = await this.authority.resolveSigner(p, keyId, 'bundle');
		if (!signer)
			throw fail('SOVEREIGN_SIGNER_UNAVAILABLE', 'Trusted bundle signing key unavailable.', 403);
		const m = verifySovereignManifest(signed.manifest, signed.signature, signer),
			t = await this.target(p, i.workspaceId, i.targetRef);
		if (
			m.tenantId !== p.tenantId ||
			m.workspaceId !== i.workspaceId ||
			m.namespace !== t.namespace ||
			m.registry !== t.registry
		)
			throw fail('SOVEREIGN_BUNDLE_SCOPE', 'Signed manifest does not match target.', 403);
		const md = sovereignDigest(m),
			td = sovereignDigest(t);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f31.create',
				idempotencyKey: key,
				request: { ...i, manifestDigest: md, targetDigest: td },
			},
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${table(db)}(tenant_id,id,workspace_id,bundle_ref,target_ref,manifest_json,manifest_digest,signature,signer_key_id,target_json,target_digest,state,version) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10::jsonb,$11,'queued',1)`,
					[
						p.tenantId,
						id,
						i.workspaceId,
						i.bundleRef,
						i.targetRef,
						canonicalNrj8nJson(m),
						md,
						signed.signature,
						keyId,
						canonicalNrj8nJson(t),
						td,
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: id,
					topic: verifyTopic,
					payload: { id },
				});
				return { id, manifestDigest: md, state: 'queued', version: 1 };
			},
		);
	}
	async verifyNext(p: P) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorizeWorker(p), true))
			throw fail('SOVEREIGN_WORKER_DENIED', 'Bundle worker denied.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 300, verifyTopic);
		if (!claim) return null;
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 270000);
		try {
			const { id } = z.object({ id: Id }).strict().parse(claim.payload),
				r = await read(this.db, p, id);
			await this.allow(p, r.workspace_id, r.bundle_ref, r.target_ref, 'verify');
			await this.checkedTarget(p, r);
			if (r.state !== 'queued') {
				await box.complete(p.tenantId, claim.id, claim.leaseId);
				return { id, state: r.state };
			}
			const signer = await this.authority.resolveSigner(p, r.signer_key_id, 'bundle');
			if (!signer || sovereignDigest(r.manifest_json) !== r.manifest_digest)
				throw fail('SOVEREIGN_MANIFEST_CHANGED', 'Signed release integrity mismatch.', 403);
			const reader = await bounded(
					this.authority.reader(p, r.bundle_ref, r.manifest_digest, controller.signal),
					controller.signal,
				),
				proof = await bounded(
					verifySovereignBundle(r.manifest_json, r.signature, signer, reader, controller.signal),
					controller.signal,
				);
			if (proof.manifestDigest !== r.manifest_digest || controller.signal.aborted)
				throw fail('SOVEREIGN_VERIFY_FAILED', 'Package proof incomplete.');
			await this.allow(p, r.workspace_id, r.bundle_ref, r.target_ref, 'verify');
			await this.checkedTarget(p, r);
			return await this.coordinator.execute(
				{
					...p,
					operation: 'f31.verified',
					idempotencyKey: sovereignDigest([claim.id, claim.leaseId]),
					request: { id, manifestDigest: r.manifest_digest },
				},
				async (db) => {
					if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
						throw fail('SOVEREIGN_LEASE_LOST', 'Verification lease lost.');
					const changed = await db.query(
						`UPDATE ${table(db)} SET state='verified',version=version+1,proof_json=$3::jsonb WHERE tenant_id=$1 AND id=$2 AND state='queued' RETURNING id`,
						[p.tenantId, id, canonicalNrj8nJson(proof)],
					);
					if (changed.rowCount !== 1)
						throw fail('SOVEREIGN_STATE_CHANGED', 'Bundle state changed.');
					return { id, state: 'verified', proof };
				},
			);
		} catch (e) {
			await box.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw e;
		} finally {
			clearTimeout(timer);
			controller.abort();
		}
	}
	async update(p: P, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const i = UpdateSovereignBundleSchema.parse(raw),
			r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.bundle_ref, r.target_ref, 'reconcile');
		const t = await this.checkedTarget(p, r);
		const expected = Sha.nullable().parse(await this.authority.observeCurrentRevision(p, t));
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f31.request',
				idempotencyKey: key,
				request: { id, version: i.version, action: i.action },
			},
			async (db) => {
				const changed = await db.query(
					`UPDATE ${table(db)} SET state='reconcile_pending',version=version+1,expected_revision=$4 WHERE tenant_id=$1 AND id=$2 AND version=$3 AND state='verified' RETURNING id`,
					[p.tenantId, id, i.version, expected],
				);
				if (changed.rowCount !== 1)
					throw fail('SOVEREIGN_NOT_VERIFIED', 'Verified release or expected version unavailable.');
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: id + ':apply',
					topic: reconcileTopic,
					payload: { id },
				});
				return { id, state: 'reconcile_pending', version: i.version + 1 };
			},
		);
	}
	async reconcileNext(p: P) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorizeWorker(p), true))
			throw fail('SOVEREIGN_WORKER_DENIED', 'Reconcile worker denied.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 180, reconcileTopic);
		if (!claim) return null;
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 150000);
		try {
			const { id } = z.object({ id: Id }).strict().parse(claim.payload),
				r = await read(this.db, p, id);
			await this.allow(p, r.workspace_id, r.bundle_ref, r.target_ref, 'reconcile');
			const t = await this.checkedTarget(p, r);
			if (r.state === 'reconciled') {
				await box.complete(p.tenantId, claim.id, claim.leaseId);
				return { id, state: r.state };
			}
			if (
				r.state !== 'reconcile_pending' ||
				!r.proof_json ||
				r.proof_json.manifestDigest !== r.manifest_digest
			)
				throw fail('SOVEREIGN_NOT_VERIFIED', 'No byte-verified package.');
			const b = binding(p, r),
				prior = await bounded(this.authority.lookup(p, t, b, controller.signal), controller.signal);
			if (prior.state !== 'found' && prior.state !== 'absent')
				throw fail('SOVEREIGN_RECONCILER_UNKNOWN', 'Cluster outcome unknown; no blind apply.', 503);
			const signed =
				prior.state === 'found'
					? prior
					: await bounded(
							this.authority.submitIdempotent(
								p,
								t,
								b,
								r.bundle_ref,
								r.manifest_json,
								controller.signal,
							),
							controller.signal,
						);
			const signer = await this.authority.resolveSigner(p, signed.receipt.keyId, 'reconcile');
			if (!signer)
				throw fail('SOVEREIGN_SIGNER_UNAVAILABLE', 'Trusted reconciler key unavailable.', 403);
			verifySovereignReconcile(
				signed.receipt,
				b,
				r.manifest_json.images.map((i) => i.digest),
				signed.signature,
				signer,
			);
			return await this.coordinator.execute(
				{
					...p,
					operation: 'f31.reconciled',
					idempotencyKey: sovereignDigest([claim.id, claim.leaseId]),
					request: { id, receiptDigest: sovereignDigest(signed) },
				},
				async (db) => {
					if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
						throw fail('SOVEREIGN_LEASE_LOST', 'Reconcile lease lost.');
					const changed = await db.query(
						`UPDATE ${table(db)} SET state='reconciled',version=version+1,receipt_json=$3::jsonb,receipt_signature=$4 WHERE tenant_id=$1 AND id=$2 AND state='reconcile_pending' RETURNING id`,
						[p.tenantId, id, canonicalNrj8nJson(signed.receipt), signed.signature],
					);
					if (changed.rowCount !== 1)
						throw fail('SOVEREIGN_STATE_CHANGED', 'Release state changed.');
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: id + ':reconciled',
						topic: SOVEREIGN_BUNDLE_EVENT_TYPE,
						payload: {
							id,
							manifestDigest: r.manifest_digest,
							gitRevision: r.manifest_json.gitRevision,
							bootSeconds: signed.receipt.bootSeconds,
						},
					});
					await new PostgresUsageLedgerRepository(db).append({
						tenantId: p.tenantId,
						actorId: p.actorId,
						featureId: 'R03-F31',
						entityId: id,
						action: 'reconciled',
						latencyMs: Math.round(signed.receipt.bootSeconds * 1000),
					});
					return { id, state: 'reconciled', bootSeconds: signed.receipt.bootSeconds };
				},
			);
		} catch (e) {
			await box.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw e;
		} finally {
			clearTimeout(timer);
			controller.abort();
		}
	}
	async getById(p: P, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.bundle_ref, r.target_ref, 'read');
		return {
			id,
			state: r.state,
			version: r.version,
			manifestDigest: r.manifest_digest,
			proof: r.proof_json,
			expectedRevision: r.expected_revision,
			bootSeconds: r.receipt_json?.bootSeconds ?? null,
		};
	}
}
