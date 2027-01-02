import { randomUUID } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	type Nrj8nJson,
	type MutationResult,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { buildCloudEventEnvelope } from '../../prod-batch-1/shared/resilience-and-crypto';
import {
	FEDERATION_CAPABILITIES,
	federationDigest,
	verifyFederationListing,
	verifyFederationAcceptance,
	verifyFederationApproval,
	negotiateAccess,
	safeFederationCatalog,
	type FederationListing,
	type FederationAcceptance,
	type FederationApproval,
	type FederationAccessRequest,
	type NegotiatedCapability,
	type SignedFederation,
	type FederationCapability,
} from './r03-f37-federation-protocol';

export const FEDERATED_SHARING_EVENT_TYPE =
	'com.kestrel.r03.cross_org_federated_sharing_data_marketplace.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Signature = z.string().regex(/^[a-f0-9]{128}$/),
	Time = z.number().int().positive(),
	Cap = z.enum(FEDERATION_CAPABILITIES);
const Capability = z
	.object({
		capability: Cap,
		versions: z.array(z.number().int().positive()).min(1).max(8),
		maxUnits: z.number().int().min(1).max(10000),
	})
	.strict();
const SignedListing = z
	.object({
		body: z
			.object({
				ownerTenantId: Ref,
				workspaceId: Ref,
				listingId: Ref,
				revision: z.number().int().positive(),
				title: z.string().min(1).max(128),
				summary: z.string().min(1).max(1024),
				schemaDigest: Digest,
				resourceRef: Ref,
				pricingRef: Ref.nullable(),
				allowedPartnerTenantIds: z.array(Ref).min(1).max(100),
				capabilities: z.array(Capability).min(1).max(5),
				issuedAtMs: Time,
				expiresAtMs: Time,
				keyId: Ref,
			})
			.strict(),
		signature: Signature,
	})
	.strict();
const SignedAcceptance = z
	.object({
		body: z
			.object({
				ownerTenantId: Ref,
				partnerTenantId: Ref,
				partnerWorkspaceId: Ref,
				listingId: Ref,
				listingDigest: Digest,
				nonce: Digest,
				capabilities: z.array(Capability).min(1).max(5),
				issuedAtMs: Time,
				expiresAtMs: Time,
				keyId: Ref,
			})
			.strict(),
		signature: Signature,
	})
	.strict();
const SignedApproval = z
	.object({
		body: z
			.object({
				tenantId: Ref,
				workspaceId: Ref,
				actorId: Ref,
				decisionId: Ref,
				purpose: z.enum(['publish-listing', 'accept-link', 'request-access']),
				bindingDigest: Digest,
				issuedAtMs: Time,
				expiresAtMs: Time,
				keyId: Ref,
			})
			.strict(),
		signature: Signature,
	})
	.strict();
export const CreateFederationLinkSchema = z
	.object({ acceptance: SignedAcceptance, approval: SignedApproval })
	.strict();
export const PublishFederationListingSchema = z
	.object({ listing: SignedListing, approval: SignedApproval })
	.strict();
export const UpdateFederationLinkSchema = z
	.object({ version: z.number().int().positive(), status: z.enum(['suspended', 'revoked']) })
	.strict();
export const RequestFederationAccessSchema = z
	.object({
		request: z
			.object({
				linkId: Ref,
				capability: Cap,
				units: z.number().int().min(1).max(10000),
				inputDigest: Digest,
				operationRef: Ref,
			})
			.strict(),
		approval: SignedApproval,
	})
	.strict();
const MarketScope = z.object({ ownerTenantId: Ref, listingId: Ref }).strict();
const LinkScope = MarketScope.extend({ linkId: z.string().uuid() }).strict();
type Principal = { tenantId: string; actorId: string };
type MarketScope = z.infer<typeof MarketScope>;
type LinkScope = z.infer<typeof LinkScope>;
type Action =
	| 'publish'
	| 'catalog'
	| 'accept'
	| 'read-link'
	| 'revoke'
	| 'request-access'
	| 'consume-access';
type KeyResolution = { state: 'key'; key: KeyObject } | { state: 'unavailable' | 'denied' };
type ConsentState = 'valid' | 'revoked' | 'unavailable';
export interface FederationAuthority {
	authorize(
		principal: Principal,
		scope: MarketScope,
		action: Action,
		partnerTenantId?: string,
	): Promise<boolean>;
	resolveSigner(
		tenantId: string,
		workspaceId: string,
		keyId: string,
		purpose: 'publisher' | 'partner' | 'approval',
	): Promise<KeyResolution>;
	checkApproval(
		tenantId: string,
		workspaceId: string,
		decisionId: string,
		bindingDigest: string,
	): Promise<ConsentState>;
	/** R08 and native owner-side authorization. Returned opaque grant cannot be
	 * supplied by a caller; provider executes only after a current validation. */
	resolveAccessGrant(
		principal: Principal,
		listing: FederationListing,
		acceptance: FederationAcceptance,
		request: FederationAccessRequest,
		bindingDigest: string,
	): Promise<
		| { state: 'allowed'; grantRef: string; expiresAtMs: number }
		| { state: 'denied' | 'unavailable' }
	>;
	verifyAccessGrant(grantRef: string, bindingDigest: string): Promise<ConsentState>;
}
export class FederatedSharingError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'FederatedSharingError';
	}
}
const denied = () =>
	new FederatedSharingError(404, 'FEDERATION_SCOPE_DENIED', 'Federation resource unavailable.');
const unavailable = () =>
	new FederatedSharingError(
		503,
		'FEDERATION_AUTHORITY_UNAVAILABLE',
		'Native federation consent or credential authority unavailable.',
	);
const conflict = (message: string) =>
	new FederatedSharingError(409, 'FEDERATION_CONFLICT', message);
const asJson = (v: unknown) => JSON.parse(canonicalNrj8nJson(v)) as Nrj8nJson;
type ListingRow = {
	body: FederationListing;
	signature: string;
	digest: string;
	approval: FederationApproval;
	approval_signature: string;
	published_at_ms: string;
	status: 'active' | 'revoked';
	current_revision: number;
};
type LinkRow = {
	id: string;
	owner_tenant_id: string;
	partner_tenant_id: string;
	listing_id: string;
	listing_digest: string;
	acceptance: FederationAcceptance;
	acceptance_signature: string;
	approval: FederationApproval;
	approval_signature: string;
	capabilities: NegotiatedCapability[];
	status: 'active' | 'suspended' | 'revoked';
	version: number;
	expires_at_ms: string;
};
type TicketRow = {
	id: string;
	link_id: string;
	request: FederationAccessRequest;
	binding_digest: string;
	approval: FederationApproval;
	approval_signature: string;
	grant_ref: string;
	expires_at_ms: string;
	status: 'queued' | 'consumed';
};
export class FederatedSharingService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly tx: Nrj8nMutationCoordinator,
		private readonly authority: FederationAuthority,
	) {}
	private async permit(p: Principal, s: MarketScope, a: Action, partnerTenantId?: string) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		MarketScope.parse(s);
		if (!(await this.authority.authorize(p, s, a, partnerTenantId))) throw denied();
	}
	private async clock(db: SqlQueryExecutor) {
		const r = (
			await db.query<{ now_ms: string }>(
				`SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint::text AS now_ms`,
			)
		).rows[0];
		const n = Number(r?.now_ms);
		if (!Number.isSafeInteger(n) || n <= 0) throw Error('Database clock unavailable.');
		return n;
	}
	private async signer(
		tenantId: string,
		workspaceId: string,
		keyId: string,
		purpose: 'publisher' | 'partner' | 'approval',
	) {
		const r = await this.authority.resolveSigner(tenantId, workspaceId, keyId, purpose);
		if (r.state === 'unavailable') throw unavailable();
		if (r.state !== 'key') throw denied();
		return r.key;
	}
	private async approval(
		p: Principal,
		workspaceId: string,
		purpose: FederationApproval['purpose'],
		bindingDigest: string,
		signed: SignedFederation<FederationApproval>,
		now: number,
	) {
		const key = await this.signer(p.tenantId, workspaceId, signed.body.keyId, 'approval');
		verifyFederationApproval(
			signed,
			{ tenantId: p.tenantId, workspaceId, actorId: p.actorId, purpose, bindingDigest },
			now,
			key,
		);
		await this.checkConsent(signed.body);
	}
	private async checkConsent(a: FederationApproval) {
		const state = await this.authority.checkApproval(
			a.tenantId,
			a.workspaceId,
			a.decisionId,
			a.bindingDigest,
		);
		if (state === 'unavailable') throw unavailable();
		if (state !== 'valid') throw denied();
	}
	private async current(db: SqlQueryExecutor, s: MarketScope, lock = false) {
		const head = qualifyNrj8nTable(db, 'nrj8n_f37_listing_heads'),
			listing = qualifyNrj8nTable(db, 'nrj8n_f37_listings');
		const row = (
			await db.query<ListingRow>(
				`SELECT l.body,l.signature,l.digest,l.approval,l.approval_signature,l.published_at_ms::text,h.status,h.current_revision FROM ${head} h JOIN ${listing} l ON l.owner_tenant_id=h.owner_tenant_id AND l.listing_id=h.listing_id AND l.revision=h.current_revision WHERE h.owner_tenant_id=$1 AND h.listing_id=$2 ${lock ? 'FOR UPDATE OF h' : ''}`,
				[s.ownerTenantId, s.listingId],
			)
		).rows[0];
		if (
			!row ||
			row.status !== 'active' ||
			row.body.ownerTenantId !== s.ownerTenantId ||
			row.body.listingId !== s.listingId ||
			row.body.revision !== row.current_revision ||
			federationDigest(row.body) !== row.digest
		)
			throw denied();
		return row;
	}
	private async liveListing(row: ListingRow, now: number) {
		const key = await this.signer(
			row.body.ownerTenantId,
			row.body.workspaceId,
			row.body.keyId,
			'publisher',
		);
		verifyFederationListing({ body: row.body, signature: row.signature }, now, key);
		await this.checkConsent(row.approval);
	}
	private async event(
		db: SqlQueryExecutor,
		p: Principal,
		entity: string,
		kind: string,
		data: Nrj8nJson,
		started: number,
	) {
		const binding = federationDigest([p.tenantId, entity, kind, data]);
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: 'f37:' + binding,
			topic: FEDERATED_SHARING_EVENT_TYPE,
			payload: asJson(
				buildCloudEventEnvelope({
					type: FEDERATED_SHARING_EVENT_TYPE,
					source: '/nrj8n/enterprise/federation',
					subject: entity,
					tenantId: p.tenantId,
					data: { kind, detail: data },
				}),
			),
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F37',
			entityId: entity,
			action: kind,
			latencyMs: Math.max(0, Date.now() - started),
		});
	}
	async publish(
		p: Principal,
		idempotencyKey: string,
		raw: unknown,
	): Promise<MutationResult<{ listingId: string; digest: string; revision: number }>> {
		const input = PublishFederationListingSchema.parse(raw),
			l = input.listing.body,
			s = { ownerTenantId: l.ownerTenantId, listingId: l.listingId },
			digest = federationDigest(l);
		if (p.tenantId !== l.ownerTenantId) throw denied();
		await this.permit(p, s, 'publish');
		const key = await this.signer(p.tenantId, l.workspaceId, l.keyId, 'publisher'),
			now = await this.clock(this.db);
		verifyFederationListing(input.listing, now, key);
		await this.approval(p, l.workspaceId, 'publish-listing', digest, input.approval, now);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f37.publish',
				idempotencyKey,
				request: asJson(input),
			},
			async (db) => {
				const started = Date.now(),
					head = qualifyNrj8nTable(db, 'nrj8n_f37_listing_heads'),
					table = qualifyNrj8nTable(db, 'nrj8n_f37_listings');
				const row = (
					await db.query<{ current_revision: number; status: string; workspace_id: string }>(
						`SELECT current_revision,status,workspace_id FROM ${head} WHERE owner_tenant_id=$1 AND listing_id=$2 FOR UPDATE`,
						[p.tenantId, l.listingId],
					)
				).rows[0];
				if (!row) {
					if (l.revision !== 1) throw conflict('First listing revision must be 1.');
					await db.query(
						`INSERT INTO ${head}(owner_tenant_id,listing_id,workspace_id,current_revision,status) VALUES($1,$2,$3,1,'active')`,
						[p.tenantId, l.listingId, l.workspaceId],
					);
				} else if (
					row.status !== 'active' ||
					row.workspace_id !== l.workspaceId ||
					l.revision !== row.current_revision + 1
				)
					throw conflict('Listing revision or ownership conflict.');
				await db.query(
					`INSERT INTO ${table}(owner_tenant_id,listing_id,revision,digest,body,signature,approval,approval_signature,published_at_ms) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7::jsonb,$8,$9)`,
					[
						p.tenantId,
						l.listingId,
						l.revision,
						digest,
						canonicalNrj8nJson(l),
						input.listing.signature,
						canonicalNrj8nJson(input.approval.body),
						input.approval.signature,
						await this.clock(db),
					],
				);
				if (row)
					await db.query(
						`UPDATE ${head} SET current_revision=$3 WHERE owner_tenant_id=$1 AND listing_id=$2`,
						[p.tenantId, l.listingId, l.revision],
					);
				await this.event(
					db,
					p,
					l.listingId,
					'listing_published',
					{ digest, revision: l.revision },
					started,
				);
				return { listingId: l.listingId, digest, revision: l.revision };
			},
		);
	}
	async catalog(p: Principal, raw: unknown) {
		const s = MarketScope.parse(raw);
		await this.permit(p, s, 'catalog', p.tenantId);
		const row = await this.current(this.db, s),
			now = await this.clock(this.db);
		if (p.tenantId !== s.ownerTenantId && !row.body.allowedPartnerTenantIds.includes(p.tenantId))
			throw denied();
		const [signer, consent] = await Promise.all([
			this.authority.resolveSigner(
				row.body.ownerTenantId,
				row.body.workspaceId,
				row.body.keyId,
				'publisher',
			),
			this.authority.checkApproval(
				row.approval.tenantId,
				row.approval.workspaceId,
				row.approval.decisionId,
				row.approval.bindingDigest,
			),
		]);
		if (signer.state === 'denied' || consent === 'revoked' || row.body.expiresAtMs <= now)
			throw denied();
		if (signer.state === 'key')
			verifyFederationListing({ body: row.body, signature: row.signature }, now, signer.key);
		const degradedFallbackUsed = signer.state === 'unavailable' || consent === 'unavailable';
		if (degradedFallbackUsed && now - Number(row.published_at_ms) > 300000) throw unavailable();
		// Re-read to prevent returning a locally revoked or superseded catalog after authority I/O.
		if ((await this.current(this.db, s)).digest !== row.digest)
			throw conflict('Listing changed during catalog read.');
		return { ...safeFederationCatalog(row.body), degradedFallbackUsed };
	}
	async create(
		p: Principal,
		idempotencyKey: string,
		raw: unknown,
	): Promise<
		MutationResult<{ id: string; capabilities: NegotiatedCapability[]; negotiationMs: number }>
	> {
		const input = CreateFederationLinkSchema.parse(raw),
			a = input.acceptance.body,
			s = { ownerTenantId: a.ownerTenantId, listingId: a.listingId };
		if (p.tenantId !== a.partnerTenantId) throw denied();
		await this.permit(p, s, 'accept', p.tenantId);
		const listing = await this.current(this.db, s),
			now = await this.clock(this.db);
		await this.liveListing(listing, now);
		const key = await this.signer(p.tenantId, a.partnerWorkspaceId, a.keyId, 'partner');
		const start = performance.now(),
			caps = verifyFederationAcceptance(input.acceptance, listing.body, now, key),
			negotiationMs = performance.now() - start;
		await this.approval(
			p,
			a.partnerWorkspaceId,
			'accept-link',
			federationDigest(a),
			input.approval,
			now,
		);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f37.accept',
				idempotencyKey,
				request: asJson(input),
			},
			async (db) => {
				const started = Date.now(),
					current = await this.current(db, s, true);
				if (current.digest !== a.listingDigest || a.expiresAtMs <= (await this.clock(db)))
					throw conflict('Listing changed or acceptance expired.');
				const table = qualifyNrj8nTable(db, 'nrj8n_ecosystem_federation_links_f37'),
					id = randomUUID();
				const inserted = await db.query(
					`INSERT INTO ${table}(id,owner_tenant_id,partner_tenant_id,listing_id,listing_digest,nonce,acceptance,acceptance_signature,approval,approval_signature,capabilities,status,version,expires_at_ms,negotiation_ms) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9::jsonb,$10,$11::jsonb,'active',1,$12,$13) ON CONFLICT(owner_tenant_id,partner_tenant_id,nonce) DO NOTHING RETURNING id`,
					[
						id,
						a.ownerTenantId,
						a.partnerTenantId,
						a.listingId,
						a.listingDigest,
						a.nonce,
						canonicalNrj8nJson(a),
						input.acceptance.signature,
						canonicalNrj8nJson(input.approval.body),
						input.approval.signature,
						canonicalNrj8nJson(caps),
						a.expiresAtMs,
						negotiationMs,
					],
				);
				if (inserted.rowCount !== 1) throw conflict('Federation acceptance nonce already used.');
				await this.event(
					db,
					p,
					id,
					'link_accepted',
					{
						listingDigest: a.listingDigest,
						capabilities: asJson(caps),
						negotiationMs,
						localNegotiationTargetMet: negotiationMs < 50,
					},
					started,
				);
				return { id, capabilities: caps, negotiationMs };
			},
		);
	}
	private async link(db: SqlQueryExecutor, s: LinkScope, lock = false) {
		const table = qualifyNrj8nTable(db, 'nrj8n_ecosystem_federation_links_f37');
		const row = (
			await db.query<LinkRow>(
				`SELECT *,expires_at_ms::text FROM ${table} WHERE id=$1 AND owner_tenant_id=$2 AND listing_id=$3 ${lock ? 'FOR UPDATE' : ''}`,
				[s.linkId, s.ownerTenantId, s.listingId],
			)
		).rows[0];
		if (!row) throw denied();
		return row;
	}
	private async active(db: SqlQueryExecutor, s: LinkScope, lock = false) {
		const listing = await this.current(db, s, lock),
			link = await this.link(db, s, lock),
			now = await this.clock(db);
		if (
			link.status !== 'active' ||
			link.listing_digest !== listing.digest ||
			Number(link.expires_at_ms) <= now
		)
			throw denied();
		return { listing, link, now };
	}
	private async liveLink(row: LinkRow, listing: ListingRow, now: number) {
		await this.liveListing(listing, now);
		const a = row.acceptance,
			key = await this.signer(a.partnerTenantId, a.partnerWorkspaceId, a.keyId, 'partner');
		const capabilities = verifyFederationAcceptance(
			{ body: a, signature: row.acceptance_signature },
			listing.body,
			now,
			key,
		);
		if (federationDigest(capabilities) !== federationDigest(row.capabilities))
			throw conflict('Stored negotiated capabilities changed.');
		await this.checkConsent(row.approval);
	}
	async getById(p: Principal, raw: unknown) {
		const s = LinkScope.parse(raw);
		await this.permit(
			p,
			{ ownerTenantId: s.ownerTenantId, listingId: s.listingId },
			'read-link',
			p.tenantId,
		);
		const row = await this.link(this.db, s);
		if (p.tenantId !== row.owner_tenant_id && p.tenantId !== row.partner_tenant_id) throw denied();
		let current = false;
		try {
			const active = await this.active(this.db, s);
			await this.liveLink(active.link, active.listing, active.now);
			current = true;
		} catch {
			/* No capability use is authorized by this metadata response. */
		}
		return {
			id: row.id,
			status: row.status,
			usable: current,
			version: row.version,
			expiresAtMs: Number(row.expires_at_ms),
			capabilities: row.capabilities,
			listingDigest: row.listing_digest,
		};
	}
	async update(
		p: Principal,
		idempotencyKey: string,
		rawScope: unknown,
		raw: unknown,
	): Promise<MutationResult<{ id: string; status: 'suspended' | 'revoked'; version: number }>> {
		const s = LinkScope.parse(rawScope),
			i = UpdateFederationLinkSchema.parse(raw);
		await this.permit(
			p,
			{ ownerTenantId: s.ownerTenantId, listingId: s.listingId },
			'revoke',
			p.tenantId,
		);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f37.revoke-link',
				idempotencyKey,
				request: asJson({ s, i }),
			},
			async (db) => {
				const started = Date.now(),
					row = await this.link(db, s, true);
				if (p.tenantId !== row.owner_tenant_id && p.tenantId !== row.partner_tenant_id)
					throw denied();
				if (row.version !== i.version || row.status === 'revoked' || row.status === i.status)
					throw conflict('Link state or version conflict.');
				await db.query(
					`UPDATE ${qualifyNrj8nTable(db, 'nrj8n_ecosystem_federation_links_f37')} SET status=$2,version=version+1 WHERE id=$1`,
					[row.id, i.status],
				);
				await this.event(db, p, row.id, 'link_' + i.status, { version: row.version + 1 }, started);
				return { id: row.id, status: i.status, version: row.version + 1 };
			},
		);
	}
	async revokeListing(
		p: Principal,
		idempotencyKey: string,
		raw: unknown,
	): Promise<MutationResult<{ listingId: string; status: 'revoked' }>> {
		const s = MarketScope.parse(raw);
		if (p.tenantId !== s.ownerTenantId) throw denied();
		await this.permit(p, s, 'revoke', p.tenantId);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f37.revoke-listing',
				idempotencyKey,
				request: asJson(s),
			},
			async (db) => {
				const started = Date.now();
				await this.current(db, s, true);
				await db.query(
					`UPDATE ${qualifyNrj8nTable(db, 'nrj8n_f37_listing_heads')} SET status='revoked' WHERE owner_tenant_id=$1 AND listing_id=$2`,
					[s.ownerTenantId, s.listingId],
				);
				await this.event(db, p, s.listingId, 'listing_revoked', {}, started);
				return { listingId: s.listingId, status: 'revoked' };
			},
		);
	}
	async requestAccess(
		p: Principal,
		idempotencyKey: string,
		rawScope: unknown,
		raw: unknown,
	): Promise<MutationResult<{ ticketId: string; expiresAtMs: number; status: 'queued' }>> {
		const s = LinkScope.parse(rawScope),
			i = RequestFederationAccessSchema.parse(raw),
			r = i.request;
		if (r.linkId !== s.linkId) throw denied();
		const scope = { ownerTenantId: s.ownerTenantId, listingId: s.listingId };
		await this.permit(p, scope, 'request-access', p.tenantId);
		const { listing, link, now } = await this.active(this.db, s);
		if (p.tenantId !== link.partner_tenant_id) throw denied();
		await this.liveLink(link, listing, now);
		negotiateAccess(r, link.capabilities);
		const binding = federationDigest([link.id, link.listing_digest, link.version, p.tenantId, r]);
		await this.approval(
			p,
			link.acceptance.partnerWorkspaceId,
			'request-access',
			binding,
			i.approval,
			now,
		);
		const grant = await this.authority.resolveAccessGrant(
			p,
			listing.body,
			link.acceptance,
			r,
			binding,
		);
		if (grant.state === 'unavailable') throw unavailable();
		if (grant.state !== 'allowed') throw denied();
		Ref.parse(grant.grantRef);
		const expiresAtMs = Math.min(
			grant.expiresAtMs,
			i.approval.body.expiresAtMs,
			Number(link.expires_at_ms),
			listing.body.expiresAtMs,
			now + 60000,
		);
		if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= now) throw denied();
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f37.request-access',
				idempotencyKey,
				request: asJson({ s, i }),
			},
			async (db) => {
				const started = Date.now(),
					current = await this.active(db, s, true);
				if (
					current.link.version !== link.version ||
					current.listing.digest !== listing.digest ||
					expiresAtMs <= current.now
				)
					throw denied();
				const ticketId = randomUUID(),
					table = qualifyNrj8nTable(db, 'nrj8n_f37_tickets');
				const inserted = await db.query(
					`INSERT INTO ${table}(id,link_id,operation_ref,request,binding_digest,approval,approval_signature,grant_ref,expires_at_ms,status) VALUES($1,$2,$3,$4::jsonb,$5,$6::jsonb,$7,$8,$9,'queued') ON CONFLICT(link_id,operation_ref) DO NOTHING RETURNING id`,
					[
						ticketId,
						link.id,
						r.operationRef,
						canonicalNrj8nJson(r),
						binding,
						canonicalNrj8nJson(i.approval.body),
						i.approval.signature,
						grant.grantRef,
						expiresAtMs,
					],
				);
				if (inserted.rowCount !== 1) throw conflict('Federation operation reference already used.');
				await this.event(
					db,
					p,
					ticketId,
					'access_queued',
					{ linkId: link.id, capability: r.capability, bindingDigest: binding },
					started,
				);
				return { ticketId, expiresAtMs, status: 'queued' };
			},
		);
	}
	/** Internal owner-side native worker; never expose credential grants to the consumer. */
	async consumeAccess(
		p: Principal,
		idempotencyKey: string,
		rawScope: unknown,
		ticketId: string,
	): Promise<
		MutationResult<{
			ticketId: string;
			operationRef: string;
			grantRef: string;
			bindingDigest: string;
			resourceRef: string;
			capability: FederationCapability;
			units: number;
			inputDigest: string;
			expiresAtMs: number;
		}>
	> {
		const s = LinkScope.parse(rawScope),
			scope = { ownerTenantId: s.ownerTenantId, listingId: s.listingId };
		z.string().uuid().parse(ticketId);
		if (p.tenantId !== s.ownerTenantId) throw denied();
		await this.permit(p, scope, 'consume-access');
		const table = qualifyNrj8nTable(this.db, 'nrj8n_f37_tickets'),
			initial = await this.active(this.db, s);
		const ticket = (
			await this.db.query<TicketRow>(
				`SELECT *,expires_at_ms::text FROM ${table} WHERE id=$1 AND link_id=$2`,
				[ticketId, s.linkId],
			)
		).rows[0];
		if (!ticket) throw denied();
		await this.liveLink(initial.link, initial.listing, initial.now);
		await this.checkConsent(ticket.approval);
		const grant = await this.authority.verifyAccessGrant(ticket.grant_ref, ticket.binding_digest);
		if (grant === 'unavailable') throw unavailable();
		if (grant !== 'valid') throw denied();
		if (Number(ticket.expires_at_ms) <= initial.now) throw denied();
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f37.consume-access',
				idempotencyKey,
				request: asJson({ s, ticketId }),
			},
			async (db) => {
				const started = Date.now(),
					current = await this.active(db, s, true);
				const locked = (
					await db.query<TicketRow>(
						`SELECT *,expires_at_ms::text FROM ${table} WHERE id=$1 AND link_id=$2 FOR UPDATE`,
						[ticketId, s.linkId],
					)
				).rows[0];
				if (
					!locked ||
					locked.status !== 'queued' ||
					Number(locked.expires_at_ms) <= current.now ||
					locked.binding_digest !==
						federationDigest([
							current.link.id,
							current.link.listing_digest,
							current.link.version,
							current.link.partner_tenant_id,
							locked.request,
						])
				)
					throw denied();
				negotiateAccess(locked.request, current.link.capabilities);
				await db.query(`UPDATE ${table} SET status='consumed' WHERE id=$1 AND status='queued'`, [
					ticketId,
				]);
				await this.event(
					db,
					p,
					ticketId,
					'access_consumed',
					{ linkId: s.linkId, bindingDigest: locked.binding_digest },
					started,
				);
				return {
					ticketId,
					operationRef: locked.request.operationRef,
					grantRef: locked.grant_ref,
					bindingDigest: locked.binding_digest,
					resourceRef: current.listing.body.resourceRef,
					capability: locked.request.capability,
					units: locked.request.units,
					inputDigest: locked.request.inputDigest,
					expiresAtMs: Number(locked.expires_at_ms),
				};
			},
		);
	}
}
