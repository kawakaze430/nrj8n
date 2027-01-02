import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
import {
	canonicalNrj8nJson,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	type Nrj8nJson,
	type MutationResult,
} from '../../prod-batch-1/db/nrj8n-mutation';
import { buildCloudEventEnvelope } from '../../prod-batch-1/shared/resilience-and-crypto';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	REGION_CODES,
	geoDigest,
	validateRegionalTopology,
	verifyRegionalHealth,
	verifyHomeFence,
	verifyRegionalVersion,
	chooseReadRegion,
	mergeRegionalFrontier,
	type RegionalTopology,
	type RegionalHealth,
	type RegionalFence,
	type RegionalVersion,
	type RegionCode,
	type VerifiedHealth,
} from './r03-f36-regional-protocol';
export { validateRegionTopology } from './r03-f36-regional-protocol';
export type { RegionCode } from './r03-f36-regional-protocol';

export const GEO_REPLICATION_EVENT_TYPE =
	'com.kestrel.r03.active_active_multi_region_geo_replication.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const Epoch = z.number().int().min(1).max(2147483647);
const Scope = z.object({ workspaceId: Ref, directoryId: Ref }).strict();
export const CreateGeoReplicationSchema = Scope.extend({ profileRef: Ref }).strict();
export const UpdateGeoReplicationSchema = CreateGeoReplicationSchema.extend({
	version: Epoch,
}).strict();
const RouteSchema = Scope.extend({ edgeRef: Ref }).strict();
const Signature = z.string().regex(/^[a-f0-9]{128}$/);
const SignedHealth = z
	.object({
		observation: z
			.object({
				topologyDigest: z.string().regex(/^[a-f0-9]{64}$/),
				epoch: Epoch,
				region: z.enum(REGION_CODES),
				edgeRef: Ref,
				endpointRef: Ref,
				observedAtMs: z.number().int().nonnegative(),
				replicationLagMs: z.number().int().nonnegative(),
				healthy: z.boolean(),
				ttfbSamplesMs: z.array(z.number()).min(20).max(200),
				keyId: Ref,
			})
			.strict(),
		signature: Signature,
	})
	.strict();
const SignedFence = z
	.object({
		lease: z
			.object({
				topologyDigest: z.string().regex(/^[a-f0-9]{64}$/),
				epoch: Epoch,
				holderRegion: z.enum(REGION_CODES),
				leaseId: Ref,
				validFromMs: z.number().int().nonnegative(),
				expiresAtMs: z.number().int().nonnegative(),
				keyId: Ref,
			})
			.strict(),
		signature: Signature,
	})
	.strict();
const ScopeWithKey = Scope.extend({ keyRef: Ref }).strict();
type Principal = { tenantId: string; actorId: string };
type DirectoryScope = z.infer<typeof Scope>;
type RouteScope = z.infer<typeof RouteSchema>;
export const SignedRegionalVersionSchema = z
	.object({
		body: z
			.object({
				topologyDigest: z.string().regex(/^[a-f0-9]{64}$/),
				epoch: Epoch,
				keyRef: Ref,
				origin: z.enum(REGION_CODES),
				sequence: z.number().int().positive(),
				clock: z.record(z.number().int().nonnegative()),
				hlcMs: z.number().int().nonnegative(),
				hlcLogical: z.number().int().min(0).max(65535),
				deleted: z.boolean(),
				valueRef: Ref.nullable(),
				valueDigest: z
					.string()
					.regex(/^[a-f0-9]{64}$/)
					.nullable(),
				keyId: Ref,
			})
			.strict(),
		signature: Signature,
	})
	.strict();
export type SignedRegionalVersion = { body: RegionalVersion; signature: string };
export type CreateGeoReplicationInput = z.infer<typeof CreateGeoReplicationSchema>;
export type UpdateGeoReplicationInput = z.infer<typeof UpdateGeoReplicationSchema>;
export type RegionalAction = 'configure' | 'observe' | 'route' | 'write' | 'replicate' | 'read';
export interface RegionalAuthority {
	/** Host-supplied membership, directory, edge and resource relationship check.
	 * Never derive this from request headers or a caller's claimed role. */
	authorize(
		principal: Principal,
		scope: DirectoryScope,
		action: RegionalAction,
		target?: string,
	): Promise<boolean>;
	resolveTopology(
		principal: Principal,
		scope: DirectoryScope,
		profileRef: string,
		epoch: number,
	): Promise<RegionalTopology | null>;
	resolveSigner(
		principal: Principal,
		scope: DirectoryScope,
		region: RegionCode,
		keyId: string,
		purpose: 'health' | 'fence' | 'version',
		edgeRef?: string,
	): Promise<KeyObject | null>;
}
export class GeoReplicationError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'GeoReplicationError';
	}
}
const denied = () =>
	new GeoReplicationError(404, 'REGIONAL_SCOPE_DENIED', 'Directory or resource unavailable.');
const invalid = (message: string) =>
	new GeoReplicationError(409, 'REGIONAL_EVIDENCE_CONFLICT', message);
function scopeOf(v: DirectoryScope): DirectoryScope {
	return { workspaceId: v.workspaceId, directoryId: v.directoryId };
}
function asJson(v: unknown): Nrj8nJson {
	return JSON.parse(canonicalNrj8nJson(v)) as Nrj8nJson;
}
type DirectoryRow = {
	epoch: number;
	topology: RegionalTopology;
	digest: string;
	profile_ref: string;
};
type HealthRow = { observation: RegionalHealth; signature: string };
type VersionRow = { event: RegionalVersion; signature: string; digest: string };
export class GeoReplicationService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: RegionalAuthority,
	) {}
	private async permit(p: Principal, s: DirectoryScope, action: RegionalAction, target?: string) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		Scope.parse(s);
		if (!(await this.authority.authorize(p, s, action, target))) throw denied();
	}
	private async key(
		p: Principal,
		s: DirectoryScope,
		region: RegionCode,
		keyId: string,
		purpose: 'health' | 'fence' | 'version',
		edgeRef?: string,
	) {
		const key = await this.authority.resolveSigner(p, s, region, keyId, purpose, edgeRef);
		if (!key) throw denied();
		return key;
	}
	private async current(db: SqlQueryExecutor, p: Principal, s: DirectoryScope, lock = false) {
		const dir = qualifyNrj8nTable(db, 'nrj8n_regional_shard_directory_f36'),
			rev = qualifyNrj8nTable(db, 'nrj8n_f36_topology');
		const row = (
			await db.query<DirectoryRow>(
				`SELECT d.epoch,r.topology,r.digest,r.profile_ref FROM ${dir} d JOIN ${rev} r ON r.tenant_id=d.tenant_id AND r.directory_id=d.directory_id AND r.epoch=d.epoch WHERE d.tenant_id=$1 AND d.workspace_id=$2 AND d.directory_id=$3 ${lock ? 'FOR UPDATE OF d' : ''}`,
				[p.tenantId, s.workspaceId, s.directoryId],
			)
		).rows[0];
		if (!row) throw denied();
		validateRegionalTopology(row.topology);
		if (
			geoDigest(row.topology) !== row.digest ||
			row.topology.epoch !== row.epoch ||
			row.topology.tenantId !== p.tenantId ||
			row.topology.workspaceId !== s.workspaceId ||
			row.topology.directoryId !== s.directoryId
		)
			throw invalid('Stored regional topology binding mismatch.');
		return row;
	}
	private async now(db: SqlQueryExecutor) {
		const r = (
			await db.query<{ now_ms: string }>(
				`SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint::text AS now_ms`,
			)
		).rows[0];
		const value = Number(r?.now_ms);
		if (!Number.isSafeInteger(value) || value <= 0)
			throw new Error('Database clock is unavailable.');
		return value;
	}
	private async topology(p: Principal, s: DirectoryScope, profileRef: string, epoch: number) {
		const t = await this.authority.resolveTopology(p, s, profileRef, epoch);
		if (!t) throw denied();
		validateRegionalTopology(t);
		if (
			t.tenantId !== p.tenantId ||
			t.workspaceId !== s.workspaceId ||
			t.directoryId !== s.directoryId ||
			t.epoch !== epoch ||
			new Set(Object.values(t.endpoints)).size !== t.activeRegions.length
		)
			throw invalid('Native directory resolution did not match exact scope.');
		return t;
	}
	private async appendTopology(
		db: SqlQueryExecutor,
		p: Principal,
		t: RegionalTopology,
		profileRef: string,
	) {
		const started = Date.now();
		const rev = qualifyNrj8nTable(db, 'nrj8n_f36_topology'),
			digest = geoDigest(t);
		await db.query(
			`INSERT INTO ${rev}(tenant_id,directory_id,epoch,profile_ref,digest,topology) VALUES($1,$2,$3,$4,$5,$6::jsonb)`,
			[p.tenantId, t.directoryId, t.epoch, profileRef, digest, canonicalNrj8nJson(t)],
		);
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: 'f36:topology:' + digest,
			topic: GEO_REPLICATION_EVENT_TYPE,
			payload: asJson(
				buildCloudEventEnvelope({
					type: GEO_REPLICATION_EVENT_TYPE,
					source: '/nrj8n/infra/multi-region',
					subject: t.directoryId,
					tenantId: p.tenantId,
					data: {
						directoryId: t.directoryId,
						workspaceId: t.workspaceId,
						epoch: t.epoch,
						topologyDigest: digest,
						kind: 'topology_published',
					},
				}),
			),
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F36',
			entityId: t.directoryId,
			action: 'topology_published',
			latencyMs: Math.max(0, Date.now() - started),
		});
		return { directoryId: t.directoryId, epoch: t.epoch, topologyDigest: digest };
	}
	async create(
		p: Principal,
		idempotencyKey: string,
		raw: unknown,
	): Promise<MutationResult<{ directoryId: string; epoch: number; topologyDigest: string }>> {
		const i = CreateGeoReplicationSchema.parse(raw),
			s = scopeOf(i);
		await this.permit(p, s, 'configure');
		const t = await this.topology(p, s, i.profileRef, 1);
		if (t.activeRegions.length < 2)
			throw invalid('Initial active-active topology needs two distinct permitted regions.');
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f36.create',
				idempotencyKey,
				request: asJson(i),
			},
			async (db) => {
				const dir = qualifyNrj8nTable(db, 'nrj8n_regional_shard_directory_f36');
				await db.query(
					`INSERT INTO ${dir}(tenant_id,directory_id,workspace_id,epoch) VALUES($1,$2,$3,1)`,
					[p.tenantId, s.directoryId, s.workspaceId],
				);
				return await this.appendTopology(db, p, t, i.profileRef);
			},
		);
	}
	async update(
		p: Principal,
		idempotencyKey: string,
		raw: unknown,
	): Promise<MutationResult<{ directoryId: string; epoch: number; topologyDigest: string }>> {
		const i = UpdateGeoReplicationSchema.parse(raw),
			s = scopeOf(i);
		await this.permit(p, s, 'configure');
		const t = await this.topology(p, s, i.profileRef, Epoch.parse(i.version + 1));
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f36.epoch',
				idempotencyKey,
				request: asJson(i),
			},
			async (db) => {
				const old = await this.current(db, p, s, true);
				if (old.epoch !== i.version) throw invalid('Regional epoch conflict.');
				const versions = qualifyNrj8nTable(db, 'nrj8n_f36_versions');
				if (
					(
						await db.query(
							`SELECT 1 FROM ${versions} WHERE tenant_id=$1 AND directory_id=$2 LIMIT 1`,
							[p.tenantId, s.directoryId],
						)
					).rowCount > 0
				)
					throw invalid(
						'Native metadata migration is required before advancing an occupied directory epoch.',
					);
				const result = await this.appendTopology(db, p, t, i.profileRef);
				const dir = qualifyNrj8nTable(db, 'nrj8n_regional_shard_directory_f36');
				await db.query(
					`UPDATE ${dir} SET epoch=$4 WHERE tenant_id=$1 AND directory_id=$2 AND workspace_id=$3`,
					[p.tenantId, s.directoryId, s.workspaceId, t.epoch],
				);
				return result;
			},
		);
	}
	async getById(p: Principal, raw: unknown) {
		const s = Scope.parse(raw);
		await this.permit(p, s, 'read');
		const r = await this.current(this.db, p, s);
		return { topology: r.topology, topologyDigest: r.digest, epoch: r.epoch };
	}
	async recordHealth(
		p: Principal,
		idempotencyKey: string,
		rawScope: unknown,
		rawEvidence: unknown,
	): Promise<
		MutationResult<{ region: RegionCode; observedAtMs: number; p95Ms: number; healthy: boolean }>
	> {
		const s = Scope.parse(rawScope),
			{ observation: h, signature } = SignedHealth.parse(rawEvidence);
		await this.permit(p, s, 'observe', h.edgeRef);
		const key = await this.key(p, s, h.region, h.keyId, 'health', h.edgeRef);
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f36.health',
				idempotencyKey,
				request: asJson({ s, h, signature }),
			},
			async (db) => {
				const started = Date.now(),
					{ topology } = await this.current(db, p, s, true);
				const verified = verifyRegionalHealth(
					h,
					topology,
					h.edgeRef,
					await this.now(db),
					signature,
					key,
				);
				const table = qualifyNrj8nTable(db, 'nrj8n_f36_health'),
					digest = geoDigest(h);
				const previous = (
					await db.query<{ digest: string }>(
						`SELECT digest FROM ${table} WHERE tenant_id=$1 AND directory_id=$2 AND epoch=$3 AND edge_ref=$4 AND region=$5 AND observed_at_ms=$6`,
						[p.tenantId, s.directoryId, topology.epoch, h.edgeRef, h.region, h.observedAtMs],
					)
				).rows[0];
				if (previous && previous.digest !== digest)
					throw invalid('Regional health observation equivocation.');
				if (!previous) {
					await db.query(
						`INSERT INTO ${table}(tenant_id,directory_id,epoch,edge_ref,region,observed_at_ms,digest,observation,signature) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9)`,
						[
							p.tenantId,
							s.directoryId,
							topology.epoch,
							h.edgeRef,
							h.region,
							h.observedAtMs,
							digest,
							canonicalNrj8nJson(h),
							signature,
						],
					);
					await new PostgresUsageLedgerRepository(db).append({
						tenantId: p.tenantId,
						actorId: p.actorId,
						featureId: 'R03-F36',
						entityId: digest,
						action: 'signed_health_accepted',
						latencyMs: Math.max(0, Date.now() - started),
					});
				}
				return {
					region: verified.region,
					observedAtMs: verified.observedAtMs,
					p95Ms: verified.p95Ms,
					healthy: verified.healthy,
				};
			},
		);
	}
	private async verifiedHealth(
		db: SqlQueryExecutor,
		p: Principal,
		s: RouteScope,
		t: RegionalTopology,
		now: number,
	) {
		const table = qualifyNrj8nTable(db, 'nrj8n_f36_health');
		const rows = (
			await db.query<HealthRow>(
				`SELECT DISTINCT ON(region) observation,signature FROM ${table} WHERE tenant_id=$1 AND directory_id=$2 AND epoch=$3 AND edge_ref=$4 AND observed_at_ms BETWEEN $5 AND $6 ORDER BY region,observed_at_ms DESC`,
				[p.tenantId, s.directoryId, t.epoch, s.edgeRef, now - 60000, now + 5000],
			)
		).rows;
		const result: VerifiedHealth[] = [];
		for (const row of rows) {
			try {
				const key = await this.key(
					p,
					scopeOf(s),
					row.observation.region,
					row.observation.keyId,
					'health',
					s.edgeRef,
				);
				result.push(verifyRegionalHealth(row.observation, t, s.edgeRef, now, row.signature, key));
			} catch {
				/* Untrusted, stale or revoked regional evidence cannot route. */
			}
		}
		return result;
	}
	async routeRead(p: Principal, raw: unknown) {
		const s = RouteSchema.parse(raw);
		await this.permit(p, scopeOf(s), 'route', s.edgeRef);
		const { topology: t, digest } = await this.current(this.db, p, s),
			now = await this.now(this.db),
			healthy = await this.verifiedHealth(this.db, p, s, t, now),
			selected = chooseReadRegion(t, healthy, now);
		const latest = await this.current(this.db, p, s);
		if (latest.digest !== digest) throw invalid('Topology changed during route selection.');
		return {
			region: selected.region,
			endpointRef: selected.endpointRef,
			epoch: t.epoch,
			topologyDigest: digest,
			p95Ms: selected.p95Ms,
			observedAtMs: selected.observedAtMs,
			expiresAtMs: selected.observedAtMs + 60000,
			edgeTargetMet: selected.p95Ms < 80,
			degradedFallbackUsed: healthy.filter((h) => h.healthy).length < t.activeRegions.length,
		};
	}
	async routeWrite(p: Principal, raw: unknown, rawFence: unknown) {
		const s = RouteSchema.parse(raw);
		await this.permit(p, scopeOf(s), 'write', s.edgeRef);
		const { topology: t, digest } = await this.current(this.db, p, s),
			now = await this.now(this.db),
			{ lease, signature } = SignedFence.parse(rawFence),
			k = await this.key(p, scopeOf(s), t.homeRegion, lease.keyId, 'fence');
		const fence = verifyHomeFence(lease, t, now, signature, k),
			health = (await this.verifiedHealth(this.db, p, s, t, now)).find(
				(h) => h.region === t.homeRegion && h.healthy,
			);
		if (!health) throw invalid('No verified healthy home region; writes must stop.');
		const latest = await this.current(this.db, p, s);
		if (latest.digest !== digest) throw invalid('Topology changed during write route selection.');
		return {
			...fence,
			topologyDigest: digest,
			expiresAtMs: Math.min(lease.expiresAtMs, health.observedAtMs + 60000),
		};
	}
	/** Accept only signed metadata from trusted regional writers. No raw tenant data
	 * or executable URLs are accepted. Remote transport is an explicit host adapter. */
	async recordReplica(
		p: Principal,
		idempotencyKey: string,
		rawScope: unknown,
		signed: SignedRegionalVersion,
	): Promise<
		MutationResult<{ digest: string; frontierDigests: string[]; winnerDigest: string | null }>
	> {
		return await this.acceptVersion(p, idempotencyKey, rawScope, signed);
	}
	async recordLocalVersion(
		p: Principal,
		idempotencyKey: string,
		rawScope: unknown,
		signed: SignedRegionalVersion,
		edgeRef: string,
		rawFence?: unknown,
	): Promise<
		MutationResult<{ digest: string; frontierDigests: string[]; winnerDigest: string | null }>
	> {
		const s = ScopeWithKey.parse(rawScope),
			d = scopeOf(s);
		Ref.parse(edgeRef);
		await this.permit(p, d, 'route', edgeRef);
		const fence = rawFence === undefined ? null : SignedFence.parse(rawFence);
		return await this.acceptVersion(p, idempotencyKey, s, signed, { edgeRef, fence });
	}
	private async acceptVersion(
		p: Principal,
		idempotencyKey: string,
		rawScope: unknown,
		signed: SignedRegionalVersion,
		local?: { edgeRef: string; fence: z.infer<typeof SignedFence> | null },
	): Promise<
		MutationResult<{ digest: string; frontierDigests: string[]; winnerDigest: string | null }>
	> {
		const s = ScopeWithKey.parse(rawScope),
			d = scopeOf(s);
		const { body: v, signature } = SignedRegionalVersionSchema.parse(signed);
		if (!v || v.keyRef !== s.keyRef || !REGION_CODES.includes(v.origin)) throw denied();
		await this.permit(p, d, local ? 'write' : 'replicate', s.keyRef);
		const key = await this.key(p, d, v.origin, Ref.parse(v.keyId), 'version');
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: local ? 'f36.local-version' : 'f36.replica',
				idempotencyKey,
				request: asJson({ s, v, signature, local: local ?? null }),
			},
			async (db) => {
				const started = Date.now(),
					{ topology: t } = await this.current(db, p, d, true);
				verifyRegionalVersion(v, t, signature, key);
				const now = await this.now(db);
				if (v.hlcMs > now + 5000) throw invalid('Future regional version clock.');
				if (local) {
					const health = (
						await this.verifiedHealth(db, p, { ...d, edgeRef: local.edgeRef }, t, now)
					).find((h) => h.region === v.origin && h.healthy);
					if (!health) throw invalid('No verified healthy writer region.');
					if (v.origin === t.homeRegion) {
						if (!local.fence) throw invalid('Home region fencing is required.');
						const lease = local.fence.lease,
							k = await this.key(p, d, t.homeRegion, lease.keyId, 'fence');
						verifyHomeFence(lease, t, now, local.fence.signature, k);
					} else if (!t.metadataMultiwriter || local.fence !== null) {
						throw invalid(
							'Non-home write requires explicit native metadata multiwriter permission.',
						);
					}
				}
				const table = qualifyNrj8nTable(db, 'nrj8n_f36_versions'),
					state = qualifyNrj8nTable(db, 'nrj8n_f36_frontier'),
					digest = geoDigest(v);
				const old = (
					await db.query<VersionRow>(
						`SELECT event,signature,digest FROM ${table} WHERE tenant_id=$1 AND directory_id=$2 AND epoch=$3 AND key_ref=$4 AND origin=$5 AND sequence=$6`,
						[p.tenantId, s.directoryId, t.epoch, s.keyRef, v.origin, v.sequence],
					)
				).rows[0];
				if (old && old.digest !== digest)
					throw invalid('Historical regional sequence equivocation.');
				const neighbors = (
					await db.query<VersionRow>(
						`SELECT event,signature,digest FROM ${table} WHERE tenant_id=$1 AND directory_id=$2 AND epoch=$3 AND key_ref=$4 AND origin=$5 AND sequence IN ((SELECT max(sequence) FROM ${table} WHERE tenant_id=$1 AND directory_id=$2 AND epoch=$3 AND key_ref=$4 AND origin=$5 AND sequence<$6),(SELECT min(sequence) FROM ${table} WHERE tenant_id=$1 AND directory_id=$2 AND epoch=$3 AND key_ref=$4 AND origin=$5 AND sequence>$6))`,
						[p.tenantId, s.directoryId, t.epoch, s.keyRef, v.origin, v.sequence],
					)
				).rows;
				for (const neighbor of neighbors) mergeRegionalFrontier(t, [neighbor.event], [v]);
				const previous =
					(
						await db.query<{ frontier: RegionalVersion[] }>(
							`SELECT frontier FROM ${state} WHERE tenant_id=$1 AND directory_id=$2 AND epoch=$3 AND key_ref=$4`,
							[p.tenantId, s.directoryId, t.epoch, s.keyRef],
						)
					).rows[0]?.frontier ?? [];
				const { frontier, winner } = mergeRegionalFrontier(t, previous, [v]),
					winnerDigest = winner ? geoDigest(winner) : null,
					frontierDigests = frontier.map(geoDigest);
				if (!old) {
					await db.query(
						`INSERT INTO ${table}(tenant_id,directory_id,epoch,key_ref,origin,sequence,digest,event,signature) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9)`,
						[
							p.tenantId,
							s.directoryId,
							t.epoch,
							s.keyRef,
							v.origin,
							v.sequence,
							digest,
							canonicalNrj8nJson(v),
							signature,
						],
					);
					await db.query(
						`INSERT INTO ${state}(tenant_id,directory_id,epoch,key_ref,frontier,winner_digest) VALUES($1,$2,$3,$4,$5::jsonb,$6) ON CONFLICT(tenant_id,directory_id,epoch,key_ref) DO UPDATE SET frontier=EXCLUDED.frontier,winner_digest=EXCLUDED.winner_digest`,
						[
							p.tenantId,
							s.directoryId,
							t.epoch,
							s.keyRef,
							canonicalNrj8nJson(frontier),
							winnerDigest,
						],
					);
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: 'f36:metadata:' + digest,
						topic: GEO_REPLICATION_EVENT_TYPE,
						payload: asJson(
							buildCloudEventEnvelope({
								type: GEO_REPLICATION_EVENT_TYPE,
								source: '/nrj8n/infra/multi-region',
								subject: s.directoryId,
								tenantId: p.tenantId,
								data: {
									kind: 'signed_metadata_accepted',
									directoryId: s.directoryId,
									workspaceId: s.workspaceId,
									keyRef: s.keyRef,
									epoch: t.epoch,
									digest,
									frontierDigests,
									winnerDigest,
								},
							}),
						),
					});
					await new PostgresUsageLedgerRepository(db).append({
						tenantId: p.tenantId,
						actorId: p.actorId,
						featureId: 'R03-F36',
						entityId: digest,
						action: 'signed_metadata_accepted',
						latencyMs: Math.max(0, Date.now() - started),
					});
				}
				return { digest, frontierDigests, winnerDigest };
			},
		);
	}
	async readMetadata(p: Principal, raw: unknown) {
		const s = ScopeWithKey.parse(raw);
		await this.permit(p, scopeOf(s), 'read', s.keyRef);
		const { topology: t, digest } = await this.current(this.db, p, s),
			state = qualifyNrj8nTable(this.db, 'nrj8n_f36_frontier');
		const row = (
			await this.db.query<{ frontier: RegionalVersion[]; winner_digest: string | null }>(
				`SELECT frontier,winner_digest FROM ${state} WHERE tenant_id=$1 AND directory_id=$2 AND epoch=$3 AND key_ref=$4`,
				[p.tenantId, s.directoryId, t.epoch, s.keyRef],
			)
		).rows[0];
		if ((await this.current(this.db, p, s)).digest !== digest)
			throw invalid('Regional epoch changed during metadata read.');
		if (!row) return { frontier: [], winner: null };
		const table = qualifyNrj8nTable(this.db, 'nrj8n_f36_versions');
		for (const event of row.frontier) {
			const saved = (
				await this.db.query<VersionRow>(
					`SELECT event,signature,digest FROM ${table} WHERE tenant_id=$1 AND directory_id=$2 AND epoch=$3 AND key_ref=$4 AND origin=$5 AND sequence=$6`,
					[p.tenantId, s.directoryId, t.epoch, s.keyRef, event.origin, event.sequence],
				)
			).rows[0];
			if (!saved || saved.digest !== geoDigest(event) || geoDigest(saved.event) !== saved.digest)
				throw invalid('Regional frontier does not match immutable event history.');
			const key = await this.key(p, scopeOf(s), event.origin, event.keyId, 'version');
			verifyRegionalVersion(event, t, saved.signature, key);
		}
		const merged = mergeRegionalFrontier(t, row.frontier, []);
		if ((merged.winner ? geoDigest(merged.winner) : null) !== row.winner_digest)
			throw invalid('Stored regional frontier corrupted.');
		return merged;
	}
}
