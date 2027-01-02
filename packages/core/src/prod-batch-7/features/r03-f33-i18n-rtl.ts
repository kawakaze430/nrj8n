import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { canonicalLocale, renderCompiledLocale, validIcuKey } from 'n8n-workflow';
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
import { compileIcuBundle, verifyIcuGzip } from './r03-f33-icu';
export { resolveTextDirection, parseIcuMessage as validateIcuMessage } from './r03-f33-icu';
export const I18N_RTL_EVENT_TYPE = 'com.kestrel.r03.full_i18n_rtl_regional_compliance_pack.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Revision = z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/);
const Locale = z
	.string()
	.max(35)
	.refine((v) => {
		try {
			return canonicalLocale(v) === v;
		} catch {
			return false;
		}
	});
const Region = z.enum(['GLOBAL', 'EU-GDPR', 'US-CCPA', 'MENA-RTL', 'APAC-PDPA']);
const Currency = z
	.string()
	.regex(/^[A-Z]{3}$/)
	.refine((v) => Intl.supportedValuesOf('currency').includes(v));
const Zone = z
	.string()
	.min(1)
	.max(64)
	.refine((v) => {
		try {
			new Intl.DateTimeFormat('en', { timeZone: v }).format(0);
			return true;
		} catch {
			return false;
		}
	})
	.transform((v) => new Intl.DateTimeFormat('en', { timeZone: v }).resolvedOptions().timeZone);
const Messages = z
	.record(z.string().refine(validIcuKey), z.string().min(1).max(1024))
	.refine((v) => Object.keys(v).length <= 512);
const Catalog = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		catalogRef: Ref,
		baseLocale: Locale,
		baseRevision: Revision,
		catalogDigest: Hex,
		messages: Messages,
	})
	.strict();
export const CreateI18nBundleSchema = z
	.object({
		workspaceId: Ref,
		catalogRef: Ref,
		locale: Locale,
		overrides: Messages,
		regionPack: Region.default('GLOBAL'),
		currencyCode: Currency.default('USD'),
		timeZone: Zone.default('UTC'),
	})
	.strict();
export const UpdateI18nBundleSchema = z
	.object({
		version: z.number().int().positive(),
		overrides: Messages,
		regionPack: Region.optional(),
		currencyCode: Currency.optional(),
		timeZone: Zone.optional(),
	})
	.strict();
export type CreateI18nBundleInput = z.input<typeof CreateI18nBundleSchema>;
export type UpdateI18nBundleInput = z.input<typeof UpdateI18nBundleSchema>;
export type NativeIcuCatalog = z.infer<typeof Catalog>;
type P = { tenantId: string; actorId: string };
type Row = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	catalog_ref: string;
	base_json: NativeIcuCatalog;
	catalog_digest: string;
	locale: string;
	version: number;
	current_digest: string;
};
type Rev = Record<string, unknown> & {
	version: number;
	override_json: Record<string, string>;
	compiled_gzip: Buffer;
	bundle_digest: string;
	gzipped_bytes: number;
	fallback_count: number;
	text_direction: 'rtl' | 'ltr';
	region_pack: z.infer<typeof Region>;
	currency_code: string;
	time_zone: string;
};
export interface I18nRtlAuthority {
	authorize(
		p: P,
		workspaceId: string,
		catalogRef: string,
		action: 'create' | 'read' | 'update',
	): Promise<boolean>;
	/** Exact immutable approved source chunk from compile-time native extraction. */
	readCatalog(p: P, workspaceId: string, catalogRef: string): Promise<NativeIcuCatalog | null>;
}
export class I18nRtlError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'I18nRtlError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new I18nRtlError(status, code, message);
const digest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
export function i18nCatalogDigest(
	c: Pick<NativeIcuCatalog, 'catalogRef' | 'baseLocale' | 'baseRevision' | 'messages'>,
) {
	return digest({
		catalogRef: c.catalogRef,
		baseLocale: c.baseLocale,
		baseRevision: c.baseRevision,
		messages: c.messages,
	});
}
const bundles = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_i18n_override_bundles_f33'),
	revisions = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f33_revisions');
async function read(db: SqlQueryExecutor, p: P, id: string, lock = false) {
	const r = (
		await db.query<Row>(
			`SELECT * FROM ${bundles(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!r) throw fail('I18N_NOT_FOUND', 'Locale bundle unavailable.', 404);
	return r;
}
async function revision(db: SqlQueryExecutor, p: P, id: string, version: number) {
	const r = (
		await db.query<Rev>(
			`SELECT * FROM ${revisions(db)} WHERE tenant_id=$1 AND bundle_id=$2 AND version=$3`,
			[p.tenantId, id, version],
		)
	).rows[0];
	if (!r) throw fail('I18N_NOT_FOUND', 'Locale revision unavailable.', 404);
	return r;
}
function metadata(r: Row, v: Rev) {
	return {
		id: r.id,
		version: v.version,
		locale: r.locale,
		direction: v.text_direction,
		baseLocale: r.base_json.baseLocale,
		baseRevision: r.base_json.baseRevision,
		gzippedBytes: v.gzipped_bytes,
		bundleDigest: v.bundle_digest,
		fallbackCount: v.fallback_count,
		regionPack: v.region_pack,
		currencyCode: v.currency_code,
		timeZone: v.time_zone,
		complianceVerified: false,
	};
}
function checked(r: Row, v: Rev) {
	if (
		!Buffer.isBuffer(v.compiled_gzip) ||
		v.compiled_gzip.length !== v.gzipped_bytes ||
		(v.version === r.version && v.bundle_digest !== r.current_digest)
	)
		throw fail('I18N_ARTIFACT_CORRUPT', 'Locale artifact metadata mismatch.', 503);
	const b = verifyIcuGzip(v.compiled_gzip, v.bundle_digest);
	if (
		b.locale !== r.locale ||
		b.baseRevision !== r.base_json.baseRevision ||
		b.baseLocale !== r.base_json.baseLocale ||
		b.direction !== v.text_direction
	)
		throw fail('I18N_ARTIFACT_CORRUPT', 'Locale artifact scope mismatch.', 503);
	return b;
}
export class I18nRtlService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: I18nRtlAuthority,
	) {}
	private async allow(p: P, w: string, ref: string, a: 'create' | 'read' | 'update') {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, w, ref, a), true))
			throw fail('I18N_ACCESS_DENIED', 'Locale catalog access denied.', 403);
	}
	private async catalog(p: P, w: string, ref: string) {
		const c = Catalog.parse(await this.authority.readCatalog(p, w, ref));
		if (
			c.tenantId !== p.tenantId ||
			c.workspaceId !== w ||
			c.catalogRef !== ref ||
			i18nCatalogDigest(c) !== c.catalogDigest
		)
			throw fail('I18N_CATALOG_SCOPE', 'Native source catalog mismatch.', 403);
		return c;
	}
	private async save(
		db: SqlQueryExecutor,
		p: P,
		id: string,
		version: number,
		locale: string,
		c: NativeIcuCatalog,
		overrides: Record<string, string>,
		meta: { regionPack: z.infer<typeof Region>; currencyCode: string; timeZone: string },
		artifact: ReturnType<typeof compileIcuBundle>,
	) {
		await db.query(
			`INSERT INTO ${revisions(db)}(tenant_id,bundle_id,version,override_json,compiled_gzip,bundle_digest,gzipped_bytes,fallback_count,text_direction,region_pack,currency_code,time_zone) VALUES($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,$10,$11,$12)`,
			[
				p.tenantId,
				id,
				version,
				canonicalNrj8nJson(overrides),
				artifact.compressed,
				artifact.digest,
				artifact.gzippedBytes,
				artifact.fallbackCount,
				artifact.bundle.direction,
				meta.regionPack,
				meta.currencyCode,
				meta.timeZone,
			],
		);
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: id + ':' + version,
			topic: I18N_RTL_EVENT_TYPE,
			payload: {
				id,
				version,
				locale,
				baseRevision: c.baseRevision,
				digest: artifact.digest,
				gzippedBytes: artifact.gzippedBytes,
				fallbackCount: artifact.fallbackCount,
			},
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F33',
			entityId: id,
			action: 'locale_revision',
			latencyMs: 0,
		});
		return {
			id,
			version,
			locale,
			direction: artifact.bundle.direction,
			bundleDigest: artifact.digest,
			gzippedBytes: artifact.gzippedBytes,
			fallbackCount: artifact.fallbackCount,
			complianceVerified: false,
		};
	}
	async create(p: P, key: string, raw: unknown) {
		const i = CreateI18nBundleSchema.parse(raw);
		await this.allow(p, i.workspaceId, i.catalogRef, 'create');
		const c = await this.catalog(p, i.workspaceId, i.catalogRef);
		const artifact = compileIcuBundle(
			c.messages,
			i.overrides,
			i.locale,
			c.baseLocale,
			c.baseRevision,
		);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f33.create',
				idempotencyKey: key,
				request: { ...i, catalogDigest: c.catalogDigest },
			},
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${bundles(db)}(tenant_id,id,workspace_id,catalog_ref,base_json,catalog_digest,locale,version,current_digest) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,1,$8)`,
					[
						p.tenantId,
						id,
						i.workspaceId,
						i.catalogRef,
						canonicalNrj8nJson(c),
						c.catalogDigest,
						i.locale,
						artifact.digest,
					],
				);
				return await this.save(db, p, id, 1, i.locale, c, i.overrides, i, artifact);
			},
		);
	}
	async update(p: P, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const i = UpdateI18nBundleSchema.parse(raw),
			r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.catalog_ref, 'update');
		const c = await this.catalog(p, r.workspace_id, r.catalog_ref);
		if (c.catalogDigest !== r.catalog_digest)
			throw fail(
				'I18N_CATALOG_CHANGED',
				'Native source revision changed; create a new pinned bundle.',
			);
		const old = await revision(this.db, p, id, r.version),
			meta = {
				regionPack: i.regionPack ?? old.region_pack,
				currencyCode: i.currencyCode ?? old.currency_code,
				timeZone: i.timeZone ?? old.time_zone,
			},
			artifact = compileIcuBundle(c.messages, i.overrides, r.locale, c.baseLocale, c.baseRevision);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f33.update',
				idempotencyKey: key,
				request: {
					id,
					version: i.version,
					overrides: i.overrides,
					regionPack: i.regionPack ?? null,
					currencyCode: i.currencyCode ?? null,
					timeZone: i.timeZone ?? null,
					catalogDigest: c.catalogDigest,
				},
			},
			async (db) => {
				const current = await read(db, p, id, true);
				if (current.version !== i.version)
					throw fail('I18N_VERSION_CONFLICT', 'Locale bundle revision changed.');
				const result = await this.save(
					db,
					p,
					id,
					i.version + 1,
					r.locale,
					c,
					i.overrides,
					meta,
					artifact,
				);
				await db.query(
					`UPDATE ${bundles(db)} SET version=version+1,current_digest=$3 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, artifact.digest],
				);
				return result;
			},
		);
	}
	async getById(p: P, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.catalog_ref, 'read');
		const v = await revision(this.db, p, id, r.version);
		checked(r, v);
		return metadata(r, v);
	}
	async getArtifact(p: P, id: string, version?: number) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.catalog_ref, 'read');
		const v = await revision(
			this.db,
			p,
			id,
			version === undefined ? r.version : z.number().int().positive().parse(version),
		);
		checked(r, v);
		return { ...metadata(r, v), gzipBase64: v.compiled_gzip.toString('base64') };
	}
	async render(p: P, id: string, key: string, values: Record<string, unknown>, version?: number) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.catalog_ref, 'read');
		const v = await revision(
			this.db,
			p,
			id,
			version === undefined ? r.version : z.number().int().positive().parse(version),
		);
		return renderCompiledLocale(checked(r, v), key, values);
	}
}
