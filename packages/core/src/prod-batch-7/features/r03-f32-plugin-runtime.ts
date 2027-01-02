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
	PLUGIN_CAPABILITIES,
	assertAllowedCapabilities,
	verifyPluginManifest,
	pluginScopeDigest,
	boundedHookJson,
	runPluginWasm,
	type SignedPluginManifest,
} from './r03-f32-wasm-protocol';
export { assertAllowedCapabilities } from './r03-f32-wasm-protocol';
export const PLUGIN_RUNTIME_EVENT_TYPE =
	'com.kestrel.r03.sandboxed_plugin_marketplace_hook_runtime.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Capability = z.enum(PLUGIN_CAPABILITIES);
export const CreatePluginExtensionSchema = z.object({ workspaceId: Ref, pluginRef: Ref }).strict();
export const UpdatePluginExtensionSchema = z
	.object({ version: z.number().int().positive(), enabled: z.boolean() })
	.strict();
const Invoke = z.object({ hookRef: Ref }).strict(),
	Grant = z
		.object({
			tenantId: Ref,
			workspaceId: Ref,
			pluginRef: Ref,
			manifestDigest: Hex,
			grantRevision: Ref,
			capabilities: z.array(Capability).min(1).max(5),
			eventTypes: z.array(Ref).max(32),
			kvPrefixes: z.array(Ref.refine((v) => v.endsWith('/') && !v.includes('..'))).max(32),
			endpoints: z
				.array(
					z
						.object({
							ref: Ref,
							methods: z
								.array(z.enum(['GET', 'POST']))
								.min(1)
								.max(2),
						})
						.strict(),
				)
				.max(32),
			uiSlots: z.array(Ref).max(32),
		})
		.strict();
const Effect = z.discriminatedUnion('kind', [
	z.object({ kind: z.literal('emit-event'), eventType: Ref, payload: z.unknown() }).strict(),
	z
		.object({
			kind: z.literal('kv-put'),
			key: Ref.refine((v) => !v.includes('..')),
			value: z.unknown(),
		})
		.strict(),
	z
		.object({
			kind: z.literal('http-request'),
			endpointRef: Ref,
			method: z.enum(['GET', 'POST']),
			bodyRef: Ref.nullable(),
		})
		.strict(),
	z
		.object({
			kind: z.literal('ui-panel'),
			slotRef: Ref,
			text: z
				.string()
				.max(2000)
				.refine(
					(v) =>
						![...v].some(
							(c) => c === '<' || c === '>' || c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127,
						),
				),
		})
		.strict(),
]);
const Output = z.object({ effects: z.array(Effect).max(16) }).strict();
export type VerifiedPluginGrant = z.infer<typeof Grant>;
export type CreatePluginExtensionInput = z.infer<typeof CreatePluginExtensionSchema>;
export type UpdatePluginExtensionInput = z.infer<typeof UpdatePluginExtensionSchema>;
type P = { tenantId: string; actorId: string };
type Row = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	plugin_ref: string;
	manifest_json: SignedPluginManifest;
	manifest_digest: string;
	signature: string;
	grant_json: VerifiedPluginGrant;
	grant_digest: string;
	enabled: boolean;
	version: number;
	validation_ms: number;
};
type Action = 'install' | 'read' | 'policy' | 'invoke';
export interface PluginRuntimeAuthority {
	authorize(p: P, w: string, pluginRef: string, action: Action): Promise<boolean>;
	readBundle(
		p: P,
		w: string,
		pluginRef: string,
	): Promise<{ manifest: unknown; signature: string; bytes: Buffer }>;
	publisherKey(p: P, keyId: string): Promise<KeyObject | null>;
	resolveGrant(
		p: P,
		w: string,
		pluginRef: string,
		manifestDigest: string,
	): Promise<VerifiedPluginGrant | null>;
	/** Native R22 grants and scoped projection, not arbitrary workflow secret content. */
	readHookContext(
		p: P,
		w: string,
		pluginRef: string,
		hookRef: string,
		grantDigest: string,
		manifestDigest: string,
	): Promise<{
		tenantId: string;
		actorId: string;
		workspaceId: string;
		hookRef: string;
		grantDigest: string;
		manifestDigest: string;
		value: unknown;
	}>;
}
export class PluginRuntimeError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'PluginRuntimeError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new PluginRuntimeError(status, code, message);
const installs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_installed_extensions_f32'),
	invocations = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f32_invocations'),
	kv = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f32_kv');
async function read(db: SqlQueryExecutor, p: P, id: string, lock = false) {
	const r = (
		await db.query<Row>(
			`SELECT * FROM ${installs(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!r) throw fail('PLUGIN_NOT_FOUND', 'Plugin installation unavailable.', 404);
	return r;
}
function checkEffects(raw: unknown, g: VerifiedPluginGrant, pluginId: string) {
	const out = Output.parse(raw);
	for (const effect of out.effects) {
		switch (effect.kind) {
			case 'emit-event':
				if (
					!g.capabilities.includes('workflow:emit-event') ||
					!g.eventTypes.includes(effect.eventType) ||
					!effect.eventType.startsWith('plugin.' + pluginId + '.')
				)
					throw fail('PLUGIN_CAPABILITY_DENIED', 'Plugin event denied.', 403);
				boundedHookJson(effect.payload);
				break;
			case 'kv-put':
				if (
					!g.capabilities.includes('kv:tenant-scoped') ||
					!g.kvPrefixes.some((p) => effect.key.startsWith(p) && effect.key.length > p.length)
				)
					throw fail('PLUGIN_CAPABILITY_DENIED', 'Plugin KV key denied.', 403);
				boundedHookJson(effect.value);
				break;
			case 'http-request':
				if (
					!g.capabilities.includes('http:allowlisted') ||
					!g.endpoints.some(
						(e) => e.ref === effect.endpointRef && e.methods.includes(effect.method),
					) ||
					(effect.method === 'GET' && effect.bodyRef !== null)
				)
					throw fail('PLUGIN_CAPABILITY_DENIED', 'Plugin HTTP reference denied.', 403);
				break;
			case 'ui-panel':
				if (!g.capabilities.includes('ui:panel-slot') || !g.uiSlots.includes(effect.slotRef))
					throw fail('PLUGIN_CAPABILITY_DENIED', 'Plugin UI slot denied.', 403);
				break;
		}
	}
	boundedHookJson(out);
	return out.effects;
}
export class PluginRuntimeService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: PluginRuntimeAuthority,
	) {}
	private async allow(p: P, w: string, ref: string, action: Action) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, w, ref, action), true))
			throw fail('PLUGIN_ACCESS_DENIED', 'Plugin access denied.', 403);
	}
	private async artifact(p: P, w: string, ref: string) {
		const b = await this.authority.readBundle(p, w, ref),
			keyId = Ref.parse((b.manifest as { publisherKeyId?: unknown })?.publisherKeyId),
			key = await this.authority.publisherKey(p, keyId);
		if (!key) throw fail('PLUGIN_PUBLISHER_DENIED', 'Trusted publisher key unavailable.', 403);
		const manifest = verifyPluginManifest(b.manifest, b.signature, key);
		return {
			manifest,
			signature: b.signature,
			bytes: b.bytes,
			digest: pluginScopeDigest(manifest),
		};
	}
	private async grant(
		p: P,
		w: string,
		ref: string,
		digest: string,
		manifest: SignedPluginManifest,
	) {
		const g = Grant.parse(await this.authority.resolveGrant(p, w, ref, digest));
		assertAllowedCapabilities(g.capabilities);
		if (
			g.tenantId !== p.tenantId ||
			g.workspaceId !== w ||
			g.pluginRef !== ref ||
			g.manifestDigest !== digest ||
			[...g.capabilities].sort().join(',') !== manifest.capabilities.join(',')
		)
			throw fail('PLUGIN_GRANT_SCOPE', 'Native grant does not match signed capabilities.', 403);
		return g;
	}
	private async live(p: P, r: Row, action: Action) {
		await this.allow(p, r.workspace_id, r.plugin_ref, action);
		const b = await this.artifact(p, r.workspace_id, r.plugin_ref),
			g = await this.grant(p, r.workspace_id, r.plugin_ref, b.digest, b.manifest);
		if (
			b.digest !== r.manifest_digest ||
			b.signature !== r.signature ||
			pluginScopeDigest(g) !== r.grant_digest
		)
			throw fail(
				'PLUGIN_GRANT_CHANGED',
				'Plugin artifact or native grant changed; reinstall required.',
				403,
			);
		return { b, g };
	}
	async create(p: P, key: string, raw: unknown) {
		const i = CreatePluginExtensionSchema.parse(raw);
		await this.allow(p, i.workspaceId, i.pluginRef, 'install');
		const b = await this.artifact(p, i.workspaceId, i.pluginRef),
			g = await this.grant(p, i.workspaceId, i.pluginRef, b.digest, b.manifest),
			gd = pluginScopeDigest(g);
		const checked = await runPluginWasm(b.bytes, b.manifest, {}, true);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f32.create',
				idempotencyKey: key,
				request: { ...i, manifestDigest: b.digest, grantDigest: gd },
			},
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${installs(db)}(tenant_id,id,workspace_id,plugin_ref,manifest_json,manifest_digest,signature,grant_json,grant_digest,enabled,version,validation_ms) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8::jsonb,$9,true,1,$10)`,
					[
						p.tenantId,
						id,
						i.workspaceId,
						i.pluginRef,
						canonicalNrj8nJson(b.manifest),
						b.digest,
						b.signature,
						canonicalNrj8nJson(g),
						gd,
						checked.coldStartMs,
					],
				);
				return {
					id,
					enabled: true,
					version: 1,
					manifestDigest: b.digest,
					validationMs: checked.coldStartMs,
				};
			},
		);
	}
	async update(p: P, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const i = UpdatePluginExtensionSchema.parse(raw),
			r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.plugin_ref, 'policy');
		if (i.enabled) await this.live(p, r, 'policy');
		return await this.coordinator.execute(
			{ ...p, operation: 'f32.update', idempotencyKey: key, request: { id, ...i } },
			async (db) => {
				const changed = await db.query(
					`UPDATE ${installs(db)} SET enabled=$3,version=version+1 WHERE tenant_id=$1 AND id=$2 AND version=$4 RETURNING id`,
					[p.tenantId, id, i.enabled, i.version],
				);
				if (changed.rowCount !== 1) throw fail('PLUGIN_VERSION_CONFLICT', 'Plugin policy changed.');
				return { id, enabled: i.enabled, version: i.version + 1 };
			},
		);
	}
	async invoke(p: P, id: string, key: string, raw: unknown) {
		Id.parse(id);
		z.string().min(1).max(128).parse(key);
		const { hookRef } = Invoke.parse(raw),
			r = await read(this.db, p, id);
		if (!Object.is(r.enabled, true)) throw fail('PLUGIN_DISABLED', 'Plugin disabled.', 403);
		const { b, g } = await this.live(p, r, 'invoke'),
			context = await this.authority.readHookContext(
				p,
				r.workspace_id,
				r.plugin_ref,
				hookRef,
				r.grant_digest,
				r.manifest_digest,
			);
		if (
			context.tenantId !== p.tenantId ||
			context.actorId !== p.actorId ||
			context.workspaceId !== r.workspace_id ||
			context.hookRef !== hookRef ||
			context.grantDigest !== r.grant_digest ||
			context.manifestDigest !== r.manifest_digest
		)
			throw fail('PLUGIN_INPUT_SCOPE', 'Native hook input scope mismatch.', 403);
		const input = JSON.parse(boundedHookJson(context.value)),
			inputDigest = pluginScopeDigest(input),
			request = {
				id,
				hookRef,
				inputDigest,
				manifestDigest: r.manifest_digest,
				grantDigest: r.grant_digest,
				version: r.version,
			},
			requestDigest = pluginScopeDigest(request);
		const old = (
			await this.db.query<{
				id: string;
				request_digest: string;
				output_digest: string;
				effect_count: number;
				cold_start_ms: number;
			}>(
				`SELECT id,request_digest,output_digest,effect_count,cold_start_ms FROM ${invocations(this.db)} WHERE tenant_id=$1 AND installation_id=$2 AND actor_id=$3 AND idempotency_key=$4`,
				[p.tenantId, id, p.actorId, key],
			)
		).rows[0];
		if (old) {
			if (old.request_digest !== requestDigest)
				throw fail('PLUGIN_IDEMPOTENCY_CONFLICT', 'Hook request identity changed.');
			return {
				id: old.id,
				deduplicated: true,
				outputDigest: old.output_digest,
				effectCount: old.effect_count,
				coldStartMs: old.cold_start_ms,
			};
		}
		const sandbox = await runPluginWasm(b.bytes, b.manifest, input),
			effects = checkEffects(sandbox.output, g, b.manifest.pluginId),
			out = boundedHookJson(effects),
			outputDigest = pluginScopeDigest(effects);
		await this.live(p, r, 'invoke');
		const mutation = await this.coordinator.execute(
			{ ...p, operation: 'f32.invoke', idempotencyKey: key, request },
			async (db) => {
				const current = await read(db, p, id, true);
				if (
					!Object.is(current.enabled, true) ||
					current.version !== r.version ||
					current.grant_digest !== r.grant_digest
				)
					throw fail('PLUGIN_POLICY_CHANGED', 'Plugin permission changed.');
				const invocationId = randomUUID();
				await db.query(
					`INSERT INTO ${invocations(db)}(tenant_id,installation_id,id,actor_id,idempotency_key,request_digest,output_digest,effect_count,cold_start_ms,effects_json) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)`,
					[
						p.tenantId,
						id,
						invocationId,
						p.actorId,
						key,
						requestDigest,
						outputDigest,
						effects.length,
						sandbox.coldStartMs,
						out,
					],
				);
				const box = new PostgresNrj8nOutbox(db);
				for (const [index, e] of effects.entries()) {
					const eventKey = invocationId + ':' + index;
					if (e.kind === 'kv-put') {
						await db.query(
							`INSERT INTO ${kv(db)}(tenant_id,installation_id,key,value_json,version) VALUES($1,$2,$3,$4::jsonb,1) ON CONFLICT(tenant_id,installation_id,key) DO UPDATE SET value_json=EXCLUDED.value_json,version=${kv(db)}.version+1`,
							[p.tenantId, id, e.key, boundedHookJson(e.value)],
						);
					} else if (e.kind === 'emit-event')
						await box.enqueue({
							tenantId: p.tenantId,
							eventKey,
							topic: e.eventType,
							payload: {
								installationId: id,
								invocationId,
								actorId: p.actorId,
								grantDigest: r.grant_digest,
								value: JSON.parse(boundedHookJson(e.payload)),
							},
						});
					else if (e.kind === 'http-request')
						await box.enqueue({
							tenantId: p.tenantId,
							eventKey,
							topic: 'nrj8n.f32.http-intent',
							payload: {
								installationId: id,
								invocationId,
								actorId: p.actorId,
								grantDigest: r.grant_digest,
								endpointRef: e.endpointRef,
								method: e.method,
								bodyRef: e.bodyRef,
							},
						});
					else
						await box.enqueue({
							tenantId: p.tenantId,
							eventKey,
							topic: 'nrj8n.f32.ui-intent',
							payload: {
								installationId: id,
								invocationId,
								actorId: p.actorId,
								grantDigest: r.grant_digest,
								slotRef: e.slotRef,
								text: e.text,
							},
						});
				}
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: invocationId,
					topic: PLUGIN_RUNTIME_EVENT_TYPE,
					payload: {
						installationId: id,
						invocationId,
						outputDigest,
						effectCount: effects.length,
						coldStartMs: sandbox.coldStartMs,
					},
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F32',
					entityId: id,
					action: 'invoke',
					latencyMs: Math.round(sandbox.coldStartMs),
				});
				return {
					id: invocationId,
					outputDigest,
					effectCount: effects.length,
					coldStartMs: sandbox.coldStartMs,
				};
			},
		);
		return { ...mutation.result, deduplicated: mutation.deduplicated };
	}
	async readKv(p: P, id: string, key: string) {
		Id.parse(id);
		Ref.parse(key);
		if (key.includes('..')) throw fail('PLUGIN_CAPABILITY_DENIED', 'Plugin KV key denied.', 403);
		const r = await read(this.db, p, id),
			{ g } = await this.live(p, r, 'read');
		if (
			!Object.is(r.enabled, true) ||
			!g.capabilities.includes('kv:tenant-scoped') ||
			!g.kvPrefixes.some((v) => key.startsWith(v) && key.length > v.length)
		)
			throw fail('PLUGIN_CAPABILITY_DENIED', 'Plugin KV key denied.', 403);
		const row = (
			await this.db.query<{ value_json: unknown; version: number }>(
				`SELECT value_json,version FROM ${kv(this.db)} WHERE tenant_id=$1 AND installation_id=$2 AND key=$3`,
				[p.tenantId, id, key],
			)
		).rows[0];
		return row ?? null;
	}
	async getById(p: P, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.plugin_ref, 'read');
		return {
			id,
			enabled: r.enabled,
			version: r.version,
			manifestDigest: r.manifest_digest,
			capabilities: r.manifest_json.capabilities,
			validationMs: r.validation_ms,
		};
	}
}
