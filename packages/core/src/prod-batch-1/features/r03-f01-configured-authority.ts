import {
	createHash,
	createPrivateKey,
	createPublicKey,
	sign,
	verify,
	timingSafeEqual,
	type KeyObject,
} from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../db/nrj8n-mutation';
import {
	CanonicalDagPrincipalSchema,
	CanonicalDagBindingSchema,
	CanonicalDagReceiptSchema,
	canonicalDagDigest,
	canonicalDagRegistration,
	canonicalDagRunId,
	validateCanonicalDagReceipt,
	CanonicalDagError,
	type CanonicalDagAuthority,
	type CanonicalDagPrincipal,
	type CanonicalDagAction,
	type CanonicalDagPlan,
} from './r03-f01-canonical-handoff';
import type { DagExecutionTarget } from './r03-f01-durable-dag';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/),
	Sig = z.string().regex(/^[a-f0-9]{128}$/);
const Action = z.enum(['create', 'read-source', 'read-input', 'dispatch', 'refresh']);
const Url = z
	.string()
	.max(1024)
	.refine((v) => {
		try {
			const url = new URL(v);
			return (
				url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash
			);
		} catch {
			return false;
		}
	});
const Key = z
	.object({ keyId: Digest, pem: z.string().max(512), expiresAtMs: z.number().int().positive() })
	.strict();
const Config = z
	.object({
		sourcePrivateKeyEnv: Env,
		journal: z.object({ base: Url, tokenEnv: Env, keys: z.array(Key).min(1).max(20) }).strict(),
		bindings: z
			.array(
				z
					.object({
						tenantId: Ref,
						bridgeTokenEnv: Env,
						manifest: CanonicalDagBindingSchema,
						grants: z
							.array(z.object({ actorId: Ref, actions: z.array(Action).min(1).max(5) }).strict())
							.max(500),
					})
					.strict(),
			)
			.max(200),
	})
	.strict();
const ResponseWire = z
	.object({
		body: z
			.object({
				principal: CanonicalDagPrincipalSchema,
				workflowId: Ref,
				purpose: Ref,
				requestDigest: Digest,
				keyId: Digest,
				expiresAtMs: z.number().int().positive(),
				result: CanonicalDagReceiptSchema,
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const denied = () =>
	new CanonicalDagError(403, 'CANONICAL_DAG_DENIED', 'Canonical DAG authority denied.');
const unavailable = () =>
	new CanonicalDagError(
		503,
		'CANONICAL_DAG_UNAVAILABLE',
		'Canonical journal authority unavailable.',
	);
const keyId = (k: KeyObject) => {
	if (k.type !== 'public' || k.asymmetricKeyType !== 'ed25519') throw unavailable();
	return createHash('sha256')
		.update(k.export({ format: 'der', type: 'spki' }))
		.digest('hex');
};
const sha = (v: string) => createHash('sha256').update(v).digest();
async function readJson(response: Response) {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const row = await reader.read();
			if (row.done) break;
			size += row.value.length;
			if (size > 2 * 1024 * 1024) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(row.value);
		}
	} finally {
		reader.releaseLock();
	}
	return JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
	) as unknown;
}
/** Independently trusted native source and F41 journal. The F01 service never
 * treats a client-provided receipt, arbitrary endpoint or mutable revision
 * as execution evidence. */
export class ConfiguredCanonicalDagAuthority implements CanonicalDagAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly sourceKey: KeyObject;
	private readonly sourceKeyId: string;
	private readonly journalKeys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly readSecret: (name: string) => string | undefined,
		private readonly nativeAcl: (
			p: CanonicalDagPrincipal,
			t: DagExecutionTarget,
			a: CanonicalDagAction,
		) => Promise<boolean>,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const secret = readSecret(this.config.sourcePrivateKeyEnv);
		if (!secret) throw unavailable();
		this.sourceKey = createPrivateKey(secret);
		this.sourceKeyId = keyId(createPublicKey(this.sourceKey));
		for (const k of this.config.journal.keys) {
			if (
				!k.pem.startsWith('-----BEGIN PUBLIC KEY-----') ||
				this.journalKeys.has(k.keyId) ||
				k.keyId === this.sourceKeyId
			)
				throw unavailable();
			const pub = createPublicKey(k.pem);
			if (keyId(pub) !== k.keyId) throw unavailable();
			this.journalKeys.set(k.keyId, pub);
		}
		const bindings = this.config.bindings;
		if (
			new Set(
				bindings.map((b) =>
					canonicalDagDigest([b.tenantId, b.manifest.workflowId, b.manifest.revisionDigest]),
				),
			).size !== bindings.length ||
			bindings.some((b) => new Set(b.grants.map((g) => g.actorId)).size !== b.grants.length)
		)
			throw unavailable();
	}
	private find(p: CanonicalDagPrincipal, t: DagExecutionTarget) {
		return this.config.bindings.find(
			(b) =>
				b.tenantId === p.tenantId &&
				b.manifest.workflowId === t.workflowId &&
				b.manifest.revisionDigest === t.revisionDigest,
		);
	}
	async authorize(p: CanonicalDagPrincipal, t: DagExecutionTarget, a: CanonicalDagAction) {
		return (
			this.find(p, t)?.grants.some((g) => g.actorId === p.actorId && g.actions.includes(a)) ===
				true && (await this.nativeAcl(p, t, a))
		);
	}
	async canDispatchTenant(p: CanonicalDagPrincipal) {
		for (const b of this.config.bindings) {
			if (
				b.tenantId === p.tenantId &&
				b.grants.some((g) => g.actorId === p.actorId && g.actions.includes('dispatch')) &&
				(await this.nativeAcl(
					p,
					{ workflowId: b.manifest.workflowId, revisionDigest: b.manifest.revisionDigest },
					'dispatch',
				))
			)
				return true;
		}
		return false;
	}
	async binding(p: CanonicalDagPrincipal, t: DagExecutionTarget) {
		const b = this.find(p, t);
		return await Promise.resolve(
			b?.grants.some((g) => g.actorId === p.actorId) ? b.manifest : null,
		);
	}
	authenticateSource(p: CanonicalDagPrincipal, t: DagExecutionTarget, token: string) {
		const b = this.find(p, t),
			secret = b && this.readSecret(b.bridgeTokenEnv);
		if (
			!b ||
			!b.grants.some((g) => g.actorId === p.actorId) ||
			!secret ||
			secret.length < 32 ||
			token.length > 8192 ||
			!timingSafeEqual(sha(secret), sha(token))
		)
			throw denied();
	}
	signSource(
		p: CanonicalDagPrincipal,
		workflowId: string,
		purpose: 'plan/read' | 'input/read',
		request: unknown,
		result: unknown,
	) {
		const body = {
			principal: p,
			workflowId,
			purpose,
			requestDigest: canonicalDagDigest(request),
			keyId: this.sourceKeyId,
			expiresAtMs: Date.now() + 60000,
			result,
		};
		return {
			body,
			signature: sign(
				null,
				Buffer.from(canonicalNrj8nJson(['nrj8n-f01-source-v1', body])),
				this.sourceKey,
			).toString('hex'),
		};
	}
	private async journal(
		p: CanonicalDagPrincipal,
		plan: CanonicalDagPlan,
		purpose: 'plan/register' | 'run/status',
	) {
		const t = { workflowId: plan.workflowId, revisionDigest: plan.revision };
		if (!(await this.authorize(p, t, purpose === 'plan/register' ? 'create' : 'refresh')))
			throw denied();
		const base = this.config.journal,
			token = this.readSecret(base.tokenEnv);
		if (!token || !/^[!-~]{32,8192}$/.test(token)) throw unavailable();
		const request =
				purpose === 'plan/register'
					? canonicalDagRegistration(plan)
					: { ...canonicalDagRegistration(plan), runId: canonicalDagRunId(plan) },
			requestDigest = canonicalDagDigest(request);
		const ctrl = new AbortController(),
			timeout = setTimeout(() => ctrl.abort(), 5000);
		try {
			const response = await this.transport(base.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: {
					Authorization: 'Bearer ' + token,
					Accept: 'application/json',
					'Content-Type': 'application/json',
					'Cache-Control': 'no-store',
				},
				body: canonicalNrj8nJson({ principal: p, workflowId: plan.workflowId, request }),
				redirect: 'error',
				signal: ctrl.signal,
			});
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const wire = ResponseWire.parse(await readJson(response)),
				b = wire.body,
				key = this.journalKeys.get(b.keyId);
			if (
				!key ||
				!base.keys.some((k) => k.keyId === b.keyId && k.expiresAtMs > Date.now()) ||
				canonicalDagDigest(b.principal) !== canonicalDagDigest(p) ||
				b.workflowId !== plan.workflowId ||
				b.purpose !== purpose ||
				b.requestDigest !== requestDigest ||
				b.expiresAtMs <= Date.now() ||
				b.expiresAtMs > Date.now() + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f41-journal-v1', b])),
					key,
					Buffer.from(wire.signature, 'hex'),
				)
			)
				throw denied();
			return validateCanonicalDagReceipt(plan, b.result);
		} catch (e) {
			if (e instanceof CanonicalDagError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timeout);
		}
	}
	async register(p: CanonicalDagPrincipal, plan: CanonicalDagPlan) {
		return await this.journal(p, plan, 'plan/register');
	}
	async status(p: CanonicalDagPrincipal, plan: CanonicalDagPlan) {
		return await this.journal(p, plan, 'run/status');
	}
}
