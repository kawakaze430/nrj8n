import { createHash, createHmac, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import { replayDigest } from './r03-f42-cached-replay';
import {
	LlmReplayError,
	ReplayTraceSchema,
	type ReplayAuthority,
	type ReplayTrace,
} from './r03-f42-llm-replay';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/);
const Principal = z.object({ tenantId: Ref, actorId: Ref }).strict();
const Action = z.enum(['capture', 'read', 'fork']);
type Person = z.infer<typeof Principal>;
type Action = z.infer<typeof Action>;
const Url = z
	.string()
	.max(1024)
	.refine((value) => {
		try {
			const uri = new URL(value);
			return (
				uri.protocol === 'https:' && !uri.username && !uri.password && !uri.search && !uri.hash
			);
		} catch {
			return false;
		}
	});
const Pin = z
	.object({ keyId: Digest, pem: z.string().max(512), expiresAtMs: z.number().int().positive() })
	.strict();
const Service = z.object({ base: Url, keys: z.array(Pin).min(1).max(20) }).strict();
const Binding = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		executionId: Ref,
		revision: Digest,
		planDigest: Digest,
		journalTokenEnv: Env,
		traceTokenEnv: Env,
		grants: z
			.array(z.object({ actorId: Ref, actions: z.array(Action).min(1).max(3) }).strict())
			.min(1)
			.max(500),
	})
	.strict();
const Config = z
	.object({
		journal: Service,
		trace: Service,
		tenants: z
			.array(
				z
					.object({
						tenantId: Ref,
						activeKeyId: Ref,
						keys: z
							.array(z.object({ keyId: Ref, secretEnv: Env }).strict())
							.min(1)
							.max(20),
					})
					.strict(),
			)
			.min(1)
			.max(200),
		bindings: z.array(Binding).min(1).max(1000),
	})
	.strict();
const Checkpoint = z
	.object({
		stepIndex: z.number().int().min(0).max(99),
		nodeId: Ref,
		inputDigest: Digest,
		outputDigest: Digest,
	})
	.strict();
const Evidence = z
	.object({
		runId: Digest,
		planDigest: Digest,
		revision: Digest,
		sequence: z.number().int().positive(),
		tailHash: Digest,
		status: z.literal('completed'),
		completedStepIds: z.array(Ref).min(1).max(100),
		checkpoints: z.array(Checkpoint).min(1).max(100),
	})
	.strict();
const Wire = z
	.object({
		body: z
			.object({
				principal: Principal,
				workflowId: Ref,
				purpose: Ref,
				requestDigest: Digest,
				keyId: Digest,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signature: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
const denied = () =>
	new LlmReplayError(
		403,
		'REPLAY_ACCESS_DENIED',
		'Scoped replay or immutable journal evidence denied.',
	);
const unavailable = () =>
	new LlmReplayError(
		503,
		'REPLAY_AUTHORITY_UNAVAILABLE',
		'Configured replay journal or trace authority unavailable.',
	);
const invalid = () =>
	new LlmReplayError(
		409,
		'REPLAY_TRACE_INVALID',
		'R38 trace does not match the verified F41 checkpoint inventory.',
	);
type Binding = z.infer<typeof Binding>;
type Source = 'journal' | 'trace';
const keyId = (key: KeyObject) =>
	createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex');
async function boundedJson(response: Response): Promise<unknown> {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const item = await reader.read();
			if (item.done) break;
			size += item.value.length;
			if (size > 5 * 1024 * 1024) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(item.value);
		}
		return JSON.parse(
			new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
		) as unknown;
	} finally {
		reader.releaseLock();
	}
}
/** Both providers are independently pinned. F41 authenticates the immutable
 * digest inventory; R38 must provide the actual cached values matching it. */
export class ConfiguredReplayAuthority implements ReplayAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly pins = {
		journal: new Map<string, KeyObject>(),
		trace: new Map<string, KeyObject>(),
	};
	constructor(
		raw: string,
		private readonly workflowId: string,
		private readonly executionId: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly nativeAcl: (p: Person, w: string, action: Action) => Promise<boolean>,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 2 * 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const seen = new Set<string>();
		for (const source of ['journal', 'trace'] as const) {
			for (const pin of this.config[source].keys) {
				if (seen.has(pin.keyId) || !pin.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw unavailable();
				const key = createPublicKey(pin.pem);
				if (key.asymmetricKeyType !== 'ed25519' || keyId(key) !== pin.keyId) throw unavailable();
				seen.add(pin.keyId);
				this.pins[source].set(pin.keyId, key);
			}
		}
		const { tenants, bindings } = this.config;
		if (
			new Set(tenants.map((t) => t.tenantId)).size !== tenants.length ||
			new Set(bindings.map((b) => replayDigest([b.tenantId, b.executionId]))).size !==
				bindings.length ||
			tenants.some(
				(t) =>
					!t.keys.some((k) => k.keyId === t.activeKeyId) ||
					new Set(t.keys.map((k) => k.keyId)).size !== t.keys.length,
			) ||
			bindings.some(
				(b) =>
					!tenants.some((t) => t.tenantId === b.tenantId) ||
					b.journalTokenEnv === b.traceTokenEnv ||
					new Set(b.grants.map((g) => g.actorId)).size !== b.grants.length,
			)
		)
			throw unavailable();
	}
	private binding(p: Person, id: string): Binding | undefined {
		if (id !== this.executionId) return undefined;
		return this.config.bindings.find(
			(b) => b.tenantId === p.tenantId && b.workflowId === this.workflowId && b.executionId === id,
		);
	}
	async authorize(p: Person, id: string, action: Action) {
		return (
			this.binding(p, id)?.grants.some(
				(g) => g.actorId === p.actorId && g.actions.includes(action),
			) === true && (await this.nativeAcl(p, this.workflowId, action))
		);
	}
	private async read(
		source: Source,
		p: Person,
		b: Binding,
		purpose: string,
		request: unknown,
	): Promise<unknown> {
		const config = this.config[source],
			token = this.secret(source === 'journal' ? b.journalTokenEnv : b.traceTokenEnv);
		if (!token || !/^[!-~]{32,8192}$/.test(token)) throw unavailable();
		const abort = new AbortController(),
			timeout = setTimeout(() => abort.abort(), 5000);
		try {
			const response = await this.transport(config.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
				redirect: 'error',
				signal: abort.signal,
				body: JSON.stringify({ principal: p, workflowId: b.workflowId, request }),
			});
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const wire = Wire.parse(await boundedJson(response)),
				body = wire.body,
				key = config.keys.some((k) => k.keyId === body.keyId && k.expiresAtMs > Date.now())
					? this.pins[source].get(body.keyId)
					: undefined;
			const domain = source === 'journal' ? 'nrj8n-f41-journal-v1' : 'nrj8n-r38-replay-trace-v1';
			if (
				!key ||
				replayDigest(body.principal) !== replayDigest(p) ||
				body.workflowId !== b.workflowId ||
				body.purpose !== purpose ||
				body.requestDigest !== replayDigest(request) ||
				body.expiresAtMs <= Date.now() ||
				body.expiresAtMs > Date.now() + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson([domain, body])),
					key,
					Buffer.from(wire.signature, 'hex'),
				)
			)
				throw denied();
			return body.result;
		} catch (error) {
			if (error instanceof LlmReplayError) throw error;
			throw unavailable();
		} finally {
			clearTimeout(timeout);
		}
	}
	async readTrace(p: Person, id: string): Promise<ReplayTrace> {
		const b = this.binding(p, id);
		if (!b || !(await this.authorize(p, id, 'capture'))) throw denied();
		const runId = replayDigest(['f41-run', p.tenantId, b.workflowId, id]),
			operationId = replayDigest(['f01-f41-register-v1', p.tenantId, b.workflowId, id, b.revision]);
		const request = {
			executionId: id,
			revision: b.revision,
			planDigest: b.planDigest,
			operationId,
			runId,
		};
		const proof = Evidence.safeParse(await this.read('journal', p, b, 'replay/journal', request));
		if (!proof.success) throw invalid();
		const evidence = proof.data;
		if (
			evidence.runId !== runId ||
			evidence.planDigest !== b.planDigest ||
			evidence.revision !== b.revision ||
			evidence.checkpoints.length !== evidence.completedStepIds.length ||
			evidence.checkpoints.some(
				(c, i) => c.stepIndex !== i || c.nodeId !== evidence.completedStepIds[i],
			) ||
			new Set(evidence.completedStepIds).size !== evidence.completedStepIds.length
		)
			throw invalid();
		const parsed = ReplayTraceSchema.safeParse(
			await this.read('trace', p, b, 'replay/trace', {
				...request,
				journalDigest: evidence.tailHash,
			}),
		);
		if (!parsed.success) throw invalid();
		const trace = parsed.data;
		if (
			trace.tenantId !== p.tenantId ||
			trace.executionId !== id ||
			trace.workflowRevision !== b.revision ||
			trace.journalDigest !== evidence.tailHash ||
			trace.frames.length !== evidence.checkpoints.length ||
			trace.frames.some((f, i) => {
				const c = evidence.checkpoints[i];
				return (
					f.stepIndex !== i ||
					f.nodeId !== c.nodeId ||
					replayDigest(f.request) !== c.inputDigest ||
					replayDigest(f.response) !== c.outputDigest
				);
			})
		)
			throw invalid();
		return trace;
	}
	async activeKey(p: Person) {
		const tenant = this.config.tenants.find((t) => t.tenantId === p.tenantId);
		return tenant ? await this.resolveKey(p, tenant.activeKeyId) : null;
	}
	async resolveKey(p: Person, id: string) {
		const entry = this.config.tenants
			.find((t) => t.tenantId === p.tenantId)
			?.keys.find((k) => k.keyId === id);
		const secret = entry ? this.secret(entry.secretEnv) : undefined;
		if (!secret || !/^[a-f0-9]{64}$/.test(secret)) return null;
		const master = Buffer.from(secret, 'hex');
		try {
			return {
				keyId: id,
				key: createHmac('sha256', master)
					.update(canonicalNrj8nJson(['nrj8n-f42-tenant-key-v1', p.tenantId, id]))
					.digest(),
			};
		} finally {
			master.fill(0);
		}
	}
}
