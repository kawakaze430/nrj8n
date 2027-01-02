import { createHash, createPublicKey, randomUUID, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	canonicalBridgeEvent,
	CloudEventsBridgeError,
	type BridgePrincipal,
} from './r03-f13-cloudevents-bridge';

const Id = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const EventType = z.string().min(1).max(255);
const Url = z
	.string()
	.max(2048)
	.refine((v) => {
		try {
			const u = new URL(v);
			return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash;
		} catch {
			return false;
		}
	});
const Transport = z
	.object({
		url: Url,
		tokenEnv: z.string().regex(/^NRJ8N_F13_[A-Z0-9_]{1,100}$/),
		publicKeyPem: z.string().min(1).max(512),
	})
	.strict();
const Target = z
	.object({
		workflowId: Id,
		versionId: Id,
		nodeId: Id,
		eventTypes: z.array(EventType).min(1).max(200),
		eventSources: z.array(z.string().min(1).max(1024)).min(1).max(100),
	})
	.strict();
const Binding = z
	.object({
		tenantId: Id,
		workerActorId: Id,
		source: Transport,
		targets: z.array(Target).min(1).max(100),
		grants: z
			.array(z.object({ actorId: Id, workflowIds: z.array(Id).min(1).max(100) }).strict())
			.min(1)
			.max(200),
	})
	.strict();
const Config = z
	.object({ schemaVersion: z.literal(1), bindings: z.array(Binding).min(1).max(100) })
	.strict();
const Wire = z
	.object({
		body: z
			.object({
				contract: z.literal('contracts.workflow.cloudevents.v1'),
				schemaVersion: z.literal(1),
				tenantId: Id,
				actorId: Id,
				purpose: z.literal('read-event'),
				operationId: z.string().uuid(),
				nonce: z.string().uuid(),
				requestDigest: z.string().regex(/^[a-f0-9]{64}$/),
				expiresAtMs: z.number().int().positive(),
				result: z.object({ eventRef: Id, event: z.unknown() }).strict(),
			})
			.strict(),
		signatureHex: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
type Endpoint = z.infer<typeof Transport>;
const fail = () =>
	new CloudEventsBridgeError(
		503,
		'BRIDGE_SOURCE_UNAVAILABLE',
		'Canonical signed event source unavailable.',
	);
const digest = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
async function read(response: Response) {
	if (!response.ok || !response.body) throw fail();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const part = await reader.read();
			if (part.done) break;
			size += part.value.byteLength;
			if (size > 1100000) {
				await reader.cancel();
				throw fail();
			}
			chunks.push(part.value);
		}
		return Wire.parse(
			JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(Buffer.concat(chunks))),
		);
	} finally {
		reader.releaseLock();
	}
}

/** The canonical F02/F50-owned event source is read by opaque reference.
 * No caller-supplied broker URL, unverified event body or target revision. */
export class ConfiguredF13Source {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<Endpoint, KeyObject>();
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 512 * 1024) throw fail();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const tenants = new Set<string>(),
			tokens = new Set<string>();
		for (const b of this.config.bindings) {
			const token = this.secret(b.source.tokenEnv);
			if (
				tenants.has(b.tenantId) ||
				!token ||
				!/^[!-~]{16,8192}$/.test(token) ||
				tokens.has(token) ||
				new Set(b.targets.map((t) => t.workflowId)).size !== b.targets.length ||
				new Set(b.grants.map((g) => g.actorId)).size !== b.grants.length
			)
				throw fail();
			tenants.add(b.tenantId);
			tokens.add(token);
			const key = createPublicKey(b.source.publicKeyPem);
			if (key.asymmetricKeyType !== 'ed25519') throw fail();
			this.keys.set(b.source, key);
			for (const grant of b.grants)
				if (grant.workflowIds.some((id) => !b.targets.some((t) => t.workflowId === id)))
					throw fail();
		}
	}
	private binding(tenant: string) {
		const b = this.config.bindings.find((x) => x.tenantId === tenant);
		if (!b) throw fail();
		return b;
	}
	workers() {
		return this.config.bindings.map((b) => ({ tenantId: b.tenantId, actorId: b.workerActorId }));
	}
	target(tenant: string, workflowId: string) {
		return this.binding(tenant).targets.find((t) => t.workflowId === workflowId);
	}
	allowed(p: BridgePrincipal, workflowId: string, worker = false) {
		const b = this.binding(p.tenantId);
		return (
			this.target(p.tenantId, workflowId) !== undefined &&
			(worker
				? p.actorId === b.workerActorId
				: b.grants.some((g) => g.actorId === p.actorId && g.workflowIds.includes(workflowId)))
		);
	}
	eventTypeAllowed(p: BridgePrincipal, workflowId: string, eventType: string) {
		return (
			this.allowed(p, workflowId) &&
			this.target(p.tenantId, workflowId)?.eventTypes.includes(eventType) === true
		);
	}
	async readEvent(p: BridgePrincipal, workflowId: string, eventType: string, eventRef: string) {
		if (!Id.safeParse(eventRef).success || !this.eventTypeAllowed(p, workflowId, eventType))
			throw fail();
		const b = this.binding(p.tenantId),
			endpoint = b.source,
			key = this.keys.get(endpoint),
			token = this.secret(endpoint.tokenEnv);
		if (!key || !token || !/^[!-~]{16,8192}$/.test(token)) throw fail();
		const operationId = randomUUID(),
			nonce = randomUUID(),
			request = { workflowId, eventType, eventRef },
			requestDigest = digest(request),
			body = canonicalNrj8nJson({
				contract: 'contracts.workflow.cloudevents.v1',
				schemaVersion: 1,
				principal: p,
				purpose: 'read-event',
				operationId,
				nonce,
				request,
			});
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 5000);
		try {
			const reply = await this.transport(endpoint.url, {
				method: 'POST',
				redirect: 'error',
				signal: controller.signal,
				headers: {
					Authorization: 'Bearer ' + token,
					'Content-Type': 'application/json',
					Accept: 'application/json',
					'Cache-Control': 'no-store',
				},
				body,
			});
			const wire = await read(reply),
				r = wire.body,
				now = Date.now();
			if (
				controller.signal.aborted ||
				r.tenantId !== p.tenantId ||
				r.actorId !== p.actorId ||
				r.operationId !== operationId ||
				r.nonce !== nonce ||
				r.requestDigest !== requestDigest ||
				r.expiresAtMs <= now ||
				r.expiresAtMs > now + 300000 ||
				r.result.eventRef !== eventRef ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f13-source-v1', r])),
					key,
					Buffer.from(wire.signatureHex, 'hex'),
				)
			)
				throw fail();
			const event = canonicalBridgeEvent(r.result.event).event;
			if (
				event.tenantid !== p.tenantId ||
				event.type !== eventType ||
				!this.target(p.tenantId, workflowId)?.eventSources.includes(event.source)
			)
				throw fail();
			return event;
		} catch {
			throw fail();
		} finally {
			clearTimeout(timer);
		}
	}
}
