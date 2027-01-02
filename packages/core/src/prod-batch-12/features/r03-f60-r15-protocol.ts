import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { isIP } from 'node:net';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Time = z.number().int().positive(),
	Id = z.string().uuid(),
	RemoteRef = z.string().regex(/^[A-Za-z0-9_-]{1,160}$/);
export const BROWSER_ACTUATION_PAUSED_EVENT_TYPE = 'kestrel.r15.task.paused_hitl';
export const BROWSER_ACTUATION_SUCCEEDED_EVENT_TYPE = 'kestrel.r15.task.succeeded';
export const R15_GENESIS = '0'.repeat(64);
export const BrowserScopeSchema = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		workflowId: Ref,
		executionId: Ref,
		nodeId: Ref,
		actorId: Ref,
	})
	.strict();
export type BrowserScope = z.infer<typeof BrowserScopeSchema>;
export const R15ArtifactSchema = z
	.object({
		id: RemoteRef,
		ordinal: z.number().int().positive().max(100),
		kind: z.enum(['screenshot', 'json']),
		mime: z.enum(['image/png', 'image/jpeg', 'application/json']),
		size: z
			.number()
			.int()
			.min(1)
			.max(4 * 1024 * 1024),
		sha256: Digest,
	})
	.strict();
export type R15Artifact = z.infer<typeof R15ArtifactSchema>;
const HumanProof = z
	.object({
		pauseId: Id,
		checkpointDigest: Digest,
		actorId: Ref,
		decision: z.literal('completed-by-human'),
		observedAtMs: Time,
		keyId: Ref,
		signature: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
const EventData = z.discriminatedUnion('kind', [
	z.object({ kind: z.literal('accepted') }).strict(),
	z.object({ kind: z.literal('snapshot') }).strict(),
	z
		.object({ kind: z.literal('paused_hitl'), pauseId: Id, challenge: z.enum(['2fa', 'captcha']) })
		.strict(),
	z.object({ kind: z.literal('resumed_hitl'), approval: HumanProof }).strict(),
	z.object({ kind: z.literal('succeeded') }).strict(),
	z.object({ kind: z.literal('failed'), reasonCode: Ref }).strict(),
	z.object({ kind: z.literal('aborted'), reasonCode: Ref }).strict(),
]);
export const R15EventSchema = z
	.object({
		specversion: z.literal('1.0'),
		id: Id,
		type: z.string().max(80),
		source: z.literal('urn:kestrel:r15:browser-actuation'),
		scope: BrowserScopeSchema,
		operationId: Digest,
		providerTaskId: RemoteRef,
		sequence: z.number().int().min(1).max(10000),
		previousEventDigest: Digest,
		previousCheckpointDigest: Digest,
		checkpointDigest: Digest,
		observedAtMs: Time,
		artifacts: z.array(R15ArtifactSchema).max(20),
		artifactManifestDigest: Digest,
		keyId: Ref,
		data: EventData,
	})
	.strict();
export type R15Event = z.infer<typeof R15EventSchema>;
export const SignedR15EventSchema = z
	.object({ event: R15EventSchema, signature: z.string().regex(/^[a-f0-9]{128}$/) })
	.strict();
export type SignedR15Event = z.infer<typeof SignedR15EventSchema>;
export type R15Status = 'queued' | 'running' | 'paused_hitl' | 'succeeded' | 'failed' | 'aborted';
export type R15State = {
	status: R15Status;
	sequence: number;
	eventDigest: string;
	checkpointDigest: string;
	providerTaskId: string | null;
	artifacts: R15Artifact[];
	pauseId: string | null;
	challenge: '2fa' | 'captcha' | null;
};
export class R15ProtocolError extends Error {
	constructor(
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'R15ProtocolError';
	}
}
const invalid = () =>
	new R15ProtocolError('R15_EVIDENCE_INVALID', 'R15 scope, event lineage or evidence is invalid.');
export const r15Digest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
export const r15BytesDigest = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
export function initialR15State(): R15State {
	return {
		status: 'queued',
		sequence: 0,
		eventDigest: R15_GENESIS,
		checkpointDigest: R15_GENESIS,
		providerTaskId: null,
		artifacts: [],
		pauseId: null,
		challenge: null,
	};
}
function signedMaterial(event: R15Event) {
	return Buffer.from(canonicalNrj8nJson(['nrj8n-r15-event-v1', event]));
}
export function signR15Event(event: R15Event, key: KeyObject) {
	R15EventSchema.parse(event);
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519') throw invalid();
	return { event, signature: sign(null, signedMaterial(event), key).toString('hex') };
}
export function verifyR15Event(
	raw: unknown,
	scope: BrowserScope,
	operationId: string,
	key: KeyObject,
) {
	const signed = SignedR15EventSchema.parse(raw),
		e = signed.event;
	if (
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		e.operationId !== operationId ||
		r15Digest(e.scope) !== r15Digest(scope) ||
		e.type !== 'kestrel.r15.task.' + e.data.kind ||
		!verify(null, signedMaterial(e), key, Buffer.from(signed.signature, 'hex'))
	)
		throw invalid();
	return e;
}
export function approvalMaterial(
	scope: BrowserScope,
	operationId: string,
	providerTaskId: string,
	p: Omit<z.infer<typeof HumanProof>, 'signature'>,
) {
	return Buffer.from(
		canonicalNrj8nJson(['nrj8n-r15-human-approval-v1', scope, operationId, providerTaskId, p]),
	);
}
function approvalValid(e: R15Event, s: R15State, key: KeyObject | undefined) {
	if (
		e.data.kind !== 'resumed_hitl' ||
		!key ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519'
	)
		return false;
	const { signature, ...approval } = e.data.approval;
	return (
		approval.pauseId === s.pauseId &&
		approval.checkpointDigest === s.checkpointDigest &&
		approval.observedAtMs <= e.observedAtMs &&
		e.observedAtMs - approval.observedAtMs <= 300000 &&
		verify(
			null,
			approvalMaterial(e.scope, e.operationId, e.providerTaskId, approval),
			key,
			Buffer.from(signature, 'hex'),
		)
	);
}
function checkArtifacts(previous: R15Artifact[], next: R15Artifact[], manifest: string) {
	const all = [...previous],
		ids = new Set(all.map((a) => a.id));
	let size = all.reduce((n, a) => n + a.size, 0);
	for (const a of next) {
		const correct =
			a.kind === 'json'
				? a.mime === 'application/json'
				: a.mime === 'image/png' || a.mime === 'image/jpeg';
		if (
			!correct ||
			a.ordinal !== all.length + 1 ||
			ids.has(a.id) ||
			(a.kind === 'json' && a.size > 262144)
		)
			throw invalid();
		ids.add(a.id);
		size += a.size;
		all.push(a);
	}
	if (all.length > 100 || size > 8 * 1024 * 1024 || r15Digest(all) !== manifest) throw invalid();
	return all;
}
export function advanceR15State(s: R15State, e: R15Event, approvalKey?: KeyObject): R15State {
	if (
		e.sequence !== s.sequence + 1 ||
		e.previousEventDigest !== s.eventDigest ||
		e.previousCheckpointDigest !== s.checkpointDigest ||
		(s.providerTaskId !== null && e.providerTaskId !== s.providerTaskId) ||
		e.checkpointDigest === R15_GENESIS
	)
		throw invalid();
	let status: R15Status = s.status,
		pauseId = s.pauseId,
		challenge = s.challenge;
	switch (e.data.kind) {
		case 'accepted':
			if (s.status !== 'queued' || e.sequence !== 1 || e.artifacts.length) throw invalid();
			status = 'running';
			break;
		case 'snapshot':
			if (s.status !== 'running') throw invalid();
			break;
		case 'paused_hitl':
			if (s.status !== 'running') throw invalid();
			status = 'paused_hitl';
			pauseId = e.data.pauseId;
			challenge = e.data.challenge;
			break;
		case 'resumed_hitl':
			if (s.status !== 'paused_hitl' || !approvalValid(e, s, approvalKey)) throw invalid();
			status = 'running';
			pauseId = null;
			challenge = null;
			break;
		case 'succeeded':
			if (s.status !== 'running') throw invalid();
			status = 'succeeded';
			break;
		case 'failed':
		case 'aborted':
			if (s.status !== 'running' && s.status !== 'paused_hitl') throw invalid();
			status = e.data.kind;
			pauseId = null;
			challenge = null;
			break;
	}
	const artifacts = checkArtifacts(s.artifacts, e.artifacts, e.artifactManifestDigest);
	return {
		status,
		sequence: e.sequence,
		eventDigest: r15Digest(e),
		checkpointDigest: e.checkpointDigest,
		providerTaskId: e.providerTaskId,
		artifacts,
		pauseId,
		challenge,
	};
}
/** Only deployment-approved public DNS origin and literal path prefix;
 * R15 must additionally enforce resolver/network/redirect restrictions.
 * No request is sent to the portal by NRJ8N itself. */
export function validatePortal(target: string, origin: string, pathPrefix: string) {
	let u: URL, allowed: URL;
	try {
		u = new URL(target);
		allowed = new URL(origin);
	} catch {
		throw invalid();
	}
	const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
	if (
		u.protocol !== 'https:' ||
		u.origin !== allowed.origin ||
		allowed.href !== allowed.origin + '/' ||
		u.username ||
		u.password ||
		u.hash ||
		host === 'localhost' ||
		!host.includes('.') ||
		isIP(host) !== 0 ||
		host.endsWith('.local') ||
		host.endsWith('.internal') ||
		u.port !== '' ||
		!pathPrefix.startsWith('/') ||
		!pathPrefix.endsWith('/') ||
		!u.pathname.startsWith(pathPrefix) ||
		/%(?:2e|2f|5c|00)/i.test(u.pathname) ||
		u.pathname.includes('\\')
	)
		throw invalid();
	return u.href;
}
export function verifyR15Artifact(ref: R15Artifact, bytes: Buffer) {
	R15ArtifactSchema.parse(ref);
	if (bytes.length !== ref.size || r15BytesDigest(bytes) !== ref.sha256) throw invalid();
	if (ref.kind === 'json') {
		const json: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
		canonicalNrj8nJson(json);
		return { kind: 'json' as const, json };
	}
	const png =
			ref.mime === 'image/png' &&
			bytes.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex')),
		jpeg = ref.mime === 'image/jpeg' && bytes.subarray(0, 3).equals(Buffer.from('ffd8ff', 'hex'));
	if (!png && !jpeg) throw invalid();
	return { kind: 'screenshot' as const, bytes, mime: ref.mime };
}
