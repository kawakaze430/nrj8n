import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export const PLATFORM_PARTICIPANTS = ['R03', 'R08', 'R11', 'R15', 'R38', 'R40'] as const;
export const PLATFORM_WORKFLOW_REPOS = [
	'R40',
	'R11',
	'R38',
	'R03',
	'R15',
	'R25',
	'R07',
	'R08',
] as const;
export type PipelineRepo = (typeof PLATFORM_WORKFLOW_REPOS)[number];
export interface PlatformStage {
	repo: PipelineRepo;
	dependsOn: PipelineRepo[];
	contractRef: string;
}
export interface PlatformPrincipal {
	tenantId: string;
	actorId: string;
	workspaceId: string;
	audience: 'P3-KESTREL-AGENTIC-OS';
	rebacDecisionDigest: string;
	policyRevision: string;
	expiresAtMs: number;
}
export interface PlatformBindingReceipt {
	tenantId: string;
	workspaceId: string;
	actorId: string;
	planDigest: string;
	authorizationDigest: string;
	repo: PipelineRepo;
	contractRef: string;
	status: 'available' | 'unavailable';
	traceparent: string;
	issuedAtMs: number;
	expiresAtMs: number;
	keyId: string;
}
export class PlatformProtocolError extends Error {}
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const hex = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const exact = (v: unknown, k: string) =>
	!!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(',') === k;
export const platformDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
export function validPlatformTraceparent(v: string) {
	if (typeof v !== 'string') return false;
	const m = /^00-([a-f0-9]{32})-([a-f0-9]{16})-([a-f0-9]{2})$/.exec(v);
	return !!m && m[1] !== '0'.repeat(32) && m[2] !== '0'.repeat(16);
}
export function validatePlatformPrincipal(p: PlatformPrincipal, now: number) {
	if (
		!exact(
			p,
			'actorId,audience,expiresAtMs,policyRevision,rebacDecisionDigest,tenantId,workspaceId',
		) ||
		![p.actorId, p.tenantId, p.workspaceId, p.policyRevision].every(ref) ||
		p.audience !== 'P3-KESTREL-AGENTIC-OS' ||
		!hex(p.rebacDecisionDigest) ||
		!Number.isSafeInteger(p.expiresAtMs) ||
		p.expiresAtMs <= now ||
		p.expiresAtMs > now + 3600000
	)
		throw new PlatformProtocolError('Invalid exact trusted OIDC/ReBAC binding.');
	return p;
}
export function validateIntegrationPipelineDag(stages: PlatformStage[]) {
	if (!Array.isArray(stages) || stages.length < 1 || stages.length > 8)
		throw new PlatformProtocolError('Invalid bounded integration pipeline.');
	const byRepo = new Map<PipelineRepo, PlatformStage>();
	for (const s of stages) {
		if (
			!exact(s, 'contractRef,dependsOn,repo') ||
			!PLATFORM_WORKFLOW_REPOS.includes(s.repo) ||
			byRepo.has(s.repo) ||
			!ref(s.contractRef) ||
			!Array.isArray(s.dependsOn) ||
			s.dependsOn.length > 7 ||
			new Set(s.dependsOn).size !== s.dependsOn.length ||
			s.dependsOn.includes(s.repo)
		)
			throw new PlatformProtocolError('Duplicate or invalid pipeline stage.');
		byRepo.set(s.repo, s);
	}
	if (!byRepo.has('R03'))
		throw new PlatformProtocolError('R03 canonical local workflow stage missing.');
	for (const s of stages)
		if (s.dependsOn.some((d) => !byRepo.has(d)))
			throw new PlatformProtocolError('Unknown integration dependency.');
	const order: PipelineRepo[] = [],
		pending = new Set(byRepo.keys());
	while (pending.size) {
		const ready = [...pending]
			.filter((r) => byRepo.get(r)?.dependsOn.every((d) => order.includes(d)))
			.sort();
		if (!ready.length) throw new PlatformProtocolError('Cyclic integration pipeline.');
		for (const r of ready) {
			pending.delete(r);
			order.push(r);
		}
	}
	return { topologicalOrder: order, isAcyclic: true };
}
export function validateP3Contract(stages: PlatformStage[]) {
	const result = validateIntegrationPipelineDag(stages),
		byRepo = new Map(stages.map((s) => [s.repo, s]));
	const chain = ['R40', 'R11', 'R38', 'R03', 'R15', 'R25', 'R07'] as const;
	for (let i = 1; i < chain.length; i++) {
		const stage = byRepo.get(chain[i]);
		if (!stage?.dependsOn.includes(chain[i - 1]))
			throw new PlatformProtocolError('Missing required P3 dependency edge.');
	}
	if (!byRepo.has('R08') || !byRepo.get('R03')?.dependsOn.includes('R08'))
		throw new PlatformProtocolError(
			'Native R08 credential authority must precede workflow execution.',
		);
	return result;
}
export function signPlatformReceipt(r: PlatformBindingReceipt, k: KeyObject) {
	if (k.type !== 'private' || k.asymmetricKeyType !== 'ed25519')
		throw new PlatformProtocolError('Invalid bridge signing key.');
	return sign(null, Buffer.from(canonicalNrj8nJson(['f40-capability-probe-v1', r])), k).toString(
		'hex',
	);
}
export function verifyPlatformReceipt(
	r: PlatformBindingReceipt,
	p: PlatformPrincipal,
	stage: PlatformStage,
	planDigest: string,
	traceparent: string,
	now: number,
	sig: string,
	k: KeyObject,
) {
	validatePlatformPrincipal(p, now);
	if (
		!exact(
			r,
			'actorId,authorizationDigest,contractRef,expiresAtMs,issuedAtMs,keyId,planDigest,repo,status,tenantId,traceparent,workspaceId',
		) ||
		r.tenantId !== p.tenantId ||
		r.actorId !== p.actorId ||
		r.workspaceId !== p.workspaceId ||
		r.planDigest !== planDigest ||
		r.authorizationDigest !== platformDigest(p) ||
		r.repo !== stage.repo ||
		r.contractRef !== stage.contractRef ||
		r.traceparent !== traceparent ||
		!validPlatformTraceparent(traceparent) ||
		!ref(r.keyId) ||
		!['available', 'unavailable'].includes(r.status) ||
		!Number.isSafeInteger(r.issuedAtMs) ||
		!Number.isSafeInteger(r.expiresAtMs) ||
		r.issuedAtMs > now + 5000 ||
		now - r.issuedAtMs > 60000 ||
		r.expiresAtMs <= now ||
		r.expiresAtMs > p.expiresAtMs ||
		r.expiresAtMs - r.issuedAtMs > 60000 ||
		!/^[a-f0-9]{128}$/.test(sig) ||
		k.type !== 'public' ||
		k.asymmetricKeyType !== 'ed25519' ||
		!verify(
			null,
			Buffer.from(canonicalNrj8nJson(['f40-capability-probe-v1', r])),
			k,
			Buffer.from(sig, 'hex'),
		)
	)
		throw new PlatformProtocolError('Invalid scoped native capability receipt.');
	return r;
}
/** Timeout covers read-only negotiation only, not side-effect dispatch. An abort is
 * a request to stop, not evidence that an external operation was cancelled. */
export async function boundedPlatformProbe<T>(
	probe: (signal: AbortSignal) => Promise<T>,
	timeoutMs = 450,
): Promise<
	| { state: 'available'; value: T; elapsedMs: number }
	| { state: 'unavailable'; code: 'OWNxx_PROVIDER_UNAVAILABLE'; elapsedMs: number }
> {
	if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 450)
		throw new PlatformProtocolError('Invalid fallback time budget.');
	const started = performance.now(),
		controller = new AbortController();
	let timeout: ReturnType<typeof setTimeout> | undefined;
	try {
		const result = await Promise.race([
			Promise.resolve().then(async () => await probe(controller.signal)),
			new Promise<never>((_, reject) => {
				timeout = setTimeout(() => {
					controller.abort();
					reject(new PlatformProtocolError('Native capability probe unavailable.'));
				}, timeoutMs);
			}),
		]);
		return { state: 'available', value: result, elapsedMs: performance.now() - started };
	} catch {
		return {
			state: 'unavailable',
			code: 'OWNxx_PROVIDER_UNAVAILABLE',
			elapsedMs: performance.now() - started,
		};
	} finally {
		if (timeout !== undefined) clearTimeout(timeout);
		controller.abort();
	}
}

export interface PlatformOidcClaims {
	iss: string;
	aud: 'P3-KESTREL-AGENTIC-OS';
	sub: string;
	tenantId: string;
	workspaceId: string;
	scope: string;
	iat: number;
	nbf: number;
	exp: number;
	jti: string;
}
export interface PlatformAuthorizationReceipt {
	tenantId: string;
	actorId: string;
	workspaceId: string;
	tokenDigest: string;
	action: 'bootstrap' | 'invoke' | 'detach';
	requestDigest: string;
	decisionId: string;
	policyRevision: string;
	issuedAtMs: number;
	expiresAtMs: number;
	grantRef: string;
	keyId: string;
}
const jwtPart = (v: string, max: number) => {
	if (!v || v.length > max || !/^[A-Za-z0-9_-]+$/.test(v))
		throw new PlatformProtocolError('Invalid JWT encoding.');
	const b = Buffer.from(v, 'base64url');
	if (b.toString('base64url') !== v) throw new PlatformProtocolError('Non-canonical JWT encoding.');
	return b;
};
function jwtObject(v: string, max: number): Record<string, unknown> {
	let decoded: unknown;
	try {
		decoded = JSON.parse(
			new TextDecoder('utf-8', { fatal: true }).decode(jwtPart(v, max)),
		) as unknown;
	} catch {
		throw new PlatformProtocolError('Invalid JWT encoding or JSON.');
	}
	if (
		!decoded ||
		typeof decoded !== 'object' ||
		Array.isArray(decoded) ||
		Object.getPrototypeOf(decoded) !== Object.prototype
	)
		throw new PlatformProtocolError('Invalid JWT object.');
	return decoded as Record<string, unknown>;
}
export function inspectPlatformJwt(token: string) {
	if (typeof token !== 'string' || token.length > 16384)
		throw new PlatformProtocolError('Invalid platform JWT size.');
	const parts = token.split('.');
	if (parts.length !== 3) throw new PlatformProtocolError('Invalid JWT framing.');
	const header = jwtObject(parts[0], 1024);
	if (
		!exact(header, 'alg,kid,typ') ||
		header.alg !== 'RS256' ||
		header.typ !== 'at+jwt' ||
		!ref(header.kid)
	)
		throw new PlatformProtocolError('Unsupported JWT header or key.');
	return { parts, keyId: header.kid };
}
function verifyOidcLifetime(c: Record<string, unknown>, now: number) {
	const iat = Number(c.iat),
		nbf = Number(c.nbf),
		exp = Number(c.exp);
	if (
		iat <= 0 ||
		nbf <= 0 ||
		nbf > now ||
		iat > now + 5 ||
		exp <= now ||
		exp <= nbf ||
		exp <= iat ||
		exp - iat > 3600
	)
		throw new PlatformProtocolError('Expired or premature platform JWT.');
}
export function verifyPlatformOidc(
	token: string,
	expectedIssuer: string,
	key: KeyObject,
	nowMs: number,
): { claims: PlatformOidcClaims; tokenDigest: string } {
	const { parts } = inspectPlatformJwt(token);
	if (
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'rsa' ||
		(key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048 ||
		!Number.isSafeInteger(nowMs) ||
		nowMs <= 0 ||
		!verify(
			'RSA-SHA256',
			Buffer.from(parts[0] + '.' + parts[1], 'ascii'),
			key,
			jwtPart(parts[2], 1024),
		)
	)
		throw new PlatformProtocolError('Invalid platform JWT signature.');
	const c = jwtObject(parts[1], 12288),
		now = Math.floor(nowMs / 1000);
	if (
		!exact(c, 'aud,exp,iat,iss,jti,nbf,scope,sub,tenantId,workspaceId') ||
		c.iss !== expectedIssuer ||
		!expectedIssuer.startsWith('https://') ||
		c.aud !== 'P3-KESTREL-AGENTIC-OS' ||
		![c.sub, c.tenantId, c.workspaceId, c.jti].every(ref) ||
		typeof c.scope !== 'string' ||
		c.scope.length > 128 ||
		!c.scope.split(' ').every((v) => ['r03:bootstrap', 'r03:invoke', 'r03:detach'].includes(v)) ||
		new Set(c.scope.split(' ')).size !== c.scope.split(' ').length ||
		!Number.isSafeInteger(c.iat) ||
		!Number.isSafeInteger(c.nbf) ||
		!Number.isSafeInteger(c.exp)
	)
		throw new PlatformProtocolError('Invalid scoped platform JWT claims.');
	verifyOidcLifetime(c, now);
	return {
		claims: c as unknown as PlatformOidcClaims,
		tokenDigest: createHash('sha256').update(token, 'utf8').digest('hex'),
	};
}
export function signPlatformAuthorization(r: PlatformAuthorizationReceipt, k: KeyObject) {
	if (k.type !== 'private' || k.asymmetricKeyType !== 'ed25519')
		throw new PlatformProtocolError('Invalid R22 signing key.');
	return sign(null, Buffer.from(canonicalNrj8nJson(['f40-r22-authorization-v1', r])), k).toString(
		'hex',
	);
}
export function verifyPlatformAuthorization(
	r: PlatformAuthorizationReceipt,
	claims: PlatformOidcClaims,
	tokenDigest: string,
	action: PlatformAuthorizationReceipt['action'],
	requestDigest: string,
	now: number,
	sig: string,
	k: KeyObject,
): PlatformPrincipal {
	if (
		!exact(
			r,
			'action,actorId,decisionId,expiresAtMs,grantRef,issuedAtMs,keyId,policyRevision,requestDigest,tenantId,tokenDigest,workspaceId',
		) ||
		r.tenantId !== claims.tenantId ||
		r.actorId !== claims.sub ||
		r.workspaceId !== claims.workspaceId ||
		r.tokenDigest !== tokenDigest ||
		r.action !== action ||
		r.requestDigest !== requestDigest ||
		!hex(tokenDigest) ||
		!hex(requestDigest) ||
		![r.decisionId, r.policyRevision, r.grantRef, r.keyId].every(ref) ||
		!Number.isSafeInteger(r.issuedAtMs) ||
		!Number.isSafeInteger(r.expiresAtMs) ||
		r.issuedAtMs > now + 5000 ||
		now - r.issuedAtMs > 60000 ||
		r.expiresAtMs <= now ||
		r.expiresAtMs > claims.exp * 1000 ||
		r.expiresAtMs - r.issuedAtMs > 300000 ||
		!claims.scope.split(' ').includes('r03:' + action) ||
		!/^[a-f0-9]{128}$/.test(sig) ||
		k.type !== 'public' ||
		k.asymmetricKeyType !== 'ed25519' ||
		!verify(
			null,
			Buffer.from(canonicalNrj8nJson(['f40-r22-authorization-v1', r])),
			k,
			Buffer.from(sig, 'hex'),
		)
	)
		throw new PlatformProtocolError(
			'R22 authorization receipt does not bind the exact live JWT, scope and request.',
		);
	const principal: PlatformPrincipal = {
		tenantId: r.tenantId,
		actorId: r.actorId,
		workspaceId: r.workspaceId,
		audience: 'P3-KESTREL-AGENTIC-OS',
		rebacDecisionDigest: platformDigest(r),
		policyRevision: r.policyRevision,
		expiresAtMs: r.expiresAtMs,
	};
	return validatePlatformPrincipal(principal, now);
}
export interface PlatformDispatchReceipt {
	tenantId: string;
	workspaceId: string;
	bindingId: string;
	operationId: string;
	requestDigest: string;
	traceparent: string;
	providerRunRef: string;
	acceptedAtMs: number;
	keyId: string;
}
export function signPlatformDispatch(r: PlatformDispatchReceipt, k: KeyObject) {
	if (k.type !== 'private' || k.asymmetricKeyType !== 'ed25519')
		throw new PlatformProtocolError('Invalid dispatch signing key.');
	return sign(null, Buffer.from(canonicalNrj8nJson(['f40-native-dispatch-v1', r])), k).toString(
		'hex',
	);
}
export function verifyPlatformDispatch(
	r: PlatformDispatchReceipt,
	expected: Omit<PlatformDispatchReceipt, 'providerRunRef' | 'acceptedAtMs' | 'keyId'>,
	now: number,
	sig: string,
	k: KeyObject,
) {
	if (
		!exact(
			r,
			'acceptedAtMs,bindingId,keyId,operationId,providerRunRef,requestDigest,tenantId,traceparent,workspaceId',
		) ||
		r.tenantId !== expected.tenantId ||
		r.workspaceId !== expected.workspaceId ||
		r.bindingId !== expected.bindingId ||
		r.operationId !== expected.operationId ||
		r.requestDigest !== expected.requestDigest ||
		r.traceparent !== expected.traceparent ||
		!validPlatformTraceparent(r.traceparent) ||
		!hex(r.operationId) ||
		!hex(r.requestDigest) ||
		!ref(r.providerRunRef) ||
		!ref(r.keyId) ||
		!Number.isSafeInteger(r.acceptedAtMs) ||
		r.acceptedAtMs <= 0 ||
		r.acceptedAtMs > now + 5000 ||
		!/^[a-f0-9]{128}$/.test(sig) ||
		k.type !== 'public' ||
		k.asymmetricKeyType !== 'ed25519' ||
		!verify(
			null,
			Buffer.from(canonicalNrj8nJson(['f40-native-dispatch-v1', r])),
			k,
			Buffer.from(sig, 'hex'),
		)
	)
		throw new PlatformProtocolError('Invalid native dispatch receipt.');
	return r;
}
