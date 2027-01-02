export interface RebacPrincipal {
	tenantId: string;
	actorId: string;
}
export interface RebacTarget {
	resourceType: string;
	resourceId: string;
	relation: string;
}
export interface RemoteRebacCheckInput {
	tenantId: string;
	resourceType: string;
	resourceId: string;
	relation: string;
	subjectId: string;
	consistency: 'fully_consistent';
}
export interface RemoteRebacReceipt {
	request: RemoteRebacCheckInput;
	permission: 'HAS_PERMISSION' | 'NO_PERMISSION' | 'CONDITIONAL_PERMISSION';
	zedToken: string;
}
export type RemoteRebacCheckFn = (
	input: RemoteRebacCheckInput,
	signal: AbortSignal,
) => Promise<RemoteRebacReceipt>;
export interface RebacDecision {
	decision: 'ALLOW' | 'DENY';
	reason:
		| 'remote_verified'
		| 'local_denied'
		| 'remote_denied'
		| 'remote_unavailable'
		| 'invalid_receipt'
		| 'policy_changed';
	zedToken: string | null;
	degradedFallbackUsed: boolean;
}

function identifier(value: string) {
	if (
		typeof value !== 'string' ||
		!value ||
		Buffer.byteLength(value, 'utf8') > 128 ||
		value.includes('\0')
	)
		throw new Error('Invalid ReBAC identifier.');
	return value;
}

/** Encode tenant and local ID as distinct base64url components; no caller token
 * or subject is accepted. All resource/subject namespaces include the tenant. */
export function buildScopedRebacRequest(
	principal: RebacPrincipal,
	target: RebacTarget,
): RemoteRebacCheckInput {
	const tenant = identifier(principal.tenantId);
	const objectId = (local: string) =>
		Buffer.from(tenant, 'utf8').toString('base64url') +
		'/' +
		Buffer.from(identifier(local), 'utf8').toString('base64url');
	if (
		!/^[a-z][a-z0-9_]{0,63}$/.test(target.resourceType) ||
		!/^[a-z][a-z0-9_]{0,63}$/.test(target.relation)
	)
		throw new Error('Invalid ReBAC schema names.');
	return {
		tenantId: tenant,
		resourceType: target.resourceType,
		resourceId: objectId(target.resourceId),
		relation: target.relation,
		subjectId: objectId(principal.actorId),
		consistency: 'fully_consistent',
	};
}

export function denyRebac(
	reason: Exclude<RebacDecision['reason'], 'remote_verified'>,
	degradedFallbackUsed = false,
): RebacDecision {
	return { decision: 'DENY', reason, zedToken: null, degradedFallbackUsed };
}

/** Only an authoritative fully consistent provider response with exact
 * request identity and a real opaque ZedToken may permit access. */
export function validateRebacReceipt(
	expected: RemoteRebacCheckInput,
	receipt: RemoteRebacReceipt,
): RebacDecision {
	if (
		!receipt ||
		!receipt.request ||
		receipt.request.tenantId !== expected.tenantId ||
		receipt.request.resourceType !== expected.resourceType ||
		receipt.request.resourceId !== expected.resourceId ||
		receipt.request.relation !== expected.relation ||
		receipt.request.subjectId !== expected.subjectId ||
		receipt.request.consistency !== expected.consistency ||
		typeof receipt.zedToken !== 'string' ||
		!receipt.zedToken.trim() ||
		Buffer.byteLength(receipt.zedToken, 'utf8') > 4096
	)
		return denyRebac('invalid_receipt', true);
	if (receipt.permission !== 'HAS_PERMISSION') return denyRebac('remote_denied');
	return {
		decision: 'ALLOW',
		reason: 'remote_verified',
		zedToken: receipt.zedToken,
		degradedFallbackUsed: false,
	};
}
export async function evaluateRebac(
	principal: RebacPrincipal,
	target: RebacTarget,
	localEffect: 'allow' | 'deny' | null,
	remote: RemoteRebacCheckFn | null,
): Promise<RebacDecision> {
	if (localEffect !== 'allow') return denyRebac('local_denied');
	if (!remote) return denyRebac('remote_unavailable', true);
	const request = buildScopedRebacRequest(principal, target);
	const controller = new AbortController();
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		const timeout = new Promise<never>((_resolve, reject) => {
			timer = setTimeout(() => {
				controller.abort();
				reject(new Error('ReBAC deadline exceeded.'));
			}, 400);
		});
		return validateRebacReceipt(
			request,
			await Promise.race([remote(request, controller.signal), timeout]),
		);
	} catch {
		return denyRebac('remote_unavailable', true);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}
