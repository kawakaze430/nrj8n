export interface CanvasPrincipal {
	tenantId: string;
	actorId: string;
	clientId: string;
}
export interface CanvasCursor {
	actorId: string;
	clientId: string;
	x: number;
	y: number;
	nodeId: string | null;
	expiresAtMs: number;
}
export interface CanvasSnapshot {
	tenantId: string;
	workflowId: string;
	documentId: string;
	revision: number;
	stateDigest: string;
	nodeIds: string[];
	cursors: CanvasCursor[];
}
export interface CanvasLock {
	actorId: string;
	clientId: string;
	leaseToken: string;
	expiresAtMs: number;
}
export interface CanvasComment {
	id: string;
	nodeId: string;
	rootId: string;
	parentId: string | null;
	resolved: boolean;
}
const id = (value: string) =>
	typeof value === 'string' &&
	/^[a-zA-Z0-9_.:-]{1,128}$/.test(value) &&
	!['__proto__', 'prototype', 'constructor'].includes(value);
export function validateCanvasSnapshot(
	p: CanvasPrincipal,
	workflowId: string,
	snapshot: CanvasSnapshot,
	now: number,
	expectedDocumentId?: string,
) {
	if (
		!snapshot ||
		snapshot.tenantId !== p.tenantId ||
		snapshot.workflowId !== workflowId ||
		(expectedDocumentId !== undefined && snapshot.documentId !== expectedDocumentId) ||
		!id(snapshot.documentId) ||
		!Number.isSafeInteger(snapshot.revision) ||
		snapshot.revision < 1 ||
		!/^[a-f0-9]{64}$/.test(snapshot.stateDigest) ||
		!Array.isArray(snapshot.nodeIds) ||
		snapshot.nodeIds.length > 1000 ||
		new Set(snapshot.nodeIds).size !== snapshot.nodeIds.length ||
		snapshot.nodeIds.some((n) => !id(n)) ||
		!Array.isArray(snapshot.cursors) ||
		snapshot.cursors.length > 100 ||
		new Set(snapshot.cursors.map((c) => c.clientId)).size !== snapshot.cursors.length ||
		snapshot.cursors.some(
			(c) =>
				!id(c.actorId) ||
				!id(c.clientId) ||
				!Number.isFinite(c.x) ||
				Math.abs(c.x) > 1_000_000 ||
				!Number.isFinite(c.y) ||
				Math.abs(c.y) > 1_000_000 ||
				!Number.isSafeInteger(c.expiresAtMs) ||
				c.expiresAtMs > now + 60_000 ||
				(c.nodeId !== null && !snapshot.nodeIds.includes(c.nodeId)),
		)
	)
		throw new Error('Invalid canonical canvas snapshot.');
	return {
		documentId: snapshot.documentId,
		revision: snapshot.revision,
		stateDigest: snapshot.stateDigest,
		nodeIds: [...snapshot.nodeIds],
		cursors: snapshot.cursors
			.filter((c) => c.expiresAtMs > now)
			.map((c) => ({
				actorId: c.actorId,
				clientId: c.clientId,
				x: c.x,
				y: c.y,
				nodeId: c.nodeId,
				expiresAtMs: c.expiresAtMs,
			})),
	};
}
export function canUseCanvasLock(
	p: CanvasPrincipal,
	lock: CanvasLock | null,
	token: string,
	now: number,
) {
	return (
		lock !== null &&
		lock.actorId === p.actorId &&
		lock.clientId === p.clientId &&
		lock.leaseToken === token &&
		Number.isSafeInteger(lock.expiresAtMs) &&
		lock.expiresAtMs > now
	);
}
export function resolveThreadParent(
	nodeId: string,
	parent: CanvasComment | null,
	root: CanvasComment | null,
) {
	if (parent === null) {
		if (root !== null) throw new Error('Unexpected comment root.');
		return null;
	}
	if (
		!root ||
		parent.nodeId !== nodeId ||
		root.nodeId !== nodeId ||
		root.id !== parent.rootId ||
		root.rootId !== root.id ||
		root.parentId !== null ||
		root.resolved
	)
		throw new Error('Comment parent/root is mismatched or resolved.');
	return root.id;
}
