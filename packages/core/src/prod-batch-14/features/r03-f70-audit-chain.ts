import { createHash, verify, type KeyObject } from 'node:crypto';

export const GENESIS_AUDIT_HASH = '0'.repeat(64);
export type AuditSource =
	| 'workflow-engine'
	| 'credential-vault'
	| 'hitl-service'
	| 'execution-engine';
export type AuditCategory =
	| 'workflow_edit'
	| 'credential_access'
	| 'hitl_approval'
	| 'execution_outcome';
export type AuditExportTarget = 'siem_splunk' | 'siem_datadog' | 'ocsf_json' | 'r01_signed_pdf';
export interface AuditEvent {
	tenantId: string;
	source: AuditSource;
	eventId: string;
	category: AuditCategory;
	actorId: string;
	resourceId: string;
	action: string;
	outcome: 'success' | 'denied' | 'failure';
	occurredAtMs: number;
}
export interface SignedAuditEvent {
	event: AuditEvent;
	keyId: string;
	signatureHex: string;
}
export interface ChainedAuditEntry {
	sequence: string;
	prevHash: string;
	entryHash: string;
	eventDigest: string;
	signed: SignedAuditEvent;
}
export interface AuditPacketManifest {
	tenantId: string;
	packetId: string;
	fromSequence: string;
	toSequence: string;
	entryCount: number;
	anchorHash: string;
	tailHash: string;
	merkleRoot: string;
	sealedAtMs: number;
	retentionYears: number;
	retainUntilMs: number;
	exportTarget: AuditExportTarget;
}
export interface SignedAuditPacket {
	manifest: AuditPacketManifest;
	keyId: string;
	signatureHex: string;
	entries: ChainedAuditEntry[];
}
const uid = (v: unknown, max = 128): v is string =>
	typeof v === 'string' && v.length <= max && /^[A-Za-z0-9_.:/-]+$/.test(v);
const hex = (v: unknown, n = 64): v is string =>
	typeof v === 'string' && new RegExp('^[a-f0-9]{' + n + '}$').test(v);
const seq = (v: unknown): v is string =>
	typeof v === 'string' && /^[1-9][0-9]{0,18}$/.test(v) && BigInt(v) <= 9223372036854775807n;
const int = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const exact = (value: unknown, keys: readonly string[]) =>
	!!value &&
	typeof value === 'object' &&
	!Array.isArray(value) &&
	Object.keys(value).sort().join(',') === [...keys].sort().join(',');
const hash = (value: Buffer | string) => createHash('sha256').update(value).digest('hex');
const category: Record<AuditSource, AuditCategory> = {
	'workflow-engine': 'workflow_edit',
	'credential-vault': 'credential_access',
	'hitl-service': 'hitl_approval',
	'execution-engine': 'execution_outcome',
};
const actions: Record<AuditCategory, readonly string[]> = {
	workflow_edit: ['create', 'update', 'publish', 'archive', 'rollback'],
	credential_access: ['read', 'use', 'create', 'rotate', 'revoke'],
	hitl_approval: ['request', 'approve', 'reject', 'expire', 'cancel'],
	execution_outcome: ['start', 'complete', 'fail', 'cancel', 'retry'],
};
export function normalizeAuditEvent(event: AuditEvent): AuditEvent {
	if (
		!event ||
		Object.keys(event).sort().join(',') !==
			[
				'tenantId',
				'source',
				'eventId',
				'category',
				'actorId',
				'resourceId',
				'action',
				'outcome',
				'occurredAtMs',
			]
				.sort()
				.join(',') ||
		![event.tenantId, event.eventId, event.actorId, event.resourceId].every((v) => uid(v)) ||
		!Object.hasOwn(category, event.source) ||
		event.category !== category[event.source] ||
		!actions[event.category].includes(event.action) ||
		!['success', 'denied', 'failure'].includes(event.outcome) ||
		!int(event.occurredAtMs, 1, Number.MAX_SAFE_INTEGER)
	)
		throw new Error('Invalid authoritative audit event.');
	return {
		tenantId: event.tenantId,
		source: event.source,
		eventId: event.eventId,
		category: event.category,
		actorId: event.actorId,
		resourceId: event.resourceId,
		action: event.action,
		outcome: event.outcome,
		occurredAtMs: event.occurredAtMs,
	};
}
export function auditSigningBytes(event: AuditEvent) {
	return Buffer.from(JSON.stringify(['nrj8n-f70-source-v1', normalizeAuditEvent(event)]), 'utf8');
}
export function verifySourceAudit(
	signed: SignedAuditEvent,
	key: KeyObject,
	expected: { tenantId: string; source: AuditSource; eventId: string },
	now: number,
) {
	const event = normalizeAuditEvent(signed.event);
	if (
		!uid(signed.keyId) ||
		!hex(signed.signatureHex, 128) ||
		key.asymmetricKeyType !== 'ed25519' ||
		event.tenantId !== expected.tenantId ||
		event.source !== expected.source ||
		event.eventId !== expected.eventId ||
		!int(now, 1, Number.MAX_SAFE_INTEGER) ||
		event.occurredAtMs > now + 5000 ||
		now - event.occurredAtMs > 365 * 86400 * 1000
	)
		throw new Error('Audit source identity or freshness mismatch.');
	const bytes = auditSigningBytes(event);
	if (!verify(null, bytes, key, Buffer.from(signed.signatureHex, 'hex')))
		throw new Error('Audit source signature invalid.');
	return {
		signed: { event, keyId: signed.keyId, signatureHex: signed.signatureHex },
		eventDigest: hash(bytes),
	};
}
export function chainAuditEntry(
	sequence: string,
	prevHash: string,
	signed: SignedAuditEvent,
): ChainedAuditEntry {
	if (
		!seq(sequence) ||
		!hex(prevHash) ||
		!exact(signed, ['event', 'keyId', 'signatureHex']) ||
		!uid(signed.keyId) ||
		!hex(signed.signatureHex, 128)
	)
		throw new Error('Invalid chain evidence.');
	const event = normalizeAuditEvent(signed.event),
		eventDigest = hash(auditSigningBytes(event));
	const entryHash = hash(
		JSON.stringify([
			'nrj8n-f70-entry-v1',
			event.tenantId,
			sequence,
			prevHash,
			eventDigest,
			signed.keyId,
			signed.signatureHex,
		]),
	);
	return {
		sequence,
		prevHash,
		entryHash,
		eventDigest,
		signed: { event, keyId: signed.keyId, signatureHex: signed.signatureHex },
	};
}
export function verifyAuditChain(
	tenantId: string,
	fromSequence: string,
	anchorHash: string,
	entries: readonly ChainedAuditEntry[],
) {
	if (
		!uid(tenantId) ||
		!seq(fromSequence) ||
		!hex(anchorHash) ||
		!Array.isArray(entries) ||
		entries.length < 1 ||
		entries.length > 200 ||
		(fromSequence === '1' && anchorHash !== GENESIS_AUDIT_HASH)
	)
		throw new Error('Invalid audit range.');
	let previous = anchorHash,
		n = BigInt(fromSequence);
	for (const stored of entries) {
		if (
			!exact(stored, ['sequence', 'prevHash', 'entryHash', 'eventDigest', 'signed']) ||
			!exact(stored.signed, ['event', 'keyId', 'signatureHex']) ||
			stored.sequence !== n.toString() ||
			stored.prevHash !== previous ||
			stored.signed.event.tenantId !== tenantId
		)
			throw new Error('Audit chain sequence, scope or anchor changed.');
		const recomputed = chainAuditEntry(stored.sequence, previous, stored.signed);
		if (recomputed.entryHash !== stored.entryHash || recomputed.eventDigest !== stored.eventDigest)
			throw new Error('Audit chain tamper detected.');
		previous = stored.entryHash;
		n++;
	}
	return { tailHash: previous, toSequence: (n - 1n).toString(), entryCount: entries.length };
}
/** Domain-separated binary Merkle tree. Leaves are exact stored entry hashes;
 * odd levels duplicate the final node. Not merely hash(JSON(array)). */
export function auditMerkleRoot(entries: readonly ChainedAuditEntry[]) {
	if (!entries.length || entries.length > 200 || entries.some((e) => !hex(e.entryHash)))
		throw new Error('Invalid Merkle leaves.');
	let level: Buffer[] = entries.map((e) =>
		Buffer.from(hash(Buffer.concat([Buffer.from([0]), Buffer.from(e.entryHash, 'hex')])), 'hex'),
	);
	while (level.length > 1) {
		const next: Buffer[] = [];
		for (let i = 0; i < level.length; i += 2) {
			next.push(
				Buffer.from(
					hash(Buffer.concat([Buffer.from([1]), level[i], level[i + 1] ?? level[i]])),
					'hex',
				),
			);
		}
		level = next;
	}
	return level[0].toString('hex');
}
export function auditRetentionUntil(sealedAtMs: number, years: number) {
	if (!int(sealedAtMs, 1, 8_000_000_000_000_000) || !int(years, 1, 7))
		throw new Error('Invalid audit retention policy.');
	const date = new Date(sealedAtMs);
	date.setUTCFullYear(date.getUTCFullYear() + years);
	const result = date.getTime();
	if (!Number.isSafeInteger(result) || result <= sealedAtMs)
		throw new Error('Audit retention overflow.');
	return result;
}
export function packetSigningBytes(manifest: AuditPacketManifest) {
	return Buffer.from(
		JSON.stringify([
			'nrj8n-f70-packet-v1',
			manifest.tenantId,
			manifest.packetId,
			manifest.fromSequence,
			manifest.toSequence,
			manifest.entryCount,
			manifest.anchorHash,
			manifest.tailHash,
			manifest.merkleRoot,
			manifest.sealedAtMs,
			manifest.retentionYears,
			manifest.retainUntilMs,
			manifest.exportTarget,
		]),
		'utf8',
	);
}
export function buildAuditManifest(
	input: {
		tenantId: string;
		packetId: string;
		fromSequence: string;
		anchorHash: string;
		sealedAtMs: number;
		retentionYears: number;
		exportTarget: AuditExportTarget;
	},
	entries: readonly ChainedAuditEntry[],
): AuditPacketManifest {
	if (
		!hex(input.packetId) ||
		!['siem_splunk', 'siem_datadog', 'ocsf_json', 'r01_signed_pdf'].includes(input.exportTarget)
	)
		throw new Error('Invalid audit packet identity or target.');
	const chain = verifyAuditChain(input.tenantId, input.fromSequence, input.anchorHash, entries);
	return {
		...input,
		...chain,
		merkleRoot: auditMerkleRoot(entries),
		retainUntilMs: auditRetentionUntil(input.sealedAtMs, input.retentionYears),
	};
}
export function verifyAuditPacket(packet: SignedAuditPacket, key: KeyObject) {
	if (
		!exact(packet, ['manifest', 'keyId', 'signatureHex', 'entries']) ||
		!exact(packet.manifest, [
			'tenantId',
			'packetId',
			'fromSequence',
			'toSequence',
			'entryCount',
			'anchorHash',
			'tailHash',
			'merkleRoot',
			'sealedAtMs',
			'retentionYears',
			'retainUntilMs',
			'exportTarget',
		])
	)
		throw new Error('Invalid packet shape.');
	const m = packet.manifest;
	const expected = buildAuditManifest(
		{
			tenantId: m.tenantId,
			packetId: m.packetId,
			fromSequence: m.fromSequence,
			anchorHash: m.anchorHash,
			sealedAtMs: m.sealedAtMs,
			retentionYears: m.retentionYears,
			exportTarget: m.exportTarget,
		},
		packet.entries,
	);
	const bytes = packetSigningBytes(expected);
	if (
		!uid(packet.keyId) ||
		!hex(packet.signatureHex, 128) ||
		key.asymmetricKeyType !== 'ed25519' ||
		!bytes.equals(packetSigningBytes(m)) ||
		!verify(null, bytes, key, Buffer.from(packet.signatureHex, 'hex'))
	)
		throw new Error('Audit packet signature or Merkle verification failed.');
	return {
		packetDigest: hash(
			JSON.stringify([bytes.toString('base64'), packet.keyId, packet.signatureHex]),
		),
		merkleRoot: expected.merkleRoot,
		tailHash: expected.tailHash,
	};
}
