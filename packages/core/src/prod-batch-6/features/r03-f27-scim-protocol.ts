import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';

export type ManagedRole = 'editor' | 'viewer';
export interface ScimGroup {
	groupId: string;
	memberExternalIds: string[];
}
export interface ScimMember {
	externalId: string;
	userId: string;
	active: boolean;
}
export interface GroupRoleMapping {
	groupId: string;
	role: ManagedRole;
}
export interface RebacTuple {
	object: string;
	relation: ManagedRole;
	subject: string;
}
export const scimDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
const ref = (s: unknown): s is string => typeof s === 'string' && /^[A-Za-z0-9_.-]{1,160}$/.test(s);
const hex = (s: unknown): s is string => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
/** Only tenant-bound, authoritative existing member IDs can receive directory-
 * managed roles; unknown/inactive members never get a tuple. Owner/admin
 * grants are deliberately excluded from automatic provisioning. */
export function mapScimGroupsToRebacTuples(
	tenantId: string,
	groups: readonly ScimGroup[],
	members: readonly ScimMember[],
	mappings: readonly GroupRoleMapping[],
): RebacTuple[] {
	if (!ref(tenantId) || groups.length > 50 || members.length > 10000 || mappings.length > 50)
		throw Error('Invalid SCIM snapshot bounds.');
	const memberByExternal = new Map<string, ScimMember>(),
		groupById = new Map<string, ScimGroup>(),
		mapped = new Set<string>(),
		tuples = new Map<string, RebacTuple>();
	for (const m of members) {
		if (
			!ref(m.externalId) ||
			!ref(m.userId) ||
			typeof m.active !== 'boolean' ||
			memberByExternal.has(m.externalId)
		)
			throw Error('Ambiguous SCIM member identity.');
		memberByExternal.set(m.externalId, m);
	}
	for (const g of groups) {
		if (
			!ref(g.groupId) ||
			groupById.has(g.groupId) ||
			g.memberExternalIds.length > 200 ||
			!g.memberExternalIds.every(ref) ||
			new Set(g.memberExternalIds).size !== g.memberExternalIds.length
		)
			throw Error('Invalid SCIM group.');
		groupById.set(g.groupId, g);
	}
	for (const mapping of mappings) {
		if (
			!ref(mapping.groupId) ||
			!['editor', 'viewer'].includes(mapping.role) ||
			mapped.has(mapping.groupId)
		)
			throw Error('Unapproved or ambiguous automatic directory role.');
		mapped.add(mapping.groupId);
		const g = groupById.get(mapping.groupId);
		if (!g) continue; // upstream group removal revokes managed tuples
		for (const external of g.memberExternalIds) {
			const member = memberByExternal.get(external);
			if (!member?.active) continue;
			const tuple: RebacTuple = {
				object: 'tenant:' + tenantId,
				relation: mapping.role,
				subject: 'user:' + member.userId,
			};
			tuples.set(tuple.relation + '|' + tuple.subject, tuple);
		}
	}
	return [...tuples.values()].sort((a, b) =>
		compare(a.relation + '|' + a.subject, b.relation + '|' + b.subject),
	);
}
export const SCIM_GENESIS = '0'.repeat(64);
export interface ImmutableAuditEntry {
	tenantId: string;
	connectionId: string;
	sequence: number;
	action: string;
	actorId: string;
	timestampMs: number;
	detailsDigest: string;
	previousHash: string;
	entryHash: string;
}
export function appendImmutableAuditEntry(
	fields: Omit<ImmutableAuditEntry, 'entryHash'>,
): ImmutableAuditEntry {
	if (
		!ref(fields.tenantId) ||
		!ref(fields.connectionId) ||
		!ref(fields.actorId) ||
		!ref(fields.action) ||
		!hex(fields.detailsDigest) ||
		!hex(fields.previousHash) ||
		!Number.isSafeInteger(fields.sequence) ||
		fields.sequence < 1 ||
		!Number.isSafeInteger(fields.timestampMs) ||
		fields.timestampMs < 0
	)
		throw Error('Invalid SCIM audit event.');
	return {
		...fields,
		entryHash: scimDigest([
			'f27-audit-v1',
			fields.tenantId,
			fields.connectionId,
			fields.sequence,
			fields.action,
			fields.actorId,
			fields.timestampMs,
			fields.detailsDigest,
			fields.previousHash,
		]),
	};
}
export function verifyAuditChainIntegrity(
	chain: readonly ImmutableAuditEntry[],
	tenantId: string,
	connectionId: string,
	expectedHead: string,
): boolean {
	let previousHash = SCIM_GENESIS;
	for (let i = 0; i < chain.length; i++) {
		const e = chain[i];
		if (
			!e ||
			e.tenantId !== tenantId ||
			e.connectionId !== connectionId ||
			e.sequence !== i + 1 ||
			e.previousHash !== previousHash
		)
			return false;
		try {
			if (
				Object.keys(e).sort().join(',') !==
				[
					'tenantId',
					'connectionId',
					'sequence',
					'action',
					'actorId',
					'timestampMs',
					'detailsDigest',
					'previousHash',
					'entryHash',
				]
					.sort()
					.join(',')
			)
				return false;
			const { entryHash, ...fields } = e;
			if (appendImmutableAuditEntry(fields).entryHash !== entryHash) return false;
		} catch {
			return false;
		}
		previousHash = e.entryHash;
	}
	return previousHash === expectedHead;
}
export interface ScimSyncBinding {
	tenantId: string;
	connectionId: string;
	version: number;
	expectedAppliedVersion: number;
	tupleDigest: string;
	operationId: string;
}
export interface ScimSyncReceipt extends ScimSyncBinding {
	keyId: string;
	receiptId: string;
	actualAppliedVersion: number;
	atomicReplace: true;
	durationMs: number;
}
function receiptBytes(r: ScimSyncReceipt) {
	if (
		Object.keys(r).sort().join(',') !==
			[
				'tenantId',
				'connectionId',
				'version',
				'expectedAppliedVersion',
				'tupleDigest',
				'operationId',
				'keyId',
				'receiptId',
				'actualAppliedVersion',
				'atomicReplace',
				'durationMs',
			]
				.sort()
				.join(',') ||
		![r.tenantId, r.connectionId, r.keyId, r.receiptId].every(ref) ||
		![r.tupleDigest, r.operationId].every(hex) ||
		!Number.isSafeInteger(r.version) ||
		r.version < 1 ||
		!Number.isSafeInteger(r.expectedAppliedVersion) ||
		r.expectedAppliedVersion < 0 ||
		r.version !== r.expectedAppliedVersion + 1 ||
		r.actualAppliedVersion !== r.version ||
		!Object.is(r.atomicReplace, true) ||
		!Number.isFinite(r.durationMs) ||
		r.durationMs < 0 ||
		r.durationMs > 3600000
	)
		throw Error('Invalid atomic SCIM receipt.');
	return Buffer.from(canonicalNrj8nJson(['f27-managed-rebac-v1', r]));
}
export function signScimSyncReceipt(r: ScimSyncReceipt, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519') throw Error('Invalid signer.');
	return sign(null, receiptBytes(r), key).toString('hex');
}
export function verifyScimSyncReceipt(
	r: ScimSyncReceipt,
	b: ScimSyncBinding,
	signature: string,
	key: KeyObject,
) {
	if (
		Object.keys(b).some((k) => r[k as keyof ScimSyncBinding] !== b[k as keyof ScimSyncBinding]) ||
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, receiptBytes(r), key, Buffer.from(signature, 'hex'))
	)
		throw Error('SCIM receipt scope or signature invalid.');
	return r;
}
