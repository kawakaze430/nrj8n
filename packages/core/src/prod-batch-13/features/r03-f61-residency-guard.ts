import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';

export const REGIONS = ['us', 'eu', 'in'] as const;
export type Region = (typeof REGIONS)[number];
const ref = (s: unknown): s is string =>
	typeof s === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(s);
const hex = (s: unknown): s is string => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const region = (s: unknown): s is Region =>
	typeof s === 'string' && (REGIONS as readonly string[]).includes(s);
export const regionDigest = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value), 'utf8').digest('hex');
export interface RegionalPlacement {
	tenantId: string;
	workspaceId: string;
	region: Region;
	inventoryRevision: string;
	workerPoolRef: string;
	workerRegion: Region;
	journalRef: string;
	journalRegion: Region;
	temporaryStoreRef: string;
	temporaryRegion: Region;
	kmsKeyRef: string;
	kmsRegion: Region;
	queueRef: string;
	queueRegion: Region;
	networkPolicy: 'deny-cross-region';
}
export function regionalQueueName(tenantId: string, workspaceId: string, r: Region) {
	if (!ref(tenantId) || !ref(workspaceId) || !region(r))
		throw Error('Invalid regional queue scope.');
	return 'nrj8n.residency.' + r + '.' + regionDigest([tenantId, workspaceId]).slice(0, 32);
}
export function verifyRegionalPlacement(
	p: RegionalPlacement,
	tenantId: string,
	workspaceId: string,
	r: Region,
) {
	if (
		p.tenantId !== tenantId ||
		p.workspaceId !== workspaceId ||
		!region(r) ||
		p.region !== r ||
		![p.workerRegion, p.journalRegion, p.temporaryRegion, p.kmsRegion, p.queueRegion].every(
			(x) => x === r,
		) ||
		![
			p.inventoryRevision,
			p.workerPoolRef,
			p.journalRef,
			p.temporaryStoreRef,
			p.kmsKeyRef,
			p.queueRef,
		].every(ref) ||
		p.networkPolicy !== 'deny-cross-region'
	)
		throw Error('Placement has unverified or cross-border resources.');
	return p;
}
export type RegionalResourceKind =
	| 'worker'
	| 'journal'
	| 'temporary'
	| 'kms'
	| 'queue'
	| 'input'
	| 'egress';
export interface RegionalResource {
	tenantId: string;
	workspaceId: string;
	region: Region;
	kind: RegionalResourceKind;
	resourceRef: string;
	allowed: boolean;
}
export interface RegionalWorker {
	tenantId: string;
	workerId: string;
	region: Region;
	poolRef: string;
	attested: boolean;
}
export function verifyRegionalAccess(
	p: RegionalPlacement,
	worker: RegionalWorker,
	resource: RegionalResource,
	kind: RegionalResourceKind,
	requestedRef: string,
	inputRef: string,
) {
	const expected =
		kind === 'worker'
			? p.workerPoolRef
			: kind === 'journal'
				? p.journalRef
				: kind === 'temporary'
					? p.temporaryStoreRef
					: kind === 'kms'
						? p.kmsKeyRef
						: kind === 'queue'
							? p.queueRef
							: kind === 'input'
								? inputRef
								: requestedRef;
	if (
		!Object.is(worker.attested, true) ||
		worker.tenantId !== p.tenantId ||
		worker.region !== p.region ||
		worker.poolRef !== p.workerPoolRef ||
		!ref(worker.workerId) ||
		!Object.is(resource.allowed, true) ||
		resource.tenantId !== p.tenantId ||
		resource.workspaceId !== p.workspaceId ||
		resource.region !== p.region ||
		resource.kind !== kind ||
		resource.resourceRef !== requestedRef ||
		requestedRef !== expected ||
		!ref(requestedRef)
	)
		throw Error('Cross-region or unverified resource access blocked.');
	return { resourceRef: requestedRef, region: p.region, kind };
}
export interface ResidencyAuditBinding {
	tenantId: string;
	workspaceId: string;
	executionId: string;
	policyGeneration: number;
	placementDigest: string;
	region: Region;
}
export interface ResidencyAuditReceipt extends ResidencyAuditBinding {
	keyId: string;
	receiptId: string;
	finished: boolean;
	completeCoverage: boolean;
	bytesByRegion: { us: number; eu: number; in: number; unknown: number };
	observedBytes: number;
}
function auditBytes(r: ResidencyAuditReceipt) {
	const counts = r.bytesByRegion;
	if (
		Object.keys(r).sort().join(',') !==
			[
				'tenantId',
				'workspaceId',
				'executionId',
				'policyGeneration',
				'placementDigest',
				'region',
				'keyId',
				'receiptId',
				'finished',
				'completeCoverage',
				'bytesByRegion',
				'observedBytes',
			]
				.sort()
				.join(',') ||
		!counts ||
		Object.keys(counts).sort().join(',') !== 'eu,in,unknown,us' ||
		![r.tenantId, r.workspaceId, r.executionId, r.keyId, r.receiptId].every(ref) ||
		!hex(r.placementDigest) ||
		!region(r.region) ||
		!Number.isSafeInteger(r.policyGeneration) ||
		r.policyGeneration < 1 ||
		typeof r.finished !== 'boolean' ||
		typeof r.completeCoverage !== 'boolean' ||
		!Object.values(counts).every(
			(n) => Number.isSafeInteger(n) && n >= 0 && n <= 1000000000000000,
		) ||
		!Number.isSafeInteger(r.observedBytes) ||
		r.observedBytes !== counts.us + counts.eu + counts.in + counts.unknown
	)
		throw Error('Invalid residency audit counters.');
	return Buffer.from(canonicalNrj8nJson(['nrj8n-f61-egress-v1', r]));
}
export function signResidencyAudit(r: ResidencyAuditReceipt, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid egress signer.');
	return sign(null, auditBytes(r), key).toString('hex');
}
export function verifyResidencyAudit(
	r: ResidencyAuditReceipt,
	b: ResidencyAuditBinding,
	signature: string,
	key: KeyObject,
) {
	if (
		Object.keys(b).some(
			(k) => r[k as keyof ResidencyAuditBinding] !== b[k as keyof ResidencyAuditBinding],
		) ||
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, auditBytes(r), key, Buffer.from(signature, 'hex'))
	)
		throw Error('Residency audit signature or scope invalid.');
	const crossBorderBytes = REGIONS.filter((k) => k !== b.region).reduce(
		(sum, k) => sum + r.bytesByRegion[k],
		0,
	);
	const unknownBytes = r.bytesByRegion.unknown;
	return {
		observedBytes: r.observedBytes,
		crossBorderBytes,
		unknownBytes,
		completeCoverage: r.completeCoverage,
		finished: r.finished,
		verifiedPinned:
			r.finished && r.completeCoverage && crossBorderBytes === 0 && unknownBytes === 0,
	};
}
