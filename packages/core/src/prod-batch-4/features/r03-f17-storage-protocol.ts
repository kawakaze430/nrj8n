import { createHash } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export const F17_SHARDS = 16;
export const F17_MAX_RECORD_BYTES = 65_536;
export const F17_MAX_BACKUP_ROWS = 128;
export function computeTenantShard(tenantId: string, shardCount = F17_SHARDS) {
	if (
		typeof tenantId !== 'string' ||
		!tenantId.trim() ||
		Buffer.byteLength(tenantId, 'utf8') > 255 ||
		tenantId.includes('\0') ||
		shardCount !== F17_SHARDS
	)
		throw RangeError('Invalid fixed tenant hash partition.');
	return createHash('sha256').update(tenantId, 'utf8').digest().readUInt32BE(0) % F17_SHARDS;
}
export const storageDigest = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
export function partitionMonth(input: string) {
	if (!/^(20[0-9]{2})-(0[1-9]|1[0-2])-01$/.test(input))
		throw RangeError('Expected UTC month start in 2000–2099.');
	const date = new Date(input + 'T00:00:00.000Z');
	date.setUTCMonth(date.getUTCMonth() + 1);
	return {
		start: input,
		end: date.toISOString().slice(0, 10),
		label: input.slice(0, 7).replace('-', ''),
	};
}
export function recordMonth(timestamp: string) {
	const t = new Date(timestamp);
	if (!Number.isFinite(t.getTime()) || t.toISOString() !== timestamp)
		throw RangeError('Expected canonical UTC timestamp.');
	return partitionMonth(timestamp.slice(0, 7) + '-01').start;
}
export function decodeStorageCiphertext(value: string) {
	if (
		value.length < 2 ||
		value.length > Math.ceil((F17_MAX_RECORD_BYTES * 4) / 3) ||
		!/^[A-Za-z0-9_-]+$/.test(value)
	)
		throw RangeError('Invalid bounded encrypted envelope.');
	const bytes = Buffer.from(value, 'base64url');
	if (
		bytes.length < 1 ||
		bytes.length > F17_MAX_RECORD_BYTES ||
		bytes.toString('base64url') !== value
	)
		throw RangeError('Noncanonical encrypted envelope.');
	return bytes;
}
export interface BackupRecord {
	id: string;
	occurredAt: string;
	keyRef: string;
	ciphertext: string;
	digest: string;
}
export interface BackupManifest {
	version: 1;
	tenantId: string;
	datasetId: string;
	month: string;
	since: string;
	before: string;
	records: BackupRecord[];
}
export function encodeStorageManifest(manifest: BackupManifest) {
	if (
		!manifest ||
		Object.keys(manifest).sort().join(',') !==
			'before,datasetId,month,records,since,tenantId,version' ||
		!Array.isArray(manifest.records) ||
		!/^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.test(manifest.datasetId) ||
		!manifest.tenantId.trim() ||
		new Date(manifest.since).toISOString() !== manifest.since ||
		new Date(manifest.before).toISOString() !== manifest.before
	)
		throw RangeError('Invalid exact backup manifest schema.');
	const bounds = partitionMonth(manifest.month);
	if (
		manifest.version !== 1 ||
		manifest.since >= manifest.before ||
		manifest.since < bounds.start + 'T00:00:00.000Z' ||
		manifest.before > bounds.end + 'T00:00:00.000Z' ||
		manifest.records.length > F17_MAX_BACKUP_ROWS
	)
		throw RangeError('Invalid backup range or row bound.');
	const seen = new Set<string>();
	let last = '';
	for (const r of manifest.records) {
		if (
			!r ||
			Object.keys(r).sort().join(',') !== 'ciphertext,digest,id,keyRef,occurredAt' ||
			!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(r.id) ||
			!/^[A-Za-z0-9_.:/-]{1,160}$/.test(r.keyRef) ||
			seen.has(r.id) ||
			recordMonth(r.occurredAt) !== manifest.month ||
			r.occurredAt < manifest.since ||
			r.occurredAt >= manifest.before ||
			storageDigest(decodeStorageCiphertext(r.ciphertext)) !== r.digest
		)
			throw Error('Backup row integrity or scope mismatch.');
		const sortKey = r.occurredAt + '|' + r.id;
		if (last && sortKey <= last) throw Error('Backup rows must be strictly ordered.');
		last = sortKey;
		seen.add(r.id);
	}
	const bytes = Buffer.from(canonicalNrj8nJson(manifest), 'utf8');
	if (bytes.length > 12 * 1024 * 1024) throw RangeError('Backup exceeds encoded byte budget.');
	return bytes;
}
export function verifyStorageManifest(
	raw: Buffer,
	expectedDigest: string,
	scope: { tenantId: string; datasetId: string; month: string; since: string; before: string },
) {
	if (raw.length > 12 * 1024 * 1024 || storageDigest(raw) !== expectedDigest)
		throw Error('Backup digest mismatch.');
	const parsed = JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(raw),
	) as BackupManifest;
	if (
		parsed.tenantId !== scope.tenantId ||
		parsed.datasetId !== scope.datasetId ||
		parsed.month !== scope.month ||
		parsed.since !== scope.since ||
		parsed.before !== scope.before ||
		!encodeStorageManifest(parsed).equals(raw)
	)
		throw Error('Backup manifest scope or canonical content mismatch.');
	return parsed;
}
