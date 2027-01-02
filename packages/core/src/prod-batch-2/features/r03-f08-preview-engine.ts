import { createHash, createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';

export type ReplayJson =
	| null
	| boolean
	| number
	| string
	| ReplayJson[]
	| { [key: string]: ReplayJson };
export type ReplayOperation =
	| { op: 'set' | 'assert'; path: string[]; value: ReplayJson }
	| { op: 'remove'; path: string[] };
export const REPLAY_PREVIEW_ABI = 'nrj8n-json-preview-v1';
const forbidden = new Set(['__proto__', 'prototype', 'constructor']);
export function canonicalReplayJson(value: unknown): string {
	const active = new WeakSet<object>();
	let nodes = 0;
	let bytes = 0;
	const account = (text: string) => {
		bytes += Buffer.byteLength(text, 'utf8');
		if (bytes > 256 * 1024) throw new RangeError('Replay JSON exceeds serialization limit.');
		return text;
	};
	const visit = (item: unknown, depth: number): string => {
		if (++nodes > 16384 || depth > 64)
			throw new RangeError('Replay JSON exceeds structural limits.');
		if (item === null || typeof item === 'boolean' || typeof item === 'string')
			return account(JSON.stringify(item));
		if (typeof item === 'number' && Number.isFinite(item)) return account(JSON.stringify(item));
		if (!item || typeof item !== 'object' || active.has(item))
			throw new Error('Replay data must be acyclic finite JSON.');
		active.add(item);
		try {
			if (Array.isArray(item)) {
				const members: string[] = [];
				account('[]');
				for (let i = 0; i < item.length; i += 1) {
					if (!Object.hasOwn(item, i)) throw new Error('Sparse array.');
					if (i) account(',');
					members.push(visit(item[i], depth + 1));
				}
				return '[' + members.join(',') + ']';
			}
			if (Object.getPrototypeOf(item) !== Object.prototype && Object.getPrototypeOf(item) !== null)
				throw new Error('Replay data must be finite JSON.');
			const record = item as Record<string, unknown>;
			const keys = Object.keys(record).sort();
			account('{}');
			return (
				'{' +
				keys
					.map((key, index) => {
						if (forbidden.has(key)) throw new Error('Unsafe replay data key.');
						if (index) account(',');
						return account(JSON.stringify(key) + ':') + visit(record[key], depth + 1);
					})
					.join(',') +
				'}'
			);
		} finally {
			active.delete(item);
		}
	};
	return visit(value, 0);
}
export function replayDigest(value: unknown) {
	return createHash('sha256').update(canonicalReplayJson(value)).digest('hex');
}
function bounded(value: unknown) {
	const json = canonicalReplayJson(value);
	if (Buffer.byteLength(json, 'utf8') > 64 * 1024)
		throw new RangeError('Replay data exceeds 64 KiB.');
	return json;
}
export function parseReplayPlan(raw: unknown): ReplayOperation[] {
	if (!Array.isArray(raw) || raw.length > 32)
		throw new Error('Replay plan must contain at most 32 operations.');
	bounded(raw);
	return raw.map((candidate: unknown) => {
		if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate))
			throw new Error('Invalid replay operation.');
		const x = candidate as Record<string, unknown>;
		if (
			!['set', 'remove', 'assert'].includes(String(x.op)) ||
			!Array.isArray(x.path) ||
			x.path.length < 1 ||
			x.path.length > 8 ||
			x.path.some(
				(part: unknown) =>
					typeof part !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(part) || forbidden.has(part),
			) ||
			Object.keys(x).some((key) => !['op', 'path', 'value'].includes(key))
		)
			throw new Error('Invalid replay path or operation.');
		if (x.op === 'remove') {
			if (Object.hasOwn(x, 'value')) throw new Error('Remove operation cannot carry a value.');
			return { op: 'remove', path: x.path as string[] };
		}
		if (!Object.hasOwn(x, 'value')) throw new Error('Replay operation requires a value.');
		return {
			op: x.op as 'set' | 'assert',
			path: x.path as string[],
			value: JSON.parse(bounded(x.value)) as ReplayJson,
		};
	});
}
/** Fixed JSON interpreter. No user-supplied executable code, filesystem or network. */
export function executeReplayPreview(input: unknown, rawPlan: unknown) {
	const data: unknown = JSON.parse(bounded(input));
	if (!data || typeof data !== 'object' || Array.isArray(data))
		throw new Error('Replay payload must be a JSON object.');
	const operations = parseReplayPlan(rawPlan),
		changed: string[] = [];
	for (const op of operations) {
		let parent = data as Record<string, unknown>;
		for (const segment of op.path.slice(0, -1)) {
			if (!Object.hasOwn(parent, segment)) throw new Error('Replay path missing.');
			const next = parent[segment];
			if (!next || typeof next !== 'object' || Array.isArray(next))
				throw new Error('Replay path crosses non-object.');
			parent = next as Record<string, unknown>;
		}
		const key = op.path.at(-1);
		if (!key) throw new Error('Empty replay path.');
		if (op.op === 'assert') {
			if (
				!Object.hasOwn(parent, key) ||
				canonicalReplayJson(parent[key]) !== canonicalReplayJson(op.value)
			)
				throw new Error('Replay assertion failed.');
		} else if (op.op === 'remove') {
			if (!Object.hasOwn(parent, key)) throw new Error('Replay remove target missing.');
			delete parent[key];
			changed.push(op.path.join('/'));
		} else {
			parent[key] = JSON.parse(bounded(op.value));
			changed.push(op.path.join('/'));
		}
		bounded(data);
	}
	return {
		abi: REPLAY_PREVIEW_ABI as typeof REPLAY_PREVIEW_ABI,
		outputDigest: replayDigest(data),
		stepCount: operations.length,
		changedPaths: [...new Set(changed)].sort(),
	};
}
export interface EncryptedPreviewPlan {
	alg: 'AES-256-GCM';
	iv: string;
	tag: string;
	ciphertext: string;
}
function planKey(secret: string) {
	if (!/^[a-f0-9]{64}$/i.test(secret)) throw new Error('Invalid replay plan encryption key.');
	return createHmac('sha256', Buffer.from(secret, 'hex')).update('nrj8n-f08-plan-v1').digest();
}
function aad(tenantId: string, jobId: string, version: number) {
	return Buffer.from(JSON.stringify([tenantId, jobId, version, REPLAY_PREVIEW_ABI]));
}
export function sealPreviewPlan(
	secret: string,
	tenantId: string,
	jobId: string,
	version: number,
	raw: unknown,
): EncryptedPreviewPlan {
	const plan = parseReplayPlan(raw),
		iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', planKey(secret), iv);
	cipher.setAAD(aad(tenantId, jobId, version));
	const encrypted = Buffer.concat([cipher.update(bounded(plan), 'utf8'), cipher.final()]);
	return {
		alg: 'AES-256-GCM',
		iv: iv.toString('base64'),
		tag: cipher.getAuthTag().toString('base64'),
		ciphertext: encrypted.toString('base64'),
	};
}
export function openPreviewPlan(
	secret: string,
	tenantId: string,
	jobId: string,
	version: number,
	blob: EncryptedPreviewPlan,
) {
	if (blob.alg !== 'AES-256-GCM' || blob.ciphertext.length > 88_000)
		throw new Error('Invalid encrypted preview plan.');
	const iv = Buffer.from(blob.iv, 'base64'),
		tag = Buffer.from(blob.tag, 'base64');
	if (iv.length !== 12 || tag.length !== 16) throw new Error('Invalid encrypted preview plan.');
	const decipher = createDecipheriv('aes-256-gcm', planKey(secret), iv);
	decipher.setAAD(aad(tenantId, jobId, version));
	decipher.setAuthTag(tag);
	return parseReplayPlan(
		JSON.parse(
			Buffer.concat([
				decipher.update(Buffer.from(blob.ciphertext, 'base64')),
				decipher.final(),
			]).toString('utf8'),
		),
	);
}
