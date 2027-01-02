import { createHash, createHmac, createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { canonicalNrj8nJson, type Nrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';

export interface ReplayFrame {
	stepIndex: number;
	nodeId: string;
	kind: 'llm' | 'tool' | 'state';
	providerId: string;
	request: Nrj8nJson;
	response: Nrj8nJson;
}
export interface ReplayInvocation {
	stepIndex: number;
	nodeId: string;
	kind: ReplayFrame['kind'];
	providerId: string;
	request: Nrj8nJson;
}
export type ReplayPatch = { stepIndex: number; state: Nrj8nJson };
export interface ReplayEnvelope {
	nonceHex: string;
	ciphertextHex: string;
	tagHex: string;
}
export const replayDigest = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value), 'utf8').digest('hex');
export const replayKeyedDigest = (value: unknown, key: Buffer) =>
	createHmac('sha256', key).update(canonicalNrj8nJson(value), 'utf8').digest('hex');
function jsonCopy<T extends Nrj8nJson>(value: T): T {
	return JSON.parse(canonicalNrj8nJson(value)) as T;
}
function bytes(value: unknown) {
	const data = Buffer.from(canonicalNrj8nJson(value), 'utf8');
	if (data.length > 65536) throw new Error('Replay frame exceeds 64 KiB.');
	return data;
}
function validateKey(key: Buffer) {
	if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('Replay key unavailable.');
}
export function sealReplayValue(
	value: unknown,
	key: Buffer,
	scope: ReadonlyArray<string | number>,
): ReplayEnvelope {
	validateKey(key);
	const data = bytes(value),
		iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', key, iv);
	cipher.setAAD(Buffer.from(canonicalNrj8nJson(['nrj8n-f42-v1', ...scope])));
	try {
		return {
			nonceHex: iv.toString('hex'),
			ciphertextHex: Buffer.concat([cipher.update(data), cipher.final()]).toString('hex'),
			tagHex: cipher.getAuthTag().toString('hex'),
		};
	} finally {
		data.fill(0);
	}
}
export function openReplayValue<T>(
	envelope: ReplayEnvelope,
	key: Buffer,
	scope: ReadonlyArray<string | number>,
): T {
	validateKey(key);
	if (
		!/^[a-f0-9]{24}$/.test(envelope.nonceHex) ||
		!/^[a-f0-9]{32}$/.test(envelope.tagHex) ||
		!/^(?:[a-f0-9]{2})+$/.test(envelope.ciphertextHex) ||
		envelope.ciphertextHex.length > 131072
	)
		throw new Error('Invalid replay envelope.');
	const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.nonceHex, 'hex'));
	decipher.setAAD(Buffer.from(canonicalNrj8nJson(['nrj8n-f42-v1', ...scope])));
	decipher.setAuthTag(Buffer.from(envelope.tagHex, 'hex'));
	const plaintext = Buffer.concat([
		decipher.update(Buffer.from(envelope.ciphertextHex, 'hex')),
		decipher.final(),
	]);
	try {
		return JSON.parse(plaintext.toString('utf8')) as T;
	} finally {
		plaintext.fill(0);
	}
}
/** Deterministic-only interceptor. No live LLM/tool/credential/provider handles
 * are present. Changed requests after a patch must abstain, never call live. */
export class CachedReplayCursor {
	private next: number;
	private consumed = 0;
	private rejected = 0;
	private readonly started = performance.now();
	private readonly frames: ReplayFrame[];
	constructor(
		frames: readonly ReplayFrame[],
		private readonly fromStep: number,
		private readonly patch: ReplayPatch | null,
	) {
		if (
			!Number.isInteger(fromStep) ||
			fromStep < 0 ||
			fromStep >= frames.length ||
			frames.length > 100 ||
			frames.some((f, i) => f.stepIndex !== i) ||
			(patch !== null && patch.stepIndex !== fromStep)
		)
			throw new Error('Invalid replay timeline.');
		this.frames = frames.map((f) => JSON.parse(canonicalNrj8nJson(f)) as ReplayFrame);
		this.next = fromStep;
	}
	hasPatch() {
		return this.patch !== null;
	}
	initialPatch() {
		return this.patch ? jsonCopy(this.patch.state) : null;
	}
	consume(request: ReplayInvocation): Nrj8nJson {
		const frame = this.frames[this.next];
		try {
			if (
				!frame ||
				request.stepIndex !== this.next ||
				request.nodeId !== frame.nodeId ||
				request.kind !== frame.kind ||
				request.providerId !== frame.providerId ||
				replayDigest(request.request) !== replayDigest(frame.request)
			) {
				throw new Error('Cached replay divergence or miss: live calls forbidden.');
			}
			const result = jsonCopy(frame.response);
			this.next++;
			this.consumed++;
			return result;
		} catch (e) {
			this.rejected++;
			throw e;
		}
	}
	/** Redacted verified timeline for native debugger surfaces. Decrypted prompt,
	 * response and patch state stay in the scoped replay runner. */
	timeline() {
		return this.frames.map(({ stepIndex, nodeId, kind, providerId }) => ({
			stepIndex,
			nodeId,
			kind,
			providerId,
		}));
	}
	inspect(index: number) {
		if (!Number.isInteger(index) || index < 0 || index >= this.frames.length)
			throw new Error('Replay frame unavailable.');
		return JSON.parse(canonicalNrj8nJson(this.frames[index])) as ReplayFrame;
	}
	metrics() {
		return {
			cachedReads: this.consumed,
			rejectedInvocations: this.rejected,
			fromStep: this.fromStep,
			nextStep: this.next,
			complete: this.next === this.frames.length,
			elapsedMs: performance.now() - this.started,
		};
	}
}
