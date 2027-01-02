import { createHash } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export const voiceDigest = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
export const voiceScopeDigest = (value: unknown) =>
	voiceDigest(Buffer.from(canonicalNrj8nJson(value), 'utf8'));
export type VoiceCodec = 'pcm16' | 'opus';
export type VoiceRate = 16000 | 24000 | 48000;
export function voicePacketDuration(bytes: Buffer, codec: VoiceCodec, rate: VoiceRate) {
	if (!Buffer.isBuffer(bytes) || bytes.length < 1 || ![16000, 24000, 48000].includes(rate))
		throw Error('Invalid audio packet.');
	if (codec === 'pcm16') {
		if (bytes.length % 2 !== 0 || bytes.length > rate * 0.12 * 2)
			throw Error('Invalid mono PCM16 chunk.');
		return (bytes.length / (rate * 2)) * 1000;
	}
	// The native R02 adapter emits one complete mono Opus frame per packet.
	// Validate TOC framing and bounds; codec decoding remains with the native codec.
	if (
		codec !== 'opus' ||
		rate !== 48000 ||
		bytes.length < 2 ||
		bytes.length > 1276 ||
		(bytes[0] & 7) !== 0
	)
		throw Error('Unsupported mono single-frame Opus packet.');
	const config = bytes[0] >> 3;
	return config < 12
		? [10, 20, 40, 60][config % 4]
		: config < 16
			? [10, 20][config % 2]
			: [2.5, 5, 10, 20][config % 4];
}
export class SileroEndpoint {
	private readonly pre: Buffer[] = [];
	private readonly speech: Buffer[] = [];
	private count = 0;
	private consecutive = 0;
	private silence = 0;
	private active = false;
	private ended = false;
	constructor(private readonly threshold: number) {
		if (!Number.isFinite(threshold) || threshold < 0.1 || threshold > 0.95)
			throw RangeError('Invalid VAD threshold.');
	}
	push(frame: Buffer, score: number) {
		if (
			this.ended ||
			!Buffer.isBuffer(frame) ||
			frame.length !== 1024 ||
			!Number.isFinite(score) ||
			score < 0 ||
			score > 1 ||
			++this.count > 937
		)
			throw RangeError('Invalid bounded 512-sample VAD frame.');
		const copy = Buffer.from(frame);
		if (!this.active) {
			this.pre.push(copy);
			if (this.pre.length > 4) this.pre.shift();
			this.consecutive = score >= this.threshold ? this.consecutive + 1 : 0;
			if (this.consecutive >= 2) {
				this.active = true;
				this.speech.push(...this.pre);
				this.pre.length = 0;
			}
			return { started: this.active, ended: false };
		}
		this.speech.push(copy);
		this.silence = score < Math.max(0, this.threshold - 0.1) ? this.silence + 1 : 0;
		if (this.silence >= 10) this.ended = true;
		return { started: true, ended: this.ended };
	}
	finish() {
		if (!this.ended || this.speech.length < 12) throw Error('No complete Silero speech endpoint.');
		return Buffer.concat(this.speech);
	}
}
export function voiceSseFrame(event: 'audio' | 'done' | 'draft', data: Record<string, unknown>) {
	if (!['audio', 'done', 'draft'].includes(event)) throw Error('Unsafe voice SSE event.');
	const encoded = canonicalNrj8nJson(data);
	if (Buffer.byteLength(encoded) > 131072) throw RangeError('Voice SSE frame exceeds bounds.');
	return 'event: ' + event + '\ndata: ' + encoded + '\n\n';
}
export async function voiceWait<T>(work: Promise<T>, signal: AbortSignal) {
	if (signal.aborted) {
		void work.catch(() => {});
		throw Error('Voice processing cancelled.');
	}
	let cancel: () => void = () => {};
	const aborted = new Promise<never>((_, reject) => {
		cancel = () => reject(Error('Voice processing cancelled.'));
		signal.addEventListener('abort', cancel, { once: true });
	});
	try {
		return await Promise.race([work, aborted]);
	} finally {
		signal.removeEventListener('abort', cancel);
	}
}
export function voiceDeadline(signal?: AbortSignal): { signal: AbortSignal; close: () => void } {
	const controller = new AbortController(),
		cancel = () => controller.abort();
	if (signal?.aborted) controller.abort();
	else signal?.addEventListener('abort', cancel, { once: true });
	const timer = setTimeout(cancel, 45000);
	return {
		signal: controller.signal,
		close: () => {
			clearTimeout(timer);
			signal?.removeEventListener('abort', cancel);
			controller.abort();
		},
	};
}
