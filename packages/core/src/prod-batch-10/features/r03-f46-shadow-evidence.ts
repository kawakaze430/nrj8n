import { createHash, sign, verify, type KeyObject } from 'node:crypto';

export const SHADOW_SAMPLE_SIZE = 1000;
export interface ShadowMetrics {
	latencyMs: number;
	costMicros: number;
	tokens: number;
	jsonValid: boolean;
	qualityBps: number;
}
export interface ShadowCase {
	eventId: string;
	captureDigest: string;
	inputRef: string;
	baseline: ShadowMetrics;
}
export interface ShadowContext {
	tenantId: string;
	workflowId: string;
	baselineRevision: string;
	candidateRevision: string;
	runId: string;
	eventId: string;
	captureDigest: string;
	operationId: string;
}
export interface ShadowReceipt extends ShadowContext {
	signerKeyId: string;
	outputDigest: string;
	metrics: ShadowMetrics;
	policy: 'deny-external-writes';
	credentials: 'stub-only';
	externalWrites: number;
	blockedWrites: number;
}
/** In-process write sink: the runner must route every effect-capable node here
 * AND enforce process/network/credential isolation. No real write callback. */
export class ShadowWriteSink {
	private blocked = 0;
	rejectWrite(): never {
		this.blocked++;
		throw new Error('External write blocked in shadow mode.');
	}
	get blockedWrites() {
		return this.blocked;
	}
}
const hex = (value: unknown): value is string =>
	typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const integer = (n: unknown, max: number): n is number =>
	typeof n === 'number' && Number.isSafeInteger(n) && n >= 0 && n <= max;
const ref = (r: unknown): r is string =>
	typeof r === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(r);
export function validateShadowMetrics(m: ShadowMetrics) {
	if (
		!m ||
		Object.keys(m).sort().join(',') !== 'costMicros,jsonValid,latencyMs,qualityBps,tokens' ||
		!integer(m.latencyMs, 3600000) ||
		!integer(m.costMicros, 1000000000000) ||
		!integer(m.tokens, 100000000) ||
		typeof m.jsonValid !== 'boolean' ||
		!integer(m.qualityBps, 10000)
	)
		throw new Error('Invalid measured shadow metrics.');
}
function binding(c: ShadowContext) {
	return [
		c.tenantId,
		c.workflowId,
		c.baselineRevision,
		c.candidateRevision,
		c.runId,
		c.eventId,
		c.captureDigest,
		c.operationId,
	];
}
function receiptBytes(r: ShadowReceipt) {
	validateShadowMetrics(r.metrics);
	if (
		Object.keys(r).sort().join(',') !==
		[
			'tenantId',
			'workflowId',
			'baselineRevision',
			'candidateRevision',
			'runId',
			'eventId',
			'captureDigest',
			'operationId',
			'signerKeyId',
			'outputDigest',
			'metrics',
			'policy',
			'credentials',
			'externalWrites',
			'blockedWrites',
		]
			.sort()
			.join(',')
	)
		throw new Error('Unexpected shadow receipt fields.');
	if (
		![
			r.tenantId,
			r.workflowId,
			r.baselineRevision,
			r.candidateRevision,
			r.runId,
			r.eventId,
			r.signerKeyId,
		].every(ref) ||
		![r.captureDigest, r.operationId, r.outputDigest].every(hex) ||
		r.policy !== 'deny-external-writes' ||
		r.credentials !== 'stub-only' ||
		!integer(r.externalWrites, 1000000) ||
		!integer(r.blockedWrites, 1000000)
	)
		throw new Error('Invalid shadow receipt.');
	return Buffer.from(
		JSON.stringify([
			'nrj8n-f46-receipt-v1',
			...binding(r),
			r.signerKeyId,
			r.outputDigest,
			r.metrics.latencyMs,
			r.metrics.costMicros,
			r.metrics.tokens,
			r.metrics.jsonValid,
			r.metrics.qualityBps,
			r.policy,
			r.credentials,
			r.externalWrites,
			r.blockedWrites,
		]),
		'utf8',
	);
}
export const shadowOperationId = (input: Omit<ShadowContext, 'operationId'>) =>
	createHash('sha256')
		.update(
			JSON.stringify([
				'nrj8n-f46-case-v1',
				input.tenantId,
				input.workflowId,
				input.baselineRevision,
				input.candidateRevision,
				input.runId,
				input.eventId,
				input.captureDigest,
			]),
		)
		.digest('hex');
export function signShadowReceipt(r: ShadowReceipt, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw new Error('Invalid shadow receipt signer.');
	return sign(null, receiptBytes(r), key).toString('hex');
}
export function verifyShadowReceipt(
	r: ShadowReceipt,
	c: ShadowContext,
	signature: string,
	key: KeyObject,
) {
	if (
		JSON.stringify(binding(r)) !== JSON.stringify(binding(c)) ||
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, receiptBytes(r), key, Buffer.from(signature, 'hex'))
	)
		throw new Error('Shadow evidence signature or scope mismatch.');
}
export interface ShadowPair {
	eventId: string;
	baseline: ShadowMetrics;
	candidate: ShadowMetrics;
	externalWrites: number;
	blockedWrites: number;
	receiptDigest: string;
}
function p95(values: number[]) {
	const value = values.sort((a, b) => a - b)[Math.ceil(values.length * 0.95) - 1];
	if (value === undefined) throw new Error('Empty metric cohort.');
	return value;
}
export function aggregateShadowPairs(pairs: readonly ShadowPair[], passThresholdBps: number) {
	if (
		pairs.length !== SHADOW_SAMPLE_SIZE ||
		new Set(pairs.map((p) => p.eventId)).size !== SHADOW_SAMPLE_SIZE ||
		!integer(passThresholdBps, 10000) ||
		passThresholdBps < 5000
	)
		throw new Error('Exactly 1,000 unique measured cases required.');
	let passed = 0,
		valid = 0,
		baselineValid = 0,
		externalWrites = 0,
		blockedWrites = 0,
		baseCost = 0,
		candidateCost = 0,
		baseTokens = 0,
		candidateTokens = 0,
		baseQuality = 0,
		candidateQuality = 0;
	for (const p of pairs) {
		validateShadowMetrics(p.baseline);
		validateShadowMetrics(p.candidate);
		if (
			!ref(p.eventId) ||
			!hex(p.receiptDigest) ||
			!integer(p.externalWrites, 1000000) ||
			!integer(p.blockedWrites, 1000000)
		)
			throw new Error('Invalid shadow pair evidence.');
		if (p.candidate.jsonValid) valid++;
		if (p.baseline.jsonValid) baselineValid++;
		if (
			p.candidate.jsonValid &&
			p.candidate.qualityBps >= p.baseline.qualityBps &&
			p.externalWrites === 0
		)
			passed++;
		externalWrites += p.externalWrites;
		blockedWrites += p.blockedWrites;
		baseCost += p.baseline.costMicros;
		candidateCost += p.candidate.costMicros;
		baseTokens += p.baseline.tokens;
		candidateTokens += p.candidate.tokens;
		baseQuality += p.baseline.qualityBps;
		candidateQuality += p.candidate.qualityBps;
	}
	const passRateBps = passed * 10,
		baselineP95Ms = p95(pairs.map((p) => p.baseline.latencyMs)),
		candidateP95Ms = p95(pairs.map((p) => p.candidate.latencyMs));
	return {
		sampleCount: pairs.length,
		passed,
		passRateBps,
		baselineJsonValidityBps: baselineValid * 10,
		candidateJsonValidityBps: valid * 10,
		baselineCostMicros: baseCost,
		candidateCostMicros: candidateCost,
		costDifferenceMicros: candidateCost - baseCost,
		baselineTokens: baseTokens,
		candidateTokens,
		baselineP95Ms,
		candidateP95Ms,
		latencyDeltaMs: candidateP95Ms - baselineP95Ms,
		baselineQualityBps: Math.round(baseQuality / 1000),
		candidateQualityBps: Math.round(candidateQuality / 1000),
		externalWrites,
		blockedWrites,
		promotionEligible: externalWrites === 0 && passRateBps >= passThresholdBps,
		evidenceDigest: createHash('sha256')
			.update(
				JSON.stringify(
					[...pairs]
						.sort((a, b) => (a.eventId < b.eventId ? -1 : a.eventId > b.eventId ? 1 : 0))
						.map((p) => [p.eventId, p.receiptDigest]),
				),
			)
			.digest('hex'),
	};
}
