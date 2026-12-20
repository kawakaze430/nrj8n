import {
	createCipheriv,
	createDecipheriv,
	createHash,
	createHmac,
	randomBytes,
	randomUUID,
} from 'node:crypto';

/**
 * Shared production cryptography, [SES-2] resilience (circuit breaker + error envelope),
 * per-tenant token-bucket rate limiter, CloudEvents 1.0 builder, and SSE formatter.
 */

export interface Ses2ErrorEnvelope {
	readonly code: string;
	readonly message: string;
	readonly retryable: boolean;
	readonly degraded_fallback_used: boolean;
	readonly correlation_id: string;
}

export function buildSes2ErrorEnvelope(params: {
	code: string;
	message: string;
	retryable: boolean;
	degradedFallbackUsed: boolean;
	correlationId?: string;
}): Ses2ErrorEnvelope {
	return {
		code: params.code,
		message: params.message,
		retryable: params.retryable,
		degraded_fallback_used: params.degradedFallbackUsed,
		correlation_id: params.correlationId ?? randomUUID(),
	};
}

export function canonicalJson(value: unknown): string {
	if (value === null || typeof value !== 'object') {
		return JSON.stringify(value);
	}
	if (Array.isArray(value)) {
		return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
	}
	const entries = Object.entries(value as Record<string, unknown>)
		.filter(([, v]) => v !== undefined)
		.sort(([a], [b]) => a.localeCompare(b));
	return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
}

export function sha256Canonical(value: unknown): string {
	return createHash('sha256').update(canonicalJson(value), 'utf8').digest('hex');
}

export function hmacSha256Hex(payload: string, secret: string): string {
	return createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
}

export interface EncryptedBlob {
	readonly alg: 'AES-256-GCM';
	readonly ivB64: string;
	readonly tagB64: string;
	readonly ciphertextB64: string;
}

export function aes256GcmEncrypt(plaintext: string, keyHex32Bytes: string): EncryptedBlob {
	const key = Buffer.from(keyHex32Bytes, 'hex');
	if (key.length !== 32) {
		throw new Error('NRJ8N_ENCRYPTION_KEY must be a 64-character hex string (32 bytes).');
	}
	const iv = randomBytes(12);
	const cipher = createCipheriv('aes-256-gcm', key, iv);
	const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
	const tag = cipher.getAuthTag();
	return {
		alg: 'AES-256-GCM',
		ivB64: iv.toString('base64'),
		tagB64: tag.toString('base64'),
		ciphertextB64: encrypted.toString('base64'),
	};
}

export function aes256GcmDecrypt(blob: EncryptedBlob, keyHex32Bytes: string): string {
	const key = Buffer.from(keyHex32Bytes, 'hex');
	if (key.length !== 32) {
		throw new Error('NRJ8N_ENCRYPTION_KEY must be a 64-character hex string (32 bytes).');
	}
	const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(blob.ivB64, 'base64'));
	decipher.setAuthTag(Buffer.from(blob.tagB64, 'base64'));
	const decrypted = Buffer.concat([
		decipher.update(Buffer.from(blob.ciphertextB64, 'base64')),
		decipher.final(),
	]);
	return decrypted.toString('utf8');
}

export interface CloudEventEnvelope<T> {
	readonly specversion: '1.0';
	readonly id: string;
	readonly source: string;
	readonly type: string;
	readonly time: string;
	readonly datacontenttype: 'application/json';
	readonly subject: string;
	readonly tenantid: string;
	readonly data: T;
}

export function buildCloudEventEnvelope<T>(params: {
	type: string;
	source: string;
	subject: string;
	tenantId: string;
	data: T;
	nowIso?: string;
}): CloudEventEnvelope<T> {
	return {
		specversion: '1.0',
		id: randomUUID(),
		source: params.source,
		type: params.type,
		time: params.nowIso ?? new Date().toISOString(),
		datacontenttype: 'application/json',
		subject: params.subject,
		tenantid: params.tenantId,
		data: params.data,
	};
}

export function formatSseFrame(eventName: string, data: unknown, id?: string): string {
	const lines: string[] = [];
	if (id) lines.push(`id: ${id}`);
	lines.push(`event: ${eventName}`);
	lines.push(`data: ${JSON.stringify(data)}`);
	return `${lines.join('\n')}\n\n`;
}

/**
 * [SES-2] Sliding-window Circuit Breaker:
 * Opens after 5 failures within a 30s window; probes half-open after 15s cooldown.
 */
export class SlidingWindowCircuitBreaker {
	private readonly failureTimestamps: number[] = [];
	private openedAt: number | null = null;
	private readonly failureThreshold: number;
	private readonly windowMs: number;
	private readonly halfOpenCooldownMs: number;
	private readonly clock: () => number;

	constructor(options?: {
		failureThreshold?: number;
		windowMs?: number;
		halfOpenCooldownMs?: number;
		clock?: () => number;
	}) {
		this.failureThreshold = options?.failureThreshold ?? 5;
		this.windowMs = options?.windowMs ?? 30_000;
		this.halfOpenCooldownMs = options?.halfOpenCooldownMs ?? 15_000;
		this.clock = options?.clock ?? (() => Date.now());
	}

	public getState(): 'CLOSED' | 'OPEN' | 'HALF_OPEN' {
		if (this.openedAt === null) return 'CLOSED';
		if (this.clock() - this.openedAt >= this.halfOpenCooldownMs) {
			return 'HALF_OPEN';
		}
		return 'OPEN';
	}

	public async execute<T>(
		primaryFn: () => Promise<T>,
		fallbackFn: (reason: Error) => T | Promise<T>,
	): Promise<{ result: T; degradedFallbackUsed: boolean }> {
		const state = this.getState();
		if (state === 'OPEN') {
			const fallbackResult = await fallbackFn(new Error('CIRCUIT_BREAKER_OPEN'));
			return { result: fallbackResult, degradedFallbackUsed: true };
		}

		try {
			const result = await primaryFn();
			this.recordSuccess();
			return { result, degradedFallbackUsed: false };
		} catch (err) {
			const error = err instanceof Error ? err : new Error(String(err));
			this.recordFailure();
			const fallbackResult = await fallbackFn(error);
			return { result: fallbackResult, degradedFallbackUsed: true };
		}
	}

	private recordSuccess(): void {
		this.failureTimestamps.length = 0;
		this.openedAt = null;
	}

	private recordFailure(): void {
		const now = this.clock();
		this.failureTimestamps.push(now);
		const cutoff = now - this.windowMs;
		while (this.failureTimestamps.length > 0 && this.failureTimestamps[0] < cutoff) {
			this.failureTimestamps.shift();
		}
		if (this.failureTimestamps.length >= this.failureThreshold) {
			this.openedAt = now;
		}
	}
}

/**
 * Per-tenant token-bucket rate limiter returning 429 + retryAfterSeconds when exhausted.
 */
export class TenantRateLimiter {
	private readonly buckets = new Map<string, { tokens: number; lastRefillMs: number }>();
	private readonly capacity: number;
	private readonly refillPerSecond: number;
	private readonly clock: () => number;

	constructor(options?: { capacity?: number; refillPerSecond?: number; clock?: () => number }) {
		this.capacity = options?.capacity ?? 60;
		this.refillPerSecond = options?.refillPerSecond ?? 10;
		this.clock = options?.clock ?? (() => Date.now());
	}

	public consume(tenantId: string, cost = 1): { allowed: boolean; retryAfterSeconds: number } {
		const now = this.clock();
		const existing = this.buckets.get(tenantId) ?? { tokens: this.capacity, lastRefillMs: now };
		const elapsedSec = Math.max(0, (now - existing.lastRefillMs) / 1000);
		const refilled = Math.min(this.capacity, existing.tokens + elapsedSec * this.refillPerSecond);

		if (refilled < cost) {
			this.buckets.set(tenantId, { tokens: refilled, lastRefillMs: now });
			const deficit = cost - refilled;
			return {
				allowed: false,
				retryAfterSeconds: Math.max(1, Math.ceil(deficit / this.refillPerSecond)),
			};
		}

		this.buckets.set(tenantId, { tokens: refilled - cost, lastRefillMs: now });
		return { allowed: true, retryAfterSeconds: 0 };
	}
}
