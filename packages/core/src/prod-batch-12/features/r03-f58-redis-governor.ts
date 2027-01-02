import { createHmac, createHash, randomUUID, randomInt } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';
import type {
	OutboundQuotaGovernor,
	OutboundQuotaRequest,
	OutboundQuotaPermit,
} from '@n8n/backend-network';

import { F58_REDIS_QUOTA_LUA } from './r03-f58-redis-lua';

const Ref = z
	.string()
	.min(1)
	.max(255)
	.regex(/^[A-Za-z0-9_.:-]+$/);
const Priority = z.enum(['critical', 'high', 'normal', 'low']);
const Target = z.enum(['stripe', 'salesforce', 'gmail', 'openai', 'custom']);
const Policy = z
	.object({
		origin: z.string().url().max(1024),
		target: Target,
		identityMode: z.enum(['api-key', 'credential-group']),
		revision: z.number().int().min(1).max(2147483646),
		rps: z.number().int().min(1).max(10000),
		maxConcurrency: z.number().int().min(1).max(1000),
		maxQueued: z.number().int().min(1).max(50000),
		startSlackMs: z.number().int().min(1).max(100).default(100),
		agePriorityMs: z.number().int().min(100).max(60000).default(1000),
		maxWaitMs: z.number().int().min(100).max(300000).default(30000),
		bindings: z
			.array(
				z
					.object({ credentialRef: Ref, groupId: Ref, priority: Priority.default('normal') })
					.strict(),
			)
			.max(10000)
			.default([]),
	})
	.strict();
const Config = z
	.object({
		namespace: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/),
		epoch: z.string().regex(/^[a-f0-9]{32}$/),
		policies: z.array(Policy).min(1).max(512),
	})
	.strict();
type Policy = z.infer<typeof Policy>;
export type RedisQuotaEval = (script: string, keys: string[], argv: string[]) => Promise<unknown>;
export const redisQuotaEpochKey = (namespace: string) => 'nrj8n:f58:{' + namespace + '}:epoch';
export const redisQuotaConfigKey = (namespace: string) =>
	'nrj8n:f58:{' + namespace + '}:identity-config';
export const redisQuotaReceiptCountKey = (namespace: string) =>
	'nrj8n:f58:{' + namespace + '}:receipt-count';
const redisQuotaReceiptStreamKey = (namespace: string) =>
	'nrj8n:f58:{' + namespace + '}:receipt-stream';
export function redisQuotaEpochValue(epoch: string, pepper: Buffer) {
	if (!/^[a-f0-9]{32}$/.test(epoch) || pepper.length !== 32) throw error('invalid epoch');
	return (
		epoch +
		'.' +
		createHmac('sha256', pepper)
			.update('nrj8n-f58-epoch:' + epoch)
			.digest('hex')
	);
}
const prefix = (namespace: string) => 'nrj8n:f58:{' + namespace + '}:';
const rank = { critical: 0, high: 1, normal: 2, low: 3 } as const;
const error = (reason = 'unavailable') => new Error('NRJ8N F58 upstream quota held: ' + reason);
function parse(raw: string) {
	if (Buffer.byteLength(raw, 'utf8') > 2 * 1024 * 1024) throw error('configuration');
	const c = Config.parse(JSON.parse(raw) as unknown),
		origins = new Set<string>();
	for (const p of c.policies) {
		const url = new URL(p.origin);
		if (
			url.protocol !== 'https:' ||
			url.username ||
			url.password ||
			url.pathname !== '/' ||
			url.search ||
			url.hash ||
			url.origin !== p.origin ||
			origins.has(p.origin)
		)
			throw error('configuration');
		if (
			(p.target === 'gmail' || p.target === 'salesforce') &&
			p.identityMode !== 'credential-group'
		)
			throw error('stable OAuth account binding required');
		if (p.identityMode === 'credential-group' && !p.bindings.length)
			throw error('credential binding required');
		if (new Set(p.bindings.map((b) => b.credentialRef)).size !== p.bindings.length)
			throw error('duplicate credential binding');
		origins.add(p.origin);
	}
	return c;
}
/** The origin and canonical-account mapping cannot vary across pods in one
 * deployment epoch. Rate/concurrency revisions remain separately monotonic
 * per group. HMAC protects credential references and group names in Redis. */
function configValue(c: ReturnType<typeof parse>, pepper: Buffer) {
	const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
	const identities = [...c.policies]
		.sort((a, b) => compare(a.origin, b.origin))
		.map((p) => [
			p.origin,
			p.target,
			p.identityMode,
			[...p.bindings]
				.sort((a, b) => compare(a.credentialRef, b.credentialRef))
				.map((b) => [b.credentialRef, b.groupId, b.priority]),
		]);
	return createHmac('sha256', pepper)
		.update(JSON.stringify(['nrj8n-f58-identity-v1', c.namespace, c.epoch, identities]))
		.digest('hex');
}
export function redisQuotaConfigValue(raw: string, pepper: Buffer) {
	if (!Buffer.isBuffer(pepper) || pepper.length !== 32) throw error('persistent pepper missing');
	return configValue(parse(raw), pepper);
}
function authMaterial(request: OutboundQuotaRequest) {
	if (
		request.basic &&
		typeof request.basic.username === 'string' &&
		request.basic.username &&
		(request.basic.password === undefined || typeof request.basic.password === 'string')
	) {
		return request.basic.password
			? 'basic:' + request.basic.username + ':' + request.basic.password
			: request.basic.username;
	}
	const auth = request.authorization;
	if (typeof auth === 'string') {
		const bearer = auth.match(/^Bearer ([!-~]{1,8192})$/i);
		if (bearer) return bearer[1];
		const basic = auth.match(/^Basic ([A-Za-z0-9+/=]{1,12000})$/i);
		if (basic) {
			const decoded = Buffer.from(basic[1], 'base64').toString('utf8'),
				i = decoded.indexOf(':');
			if (i > 0) {
				const user = decoded.slice(0, i),
					password = decoded.slice(i + 1);
				return password ? 'basic:' + user + ':' + password : user;
			}
		}
	}
	return null;
}
function directive(header: string | null) {
	if (typeof header !== 'string' || header.length > 256) return ['invalid', '0'];
	const h = header.trim();
	if (/^\d+$/.test(h)) {
		const seconds = Number(h);
		if (!Number.isSafeInteger(seconds) || seconds > 30 * 86400) return ['hold', '0'];
		return ['relative', String(seconds * 1000)];
	}
	if (
		/^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(
			h,
		)
	) {
		const when = Date.parse(h);
		if (Number.isFinite(when)) {
			if (when - Date.now() > 30 * 86400000) return ['hold', '0'];
			return ['absolute', String(when)];
		}
	}
	return ['invalid', '0'];
}
function quotaSignature(p: Policy) {
	return createHash('sha256')
		.update(
			JSON.stringify([
				p.target,
				p.identityMode,
				p.rps,
				p.maxConcurrency,
				p.maxQueued,
				p.startSlackMs,
				p.agePriorityMs,
				p.maxWaitMs,
			]),
		)
		.digest('hex');
}
export interface RedisQuotaRuntimeReceipt {
	streamId: string;
	groupDigest: string;
	permitId: string;
	kind: 'consumed' | 'headers429' | 'unknown' | 'completed';
	revision: number;
	observedAtMs: number;
	status: number;
	cooldownUntilMs: number;
}
const StreamId = z.string().regex(/^\d{1,16}-\d{1,16}$/);
const Receipt = z
	.object({
		streamId: StreamId,
		groupDigest: z.string().regex(/^[a-f0-9]{64}$/),
		permitId: z.string().uuid(),
		kind: z.enum(['consumed', 'headers429', 'unknown', 'completed']),
		revision: z.number().int().min(1).max(2147483646),
		observedAtMs: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
		status: z.number().int().min(0).max(599),
		cooldownUntilMs: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
	})
	.strict()
	.refine((r) =>
		r.kind === 'headers429'
			? r.status === 429
			: r.kind === 'completed'
				? r.status >= 100
				: r.status === 0,
	);
export function validateRedisQuotaRuntimeReceipt(raw: unknown): RedisQuotaRuntimeReceipt {
	const parsed = Receipt.safeParse(raw);
	if (!parsed.success) throw error('audit receipt invalid');
	return parsed.data;
}
function parseReceipt(raw: unknown): RedisQuotaRuntimeReceipt {
	if (!Array.isArray(raw) || raw.length !== 2 || !Array.isArray(raw[1]) || raw[1].length !== 14)
		throw error('audit receipt invalid');
	const fields = new Map<string, string>();
	for (let i = 0; i < raw[1].length; i += 2) {
		const key: unknown = raw[1][i],
			value: unknown = raw[1][i + 1];
		if (typeof key !== 'string' || typeof value !== 'string' || fields.has(key))
			throw error('audit receipt invalid');
		fields.set(key, value);
	}
	const readNumber = (key: string) => {
		const value = fields.get(key);
		if (!value || !/^\d+$/.test(value)) throw error('audit receipt invalid');
		return Number(value);
	};
	return validateRedisQuotaRuntimeReceipt({
		streamId: raw[0],
		groupDigest: fields.get('group'),
		permitId: fields.get('permit'),
		kind: fields.get('kind'),
		revision: readNumber('revision'),
		observedAtMs: readNumber('observedAt'),
		status: readNumber('status'),
		cooldownUntilMs: readNumber('cooldownUntil'),
	});
}
const receiptGuardLua = `
if redis.call('GET',KEYS[1])~=ARGV[1] then return {'epoch_mismatch'} end
if redis.call('GET',KEYS[2])~=ARGV[2] then return {'config_mismatch'} end
local n=tonumber(redis.call('GET',KEYS[4]) or '-1')
local actual=redis.pcall('XLEN',KEYS[3])
if not n or n<0 or n~=math.floor(n) or type(actual)~='number' or n~=actual then return {'audit_state_lost'} end
`;
const readReceiptsLua =
	receiptGuardLua + "return {'ok',redis.call('XRANGE',KEYS[3],'-','+','COUNT',tonumber(ARGV[3]))}";
const ackReceiptsLua =
	receiptGuardLua +
	`
local deleted=redis.call('XDEL',KEYS[3],unpack(ARGV,3))
if deleted>0 then redis.call('DECRBY',KEYS[4],deleted) end
return {'ok',deleted}
`;
export class RedisRuntimeQuotaGovernor implements OutboundQuotaGovernor {
	private readonly config: ReturnType<typeof parse>;
	private readonly pepper: Buffer;
	private readonly byOrigin: Map<string, Policy>;
	private readonly epochValue: string;
	private readonly configValue: string;
	readonly modeMarker: string;
	constructor(
		raw: string,
		pepper: Buffer,
		private readonly evalRedis: RedisQuotaEval,
	) {
		if (!Buffer.isBuffer(pepper) || pepper.length !== 32) throw error('persistent pepper missing');
		try {
			this.config = parse(raw);
		} catch {
			throw error('configuration');
		}
		this.pepper = Buffer.from(pepper);
		this.epochValue = redisQuotaEpochValue(this.config.epoch, this.pepper);
		this.configValue = configValue(this.config, this.pepper);
		this.modeMarker = createHash('sha256')
			.update(JSON.stringify([this.config.namespace, this.epochValue, this.configValue]))
			.digest('hex');
		this.byOrigin = new Map(this.config.policies.map((p) => [p.origin, p]));
	}
	async verifyEpoch() {
		const value = await this.evalRedis(
			receiptGuardLua + "return {'ok',n}",
			this.receiptKeys(),
			this.receiptArgs(),
		);
		if (!Array.isArray(value) || value[0] !== 'ok')
			throw error(
				Array.isArray(value) && typeof value[0] === 'string' ? value[0] : 'epoch_mismatch',
			);
	}
	private receiptKeys() {
		return [
			redisQuotaEpochKey(this.config.namespace),
			redisQuotaConfigKey(this.config.namespace),
			redisQuotaReceiptStreamKey(this.config.namespace),
			redisQuotaReceiptCountKey(this.config.namespace),
		];
	}
	private receiptArgs() {
		return [this.epochValue, this.configValue];
	}
	async readReceipts(limit = 100): Promise<RedisQuotaRuntimeReceipt[]> {
		if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw error('receipt page invalid');
		const value = await this.evalRedis(readReceiptsLua, this.receiptKeys(), [
			...this.receiptArgs(),
			String(limit),
		]);
		if (
			!Array.isArray(value) ||
			value[0] !== 'ok' ||
			!Array.isArray(value[1]) ||
			value[1].length > limit
		)
			throw error(
				Array.isArray(value) && typeof value[0] === 'string' ? value[0] : 'audit read invalid',
			);
		return value[1].map(parseReceipt);
	}
	/** Only call after every exact receipt in the batch committed to PostgreSQL.
	 * XDEL and the pending count are one Redis transaction, safe on retries. */
	async acknowledgeReceipts(ids: readonly string[]) {
		if (!ids.length) return 0;
		if (
			ids.length > 100 ||
			new Set(ids).size !== ids.length ||
			ids.some((id) => !StreamId.safeParse(id).success)
		)
			throw error('receipt acknowledgement invalid');
		const value = await this.evalRedis(ackReceiptsLua, this.receiptKeys(), [
			...this.receiptArgs(),
			...ids,
		]);
		if (
			!Array.isArray(value) ||
			value[0] !== 'ok' ||
			typeof value[1] !== 'number' ||
			!Number.isSafeInteger(value[1]) ||
			value[1] < 0 ||
			value[1] > ids.length
		)
			throw error(
				Array.isArray(value) && typeof value[0] === 'string'
					? value[0]
					: 'audit acknowledgement invalid',
			);
		return value[1];
	}
	matches(origin: string) {
		try {
			const host = new URL(origin).hostname;
			return (
				this.byOrigin.has(origin) ||
				this.config.policies.some((p) => new URL(p.origin).hostname === host)
			);
		} catch {
			return false;
		}
	}
	private group(p: Policy, req: OutboundQuotaRequest) {
		const binding = p.bindings.find((b) => b.credentialRef === req.credentialRef);
		const material = p.identityMode === 'credential-group' ? binding?.groupId : authMaterial(req);
		if (!material || material.length > 16384) throw error('credential scope unavailable');
		const digest = createHmac('sha256', this.pepper)
			.update(JSON.stringify(['nrj8n-f58-runtime-v1', p.target, p.identityMode, material]))
			.digest('hex');
		return { digest, priority: rank[binding?.priority ?? 'normal'] };
	}
	private keys(digest: string) {
		const base = prefix(this.config.namespace) + digest + ':';
		return ['state', 'starts', 'entries', 'active', 'q0', 'q1', 'q2', 'q3']
			.map((k) => base + k)
			.concat([
				redisQuotaEpochKey(this.config.namespace),
				prefix(this.config.namespace) + 'groups',
				redisQuotaConfigKey(this.config.namespace),
				redisQuotaReceiptStreamKey(this.config.namespace),
				redisQuotaReceiptCountKey(this.config.namespace),
			]);
	}
	private async op(
		p: Policy,
		digest: string,
		priority: number,
		id: string,
		operation: string,
		retryAfter: string | null = null,
		status = 0,
	) {
		const [kind, amount] = directive(retryAfter);
		let value: unknown;
		try {
			value = await this.evalRedis(F58_REDIS_QUOTA_LUA, this.keys(digest), [
				operation,
				id,
				String(p.revision),
				quotaSignature(p),
				String(p.rps),
				String(p.maxConcurrency),
				String(p.maxQueued),
				String(p.startSlackMs),
				String(p.agePriorityMs),
				String(p.maxWaitMs),
				String(priority),
				kind,
				amount,
				String(randomInt(0, 500)),
				String(status),
				this.epochValue,
				digest,
				this.configValue,
			]);
		} catch {
			throw error('Redis unavailable');
		}
		if (
			!Array.isArray(value) ||
			typeof value[0] !== 'string' ||
			![
				'epoch_mismatch',
				'config_mismatch',
				'audit_state_lost',
				'audit_backlog',
				'state_lost',
				'absent',
				'cancelled',
				'held_unknown',
				'not_consumed',
				'observed',
				'invalid_receipt',
				'completed',
				'clock_regression',
				'stale_policy',
				'not_reserved',
				'expired_or_held',
				'consumed',
				'invalid_operation',
				'manual_hold',
				'reserved',
				'not_queued',
				'queue_full',
				'queue_timeout',
				'wait',
			].includes(value[0]) ||
			typeof value[1] !== 'number' ||
			!Number.isSafeInteger(value[1]) ||
			value[1] < 0
		)
			throw error('Redis reply invalid');
		return { state: value[0], delay: value[1] };
	}
	async begin(request: OutboundQuotaRequest): Promise<OutboundQuotaPermit | null> {
		const p = this.byOrigin.get(request.origin);
		if (!p) {
			if (this.matches(request.origin)) throw error('origin not allowed');
			return null;
		}
		const { digest, priority } = this.group(p, request),
			id = randomUUID(),
			start = performance.now();
		let consumed = false,
			attemptedConsume = false;
		const run = async (operation: string, header: string | null = null, status = 0) =>
			await this.op(p, digest, priority, id, operation, header, status);
		try {
			while (performance.now() - start < p.maxWaitMs) {
				if (request.signal?.aborted) throw error('cancelled before send');
				const pollStart = performance.now(),
					result = await run('poll');
				if (result.state === 'wait') {
					await sleep(Math.max(1, Math.min(result.delay, 500)), undefined, {
						signal: request.signal,
					});
					continue;
				}
				if (result.state !== 'reserved') throw error(result.state);
				// Include Redis round-trip and local event-loop time. A missed start
				// window can never be silently used for an upstream send.
				if (request.signal?.aborted || performance.now() - pollStart >= result.delay)
					throw error('start window expired');
				attemptedConsume = true;
				const confirmed = await run('consume');
				if (confirmed.state !== 'consumed') throw error(confirmed.state);
				consumed = true;
				if (request.signal?.aborted || performance.now() - pollStart >= result.delay)
					throw error('start window expired after consume');
				let settled = false,
					observed = false;
				return {
					observeHeaders: async (status, header) => {
						if (status === 429 && !settled && !observed) {
							const reply = await run('headers429', header, status);
							if (reply.state !== 'observed') throw error('retry-after evidence not stored');
							observed = true;
						}
					},
					complete: async (status, header) => {
						if (settled) return;
						const reply = await run('finish', header, status);
						if (reply.state !== 'completed' && reply.state !== 'absent')
							throw error('completion not verified');
						settled = true;
					},
					unknown: async () => {
						if (settled) return;
						const reply = await run('unknown');
						if (reply.state !== 'held_unknown' && reply.state !== 'absent')
							throw error('unknown outcome not retained');
						settled = true;
					},
				};
			}
			throw error('queue timeout');
		} catch (e) {
			// A failed consume acknowledgement could conceal a consumed permit.
			// Cancel only definitely queued/unsent state; Lua never cancels consumed.
			try {
				if (consumed || attemptedConsume) await run('unknown');
				else await run('cancel');
			} catch {
				/* keep Redis state fail closed */
			}
			throw e instanceof Error ? e : error('unavailable');
		}
	}
}
