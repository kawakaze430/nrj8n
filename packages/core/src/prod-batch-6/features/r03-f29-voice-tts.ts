import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	voiceDigest,
	voiceScopeDigest,
	voicePacketDuration,
	SileroEndpoint,
	voiceWait,
	voiceDeadline,
	voiceSseFrame,
	type VoiceCodec,
	type VoiceRate,
} from './r03-f29-voice-protocol';
export { voiceSseFrame as formatVoiceSseFrame } from './r03-f29-voice-protocol';
export const VOICE_TTS_EVENT_TYPE =
	'com.kestrel.r03.r02_multilingual_tts_r10_voice_command_mode.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Locale = z.string().regex(/^[a-z]{2,3}(-[A-Z][a-z]{3})?(-[A-Z]{2}|-[0-9]{3})?$/);
const Codec = z.enum(['pcm16', 'opus']),
	Rate = z.union([z.literal(16000), z.literal(24000), z.literal(48000)]),
	Mode = z.enum(['synthesize', 'voice-command']);
export const CreateVoiceTtsSchema = z
	.object({
		workspaceId: Ref,
		profileRef: Ref,
		contentRef: Ref,
		locale: Locale,
		codec: Codec,
		sampleRateHz: Rate,
		mode: Mode,
		allowPcmFallback: z.boolean().default(false),
		sileroVadThreshold: z.number().min(0.1).max(0.95).default(0.5),
	})
	.strict()
	.refine((x) =>
		x.mode === 'voice-command'
			? x.codec === 'pcm16' && x.sampleRateHz === 16000 && !x.allowPcmFallback
			: x.codec !== 'opus' || x.sampleRateHz === 48000,
	);
export const UpdateVoiceTtsSchema = z.object({ action: z.literal('cancel') }).strict();
const Profile = z
	.object({
		tenantId: Ref,
		actorId: Ref,
		workspaceId: Ref,
		profileRef: Ref,
		profileRevision: Ref,
		contentRef: Ref,
		contentDigest: Hex,
		locale: Locale,
		mode: Mode,
		requestedCodec: Codec,
		sampleRateHz: Rate,
		supportsPcm16: z.boolean(),
		supportsOpus: z.boolean(),
		sileroModel: z.literal('silero-vad').nullable(),
		commandPolicyRevision: Ref.nullable(),
	})
	.strict();
const Command = z
	.object({
		binding: Hex,
		speechDigest: Hex,
		action: z.enum(['none', 'trigger-workflow', 'approve-hitl', 'pause-run']),
		targetRef: Ref.nullable(),
		confidence: z.number().min(0).max(1),
		transcriptDigest: Hex,
	})
	.strict()
	.refine((x) => (x.action === 'none' ? x.targetRef === null : x.targetRef !== null));
export type VerifiedVoiceProfile = z.infer<typeof Profile>;
export type CreateVoiceTtsInput = z.input<typeof CreateVoiceTtsSchema>;
export type UpdateVoiceTtsInput = z.input<typeof UpdateVoiceTtsSchema>;
type P = { tenantId: string; actorId: string };
export interface NativeVoicePacket {
	binding: string;
	sequence: number;
	codec: VoiceCodec;
	sampleRateHz: VoiceRate;
	bytes: Buffer;
}
type AudioStart =
	| { state: 'ready'; packets: AsyncIterable<NativeVoicePacket> }
	| { state: 'unavailable-before-start' }
	| { state: 'unknown' };
export interface VoiceTtsAuthority {
	authorize(
		p: P,
		workspaceId: string,
		profileRef: string,
		action: 'create' | 'read' | 'stream' | 'command' | 'cancel',
	): Promise<boolean>;
	authorizeWorker(p: P): Promise<boolean>;
	prepare(p: P, input: z.infer<typeof CreateVoiceTtsSchema>): Promise<VerifiedVoiceProfile | null>;
	/** Canonical R02 provider binds exact opaque content, locale, registered voice,
	 * stable operation and codec. Unavailable-before-start must prove no work began. */
	openTts(
		p: P,
		profile: VerifiedVoiceProfile,
		binding: string,
		codec: VoiceCodec,
		signal: AbortSignal,
	): Promise<AudioStart>;
	readVoiceInput(
		p: P,
		profile: VerifiedVoiceProfile,
		binding: string,
		signal: AbortSignal,
	): AsyncIterable<NativeVoicePacket>;
	/** Native Silero probability only; this service handles bounded endpoint state. */
	sileroScore(
		p: P,
		profile: VerifiedVoiceProfile,
		binding: string,
		frame: Buffer,
		signal: AbortSignal,
	): Promise<{ binding: string; frameDigest: string; model: 'silero-vad'; score: number }>;
	/** Native R10 interpretation is a draft, NEVER execution or a HITL approval. */
	classifyCommand(
		p: P,
		profile: VerifiedVoiceProfile,
		binding: string,
		speech: Buffer,
		signal: AbortSignal,
	): Promise<z.input<typeof Command>>;
}
type Row = Record<string, unknown> & {
	id: string;
	actor_id: string;
	workspace_id: string;
	profile_json: VerifiedVoiceProfile;
	profile_digest: string;
	allow_fallback: boolean;
	vad_threshold: number;
	state: 'queued' | 'processing' | 'completed' | 'interrupted';
	effective_codec: VoiceCodec | null;
	ttfa_ms: number | null;
	chunk_count: number;
	audio_digest: string | null;
	command_json: Record<string, unknown> | null;
};
export class VoiceTtsError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'VoiceTtsError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new VoiceTtsError(status, code, message);
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_audio_media_sessions_f29');
async function read(db: SqlQueryExecutor, p: P, id: string) {
	const r = (
		await db.query<Row>(`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2 AND actor_id=$3`, [
			p.tenantId,
			id,
			p.actorId,
		])
	).rows[0];
	if (!r) throw fail('VOICE_NOT_FOUND', 'Voice session unavailable.', 404);
	return r;
}
function profileBinding(r: Row, codec: VoiceCodec) {
	return voiceScopeDigest(['f29-voice-v1', r.id, r.profile_digest, codec]);
}
function checkPacket(
	v: NativeVoicePacket,
	binding: string,
	sequence: number,
	codec: VoiceCodec,
	rate: VoiceRate,
) {
	if (
		v.binding !== binding ||
		v.sequence !== sequence ||
		v.codec !== codec ||
		v.sampleRateHz !== rate
	)
		throw fail('VOICE_PACKET_SCOPE', 'Audio packet scope, sequence, or codec mismatch.', 403);
	return voicePacketDuration(v.bytes, codec, rate);
}
export class VoiceTtsService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: VoiceTtsAuthority,
	) {}
	private async allow(
		p: P,
		w: string,
		ref: string,
		action: 'create' | 'read' | 'stream' | 'command' | 'cancel',
	) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, w, ref, action), true))
			throw fail('VOICE_ACCESS_DENIED', 'Voice session access denied.', 403);
	}
	async create(p: P, key: string, raw: unknown) {
		const i = CreateVoiceTtsSchema.parse(raw);
		await this.allow(p, i.workspaceId, i.profileRef, 'create');
		const profile = Profile.parse(await this.authority.prepare(p, i));
		if (
			profile.tenantId !== p.tenantId ||
			profile.actorId !== p.actorId ||
			profile.workspaceId !== i.workspaceId ||
			profile.profileRef !== i.profileRef ||
			profile.contentRef !== i.contentRef ||
			profile.locale !== i.locale ||
			profile.mode !== i.mode ||
			profile.requestedCodec !== i.codec ||
			profile.sampleRateHz !== i.sampleRateHz
		)
			throw fail('VOICE_PROFILE_SCOPE', 'Native voice profile or content mismatch.', 403);
		if (
			(i.mode === 'voice-command' &&
				(profile.sileroModel !== 'silero-vad' ||
					!profile.commandPolicyRevision ||
					!profile.supportsPcm16)) ||
			(i.mode === 'synthesize' && i.codec === 'pcm16' && !profile.supportsPcm16) ||
			(i.mode === 'synthesize' &&
				i.codec === 'opus' &&
				!profile.supportsOpus &&
				!(i.allowPcmFallback && profile.supportsPcm16))
		)
			throw fail('VOICE_PROFILE_UNSUPPORTED', 'Requested voice profile unavailable.', 400);
		const digest = voiceScopeDigest(profile);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f29.create',
				idempotencyKey: key,
				request: { ...i, profileDigest: digest },
			},
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${table(db)}(tenant_id,id,actor_id,workspace_id,profile_json,profile_digest,allow_fallback,vad_threshold,state) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,'queued')`,
					[
						p.tenantId,
						id,
						p.actorId,
						i.workspaceId,
						canonicalNrj8nJson(profile),
						digest,
						i.allowPcmFallback,
						i.sileroVadThreshold,
					],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F29',
					entityId: id,
					action: 'queued',
					latencyMs: 0,
				});
				return { id, state: 'queued' };
			},
		);
	}
	private async claim(p: P, id: string, mode: 'synthesize' | 'voice-command') {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.allow(
			p,
			r.workspace_id,
			r.profile_json.profileRef,
			mode === 'synthesize' ? 'stream' : 'command',
		);
		if (r.profile_json.mode !== mode || voiceScopeDigest(r.profile_json) !== r.profile_digest)
			throw fail('VOICE_MODE_SCOPE', 'Voice session mode or integrity mismatch.', 403);
		const lease = randomUUID(),
			changed = await this.db.query(
				`UPDATE ${table(this.db)} SET state='processing',lease_id=$4,lease_until=clock_timestamp()+interval '60 seconds' WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 AND state='queued' RETURNING id`,
				[p.tenantId, id, p.actorId, lease],
			);
		if (changed.rowCount !== 1)
			throw fail(
				'VOICE_ALREADY_CLAIMED',
				'Session already claimed or terminal. No blind provider replay.',
			);
		return { r, lease };
	}
	private async stillActive(p: P, r: Row, lease: string, action: 'stream' | 'command') {
		await this.allow(p, r.workspace_id, r.profile_json.profileRef, action);
		const live = await this.db.query(
			`SELECT id FROM ${table(this.db)} WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 AND lease_id=$4 AND state='processing' AND lease_until>clock_timestamp()`,
			[p.tenantId, r.id, p.actorId, lease],
		);
		if (live.rows.length !== 1)
			throw fail('VOICE_LEASE_LOST', 'Voice session cancelled or expired.');
	}
	private async interrupted(p: P, id: string, lease: string) {
		await this.db.query(
			`UPDATE ${table(this.db)} SET state='interrupted',lease_id=NULL,lease_until=NULL WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 AND lease_id=$4 AND state='processing'`,
			[p.tenantId, id, p.actorId, lease],
		);
	}
	private async complete(
		p: P,
		r: Row,
		lease: string,
		codec: VoiceCodec,
		ttfa: number | null,
		chunks: number,
		bytes: number,
		digest: string,
		draft: Record<string, unknown> | null,
	) {
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f29.complete',
				idempotencyKey: lease,
				request: {
					id: r.id,
					digest,
					chunks,
					bytes,
					codec,
					ttfa,
					draftDigest: draft ? voiceScopeDigest(draft) : null,
				},
			},
			async (db) => {
				const changed = await db.query(
					`UPDATE ${table(db)} SET state='completed',lease_id=NULL,lease_until=NULL,effective_codec=$5,ttfa_ms=$6,chunk_count=$7,byte_count=$8,audio_digest=$9,command_json=$10::jsonb WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 AND lease_id=$4 AND state='processing' AND lease_until>clock_timestamp() RETURNING id`,
					[
						p.tenantId,
						r.id,
						p.actorId,
						lease,
						codec,
						ttfa,
						chunks,
						bytes,
						digest,
						draft ? canonicalNrj8nJson(draft) : null,
					],
				);
				if (changed.rowCount !== 1)
					throw fail('VOICE_LEASE_LOST', 'Voice session cancelled or expired.');
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: r.id,
					topic: VOICE_TTS_EVENT_TYPE,
					payload: {
						id: r.id,
						mode: r.profile_json.mode,
						codec,
						chunks,
						bytes,
						ttfaMs: ttfa,
						audioDigest: digest,
						commandDraft: draft !== null,
					},
				});
				return {
					id: r.id,
					state: 'completed',
					codec,
					ttfaMs: ttfa,
					chunkCount: chunks,
					audioDigest: digest,
				};
			},
		);
	}
	async *stream(p: P, id: string, outer?: AbortSignal) {
		if (outer?.aborted) throw fail('VOICE_CANCELLED', 'Voice stream cancelled.', 408);
		const started = performance.now(),
			{ r, lease } = await this.claim(p, id, 'synthesize'),
			guard = voiceDeadline(outer);
		let done = false,
			iterator: AsyncIterator<NativeVoicePacket> | undefined;
		try {
			if (guard.signal.aborted) throw fail('VOICE_CANCELLED', 'Voice stream cancelled.', 408);
			let codec = r.profile_json.requestedCodec,
				binding = profileBinding(r, codec);
			let start: AudioStart =
				codec === 'opus' && !r.profile_json.supportsOpus
					? { state: 'unavailable-before-start' }
					: await voiceWait(
							this.authority.openTts(p, r.profile_json, binding, codec, guard.signal),
							guard.signal,
						);
			if (
				!guard.signal.aborted &&
				start.state === 'unavailable-before-start' &&
				codec === 'opus' &&
				r.allow_fallback &&
				r.profile_json.supportsPcm16
			) {
				codec = 'pcm16';
				binding = profileBinding(r, codec);
				start = await voiceWait(
					this.authority.openTts(p, r.profile_json, binding, codec, guard.signal),
					guard.signal,
				);
			}
			if (start.state !== 'ready')
				throw fail(
					'VOICE_PROVIDER_UNAVAILABLE',
					'No verified audio stream. No synthetic or blind fallback.',
					503,
				);
			iterator = start.packets[Symbol.asyncIterator]();
			const hash = createHash('sha256');
			let seq = 0,
				bytes = 0,
				duration = 0,
				ttfa: number | null = null;
			while (true) {
				if (guard.signal.aborted) throw fail('VOICE_CANCELLED', 'Voice stream cancelled.', 408);
				const next = await voiceWait(Promise.resolve(iterator.next()), guard.signal);
				if (next.done) break;
				await this.stillActive(p, r, lease, 'stream');
				const packet = next.value;
				duration += checkPacket(packet, binding, seq + 1, codec, r.profile_json.sampleRateHz);
				bytes += packet.bytes.length;
				if (++seq > 1500 || duration > 30000 || bytes > 3 * 1024 * 1024)
					throw fail('VOICE_STREAM_LIMIT', 'Voice output budget exceeded.');
				if (guard.signal.aborted) throw fail('VOICE_CANCELLED', 'Voice stream cancelled.', 408);
				if (ttfa === null) ttfa = Math.max(0.001, performance.now() - started);
				hash.update(packet.bytes);
				yield voiceSseFrame('audio', {
					sequence: seq,
					codec,
					sampleRateHz: packet.sampleRateHz,
					bytes: packet.bytes.toString('base64'),
				});
			}
			if (ttfa === null || guard.signal.aborted)
				throw fail('VOICE_AUDIO_EMPTY', 'No completed audio stream.');
			await this.stillActive(p, r, lease, 'stream');
			const digest = hash.digest('hex');
			await this.complete(p, r, lease, codec, ttfa, seq, bytes, digest, null);
			done = true;
			yield voiceSseFrame('done', {
				chunkCount: seq,
				ttfaMs: ttfa,
				audioDigest: digest,
				codec,
				fallback: codec !== r.profile_json.requestedCodec,
			});
		} finally {
			guard.close();
			if (iterator?.return)
				void Promise.resolve()
					.then(async () => await iterator?.return?.())
					.catch(() => {});
			if (!done) await this.interrupted(p, id, lease);
		}
	}
	async command(p: P, id: string, outer?: AbortSignal) {
		if (outer?.aborted) throw fail('VOICE_CANCELLED', 'Voice command cancelled.', 408);
		const { r, lease } = await this.claim(p, id, 'voice-command'),
			guard = voiceDeadline(outer),
			binding = profileBinding(r, 'pcm16');
		let done = false,
			iterator: AsyncIterator<NativeVoicePacket> | undefined;
		try {
			if (guard.signal.aborted) throw fail('VOICE_CANCELLED', 'Voice command cancelled.', 408);
			const endpoint = new SileroEndpoint(r.vad_threshold),
				hash = createHash('sha256');
			let seq = 0,
				bytes = 0,
				ended = false;
			iterator = this.authority
				.readVoiceInput(p, r.profile_json, binding, guard.signal)
				[Symbol.asyncIterator]();
			while (true) {
				if (guard.signal.aborted) throw fail('VOICE_CANCELLED', 'Voice command cancelled.', 408);
				const next = await voiceWait(Promise.resolve(iterator.next()), guard.signal);
				if (next.done) break;
				const frame = next.value;
				checkPacket(frame, binding, ++seq, 'pcm16', 16000);
				if (frame.bytes.length !== 1024 || seq > 937)
					throw fail(
						'VOICE_INPUT_LIMIT',
						'Voice command expects bounded 512-sample mono PCM16 frames.',
					);
				hash.update(frame.bytes);
				bytes += frame.bytes.length;
				if (!ended) {
					await this.stillActive(p, r, lease, 'command');
					const score = await voiceWait(
						this.authority.sileroScore(
							p,
							r.profile_json,
							binding,
							Buffer.from(frame.bytes),
							guard.signal,
						),
						guard.signal,
					);
					if (
						score.binding !== binding ||
						score.frameDigest !== voiceDigest(frame.bytes) ||
						score.model !== 'silero-vad'
					)
						throw fail('VOICE_VAD_SCOPE', 'Native Silero score scope mismatch.', 403);
					ended = endpoint.push(frame.bytes, score.score).ended;
				}
			}
			const inputDigest = hash.digest('hex');
			if (inputDigest !== r.profile_json.contentDigest)
				throw fail('VOICE_INPUT_DIGEST', 'Native voice input digest changed.', 403);
			const speech = endpoint.finish(),
				speechDigest = voiceDigest(speech);
			await this.stillActive(p, r, lease, 'command');
			const classified = Command.parse(
				await voiceWait(
					this.authority.classifyCommand(p, r.profile_json, binding, speech, guard.signal),
					guard.signal,
				),
			);
			if (classified.binding !== binding || classified.speechDigest !== speechDigest)
				throw fail('VOICE_COMMAND_SCOPE', 'Native command response scope mismatch.', 403);
			const draft = {
				action: classified.action,
				targetRef: classified.targetRef,
				confidence: classified.confidence,
				transcriptDigest: classified.transcriptDigest,
				requiresConfirmation: true,
				executed: false,
			};
			await this.stillActive(p, r, lease, 'command');
			await this.complete(p, r, lease, 'pcm16', null, seq, bytes, inputDigest, draft);
			done = true;
			return draft;
		} finally {
			guard.close();
			if (iterator?.return)
				void Promise.resolve()
					.then(async () => await iterator?.return?.())
					.catch(() => {});
			if (!done) await this.interrupted(p, id, lease);
		}
	}
	async update(p: P, id: string, raw: unknown) {
		Id.parse(id);
		UpdateVoiceTtsSchema.parse(raw);
		const r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.profile_json.profileRef, 'cancel');
		const changed = await this.db.query(
			`UPDATE ${table(this.db)} SET state='interrupted',lease_id=NULL,lease_until=NULL WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 AND state IN('queued','processing') RETURNING id`,
			[p.tenantId, id, p.actorId],
		);
		return { id, interrupted: changed.rowCount === 1 };
	}
	async recoverExpired(p: P) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorizeWorker(p), true))
			throw fail('VOICE_WORKER_DENIED', 'Voice recovery worker denied.', 403);
		const r = await this.db.query(
			`UPDATE ${table(this.db)} SET state='interrupted',lease_id=NULL,lease_until=NULL WHERE tenant_id=$1 AND state='processing' AND lease_until<=clock_timestamp() RETURNING id`,
			[p.tenantId],
		);
		return { interrupted: r.rowCount };
	}
	async getById(p: P, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.profile_json.profileRef, 'read');
		return {
			id,
			state: r.state,
			codec: r.effective_codec,
			ttfaMs: r.ttfa_ms,
			chunkCount: r.chunk_count,
			audioDigest: r.audio_digest,
			commandDraft: r.command_json,
		};
	}
}
