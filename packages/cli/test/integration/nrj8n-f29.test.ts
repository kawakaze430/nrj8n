import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	VoiceTtsService,
	voiceDigest,
	voiceScopeDigest,
	type VoiceTtsAuthority,
	type VerifiedVoiceProfile,
	type NativeVoicePacket,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
describe('F29 real PostgreSQL voice session and verified PCM/VAD draft', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('streams bounded provider bytes, records real first audio, prevents duplicate work and never executes a voice command', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			peer = { tenantId, actorId: 'peer' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			prefix,
		);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const inputFrames = Array.from({ length: 16 }, (_, i) => Buffer.alloc(1024, i));
		const inputDigest = voiceDigest(Buffer.concat(inputFrames));
		let foreign = false,
			unknown = false,
			badSequence = false,
			wrongInput = false,
			opens = 0,
			classifications = 0,
			scoreCalls = 0;
		const authority: VoiceTtsAuthority = {
			authorize: async (principal, w, ref) =>
				await Promise.resolve(
					principal.tenantId === tenantId &&
						principal.actorId === 'owner' &&
						w === 'workspace' &&
						ref === 'profile',
				),
			authorizeWorker: async (principal) =>
				await Promise.resolve(principal.tenantId === tenantId && principal.actorId === 'worker'),
			prepare: async (principal, i) =>
				await Promise.resolve<VerifiedVoiceProfile>({
					tenantId: foreign ? other.tenantId : principal.tenantId,
					actorId: principal.actorId,
					workspaceId: i.workspaceId,
					profileRef: i.profileRef,
					profileRevision: 'voice-v1',
					contentRef: i.contentRef,
					contentDigest:
						i.mode === 'voice-command' ? inputDigest : voiceScopeDigest(['text-ref', i.contentRef]),
					locale: i.locale,
					mode: i.mode,
					requestedCodec: i.codec,
					sampleRateHz: i.sampleRateHz,
					supportsPcm16: true,
					supportsOpus: true,
					sileroModel: i.mode === 'voice-command' ? 'silero-vad' : null,
					commandPolicyRevision: i.mode === 'voice-command' ? 'r10-v1' : null,
				}),
			openTts: async (principal, profile, binding, codec, signal) => {
				opens++;
				if (unknown) return await Promise.resolve({ state: 'unknown' as const });
				if (codec === 'opus')
					return await Promise.resolve({ state: 'unavailable-before-start' as const });
				const packets = async function* (): AsyncGenerator<NativeVoicePacket> {
					for (let i = 1; i <= 3; i++) {
						await delay(2, undefined, { signal });
						yield {
							binding,
							sequence: badSequence ? i + 1 : i,
							codec,
							sampleRateHz: profile.sampleRateHz,
							bytes: Buffer.alloc(960, i),
						};
					}
				};
				return await Promise.resolve({ state: 'ready' as const, packets: packets() });
			},
			async *readVoiceInput(
				principal,
				profile,
				binding,
				signal,
			): AsyncGenerator<NativeVoicePacket> {
				for (let i = 0; i < inputFrames.length; i++) {
					await delay(1, undefined, { signal });
					const bytes = Buffer.from(inputFrames[i]);
					if (wrongInput && i === 15) bytes[0] = 222;
					yield { binding, sequence: i + 1, codec: 'pcm16', sampleRateHz: 16000, bytes };
				}
			},
			sileroScore: async (principal, profile, binding, frame) => {
				scoreCalls++;
				return await Promise.resolve({
					binding,
					frameDigest: voiceDigest(frame),
					model: 'silero-vad' as const,
					score: frame[0] >= 2 && frame[0] <= 4 ? 0.95 : 0.05,
				});
			},
			classifyCommand: async (principal, profile, binding, speech) => {
				classifications++;
				return await Promise.resolve({
					binding,
					speechDigest: voiceDigest(speech),
					action: 'approve-hitl' as const,
					targetRef: 'approval-ref',
					confidence: 0.93,
					transcriptDigest: voiceScopeDigest('fixture transcript'),
				});
			},
		};
		const svc = new VoiceTtsService(db, coordinator, authority);
		const tts = {
			mode: 'synthesize',
			workspaceId: 'workspace',
			profileRef: 'profile',
			contentRef: 'text-ref',
			locale: 'bn-IN',
			codec: 'opus',
			sampleRateHz: 48000,
			allowPcmFallback: true,
		};
		await expect(svc.create(p, 'simulated', { ...tts, simulatedTtfaMs: 1 })).rejects.toThrow();
		await expect(svc.create(p, 'raw', { ...tts, utteranceText: 'sensitive' })).rejects.toThrow();
		await expect(svc.create(other, 'cross', tts)).rejects.toMatchObject({
			code: 'VOICE_ACCESS_DENIED',
		});
		foreign = true;
		await expect(svc.create(p, 'foreign', tts)).rejects.toMatchObject({
			code: 'VOICE_PROFILE_SCOPE',
		});
		foreign = false;
		const id = (await svc.create(p, 'tts', tts)).result.id;
		expect((await svc.create(p, 'tts', tts)).deduplicated).toBe(true);
		expect(opens).toBe(0);
		await expect(svc.getById(other, id)).rejects.toMatchObject({ code: 'VOICE_NOT_FOUND' });
		await expect(svc.getById(peer, id)).rejects.toMatchObject({ code: 'VOICE_NOT_FOUND' });
		const frames: string[] = [];
		for await (const f of svc.stream(p, id)) frames.push(f);
		expect(opens).toBe(2);
		expect(frames).toHaveLength(4);
		expect(frames[0]).toContain('"codec":"pcm16"');
		expect(frames[3]).toContain('"fallback":true');
		const completed = await svc.getById(p, id);
		expect(completed).toMatchObject({
			state: 'completed',
			codec: 'pcm16',
			chunkCount: 3,
			audioDigest: voiceDigest(
				Buffer.concat([Buffer.alloc(960, 1), Buffer.alloc(960, 2), Buffer.alloc(960, 3)]),
			),
		});
		expect(completed.ttfaMs).toBeGreaterThan(0);
		await expect(svc.stream(p, id).next()).rejects.toMatchObject({ code: 'VOICE_ALREADY_CLAIMED' });
		expect(opens).toBe(2);
		const unknownId = (await svc.create(p, 'unknown', tts)).result.id;
		unknown = true;
		await expect(svc.stream(p, unknownId).next()).rejects.toMatchObject({
			code: 'VOICE_PROVIDER_UNAVAILABLE',
		});
		unknown = false;
		expect(opens).toBe(3);
		expect(await svc.getById(p, unknownId)).toMatchObject({
			state: 'interrupted',
			chunkCount: 0,
			ttfaMs: null,
		});
		const badId = (await svc.create(p, 'bad', tts)).result.id;
		badSequence = true;
		await expect(svc.stream(p, badId).next()).rejects.toMatchObject({ code: 'VOICE_PACKET_SCOPE' });
		badSequence = false;
		expect(await svc.getById(p, badId)).toMatchObject({ state: 'interrupted', chunkCount: 0 });
		const cancelled = (await svc.create(p, 'cancel', tts)).result.id,
			iter = svc.stream(p, cancelled);
		expect((await iter.next()).value).toContain('event: audio');
		await iter.return(undefined);
		expect(await svc.getById(p, cancelled)).toMatchObject({ state: 'interrupted', ttfaMs: null });
		const racing = (await svc.create(p, 'race', tts)).result.id,
			a = svc.stream(p, racing),
			b = svc.stream(p, racing),
			attempts = await Promise.allSettled([a.next(), b.next()]);
		expect(attempts.filter((x) => x.status === 'fulfilled')).toHaveLength(1);
		await a.return(undefined);
		await b.return(undefined);
		const command = {
			mode: 'voice-command',
			workspaceId: 'workspace',
			profileRef: 'profile',
			contentRef: 'audio-ref',
			locale: 'bn-IN',
			codec: 'pcm16',
			sampleRateHz: 16000,
			allowPcmFallback: false,
		};
		const commandId = (await svc.create(p, 'command', command)).result.id;
		const draft = await svc.command(p, commandId);
		expect(draft).toMatchObject({
			action: 'approve-hitl',
			targetRef: 'approval-ref',
			requiresConfirmation: true,
			executed: false,
		});
		expect(classifications).toBe(1);
		expect(scoreCalls).toBe(15);
		expect(await svc.getById(p, commandId)).toMatchObject({
			state: 'completed',
			ttfaMs: null,
			chunkCount: 16,
			audioDigest: inputDigest,
			commandDraft: draft,
		});
		const corrupt = (await svc.create(p, 'corrupt', command)).result.id;
		wrongInput = true;
		await expect(svc.command(p, corrupt)).rejects.toMatchObject({ code: 'VOICE_INPUT_DIGEST' });
		wrongInput = false;
		expect(classifications).toBe(1);
		await expect(svc.recoverExpired(p)).rejects.toMatchObject({ code: 'VOICE_WORKER_DENIED' });
		expect(await svc.recoverExpired(worker)).toMatchObject({ interrupted: 0 });
		const named = '"' + (prefix + 'nrj8n_audio_media_sessions_f29').replaceAll('"', '""') + '"';
		await expect(
			db.query(`UPDATE ${named} SET state='queued' WHERE tenant_id=$1 AND id=$2`, [tenantId, id]),
		).rejects.toThrow();
	});
});
