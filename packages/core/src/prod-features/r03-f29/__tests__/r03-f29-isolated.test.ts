import {
	voicePacketDuration,
	SileroEndpoint,
	voiceSseFrame,
	voiceWait,
	voiceDigest,
	type VoiceRate,
} from '../../../prod-batch-6/features/r03-f29-voice-protocol';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-6/features/r03-f29-voice-tts';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F29 (voice-tts) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000012900-CreateNrj8nR03F29Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_audio_media_sessions_f29');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-6/features/r03-f29-voice-tts.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F29 real packet boundaries and Silero score endpointing', () => {
	it('accepts bounded mono PCM16 and one-frame Opus and rejects malformed framing', () => {
		for (const rate of [16000, 24000, 48000] as VoiceRate[])
			for (const ms of [10, 20, 40, 60, 100, 120])
				expect(voicePacketDuration(Buffer.alloc(((rate * ms) / 1000) * 2), 'pcm16', rate)).toBe(ms);
		for (let toc = 0; toc < 32; toc++)
			expect(voicePacketDuration(Buffer.from([toc << 3, 1]), 'opus', 48000)).toBeGreaterThan(0);
		for (const malformed of [
			Buffer.alloc(0),
			Buffer.alloc(1),
			Buffer.alloc(48000),
			Buffer.from([0x81, 1]),
			Buffer.from([0x84, 1]),
			Buffer.alloc(1277),
		])
			expect(() => voicePacketDuration(malformed, 'opus', 48000)).toThrow();
		expect(() => voicePacketDuration(Buffer.alloc(3), 'pcm16', 16000)).toThrow();
		expect(() => voicePacketDuration(Buffer.from([0x80, 1]), 'opus', 24000)).toThrow();
	});
	it('uses external Silero probabilities with speech start, hysteresis, pre-roll and silence endpoint, never inventing speech', () => {
		const endpoint = new SileroEndpoint(0.5),
			frames = Array.from({ length: 16 }, (_, i) => Buffer.alloc(1024, i));
		for (let i = 0; i < 15; i++) {
			const event = endpoint.push(frames[i], i >= 2 && i <= 4 ? 0.95 : 0.05);
			expect(event.ended).toBe(i === 14);
		}
		const captured = endpoint.finish();
		expect(voiceDigest(captured)).toBe(voiceDigest(Buffer.concat(frames.slice(0, 15))));
		expect(() => endpoint.push(frames[15], 0)).toThrow();
		const silence = new SileroEndpoint(0.5);
		for (let i = 0; i < 20; i++) silence.push(Buffer.alloc(1024), 0);
		expect(() => silence.finish()).toThrow();
		expect(() => new SileroEndpoint(0.5).push(Buffer.alloc(1024), NaN)).toThrow();
		expect(() => new SileroEndpoint(0.5).push(Buffer.alloc(512), 0.8)).toThrow();
		expect(voiceSseFrame('audio', { value: '\n\nevent: injection' })).not.toContain(
			'\n\nevent: injection',
		);
	});
	it('aborts blocked audio waits', async () => {
		const controller = new AbortController();
		controller.abort();
		await expect(voiceWait(Promise.resolve(1), controller.signal)).rejects.toThrow();
	});
});
