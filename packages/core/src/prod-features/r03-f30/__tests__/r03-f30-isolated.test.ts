import {
	normalizeOcrWords,
	parseTesseractTsv,
	meanOcrConfidence,
	selectConfidenceRoutedEngine,
	formatMarkdownTable,
	routeVerifiedOcrPage,
	type CpuOcrPage,
} from '../../../prod-batch-6/features/r03-f30-ocr-protocol';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-6/features/r03-f30-neural-ocr';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F30 (neural-ocr) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000013000-CreateNrj8nR03F30Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_ocr_extraction_jobs_f30');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-6/features/r03-f30-neural-ocr.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F30 exact OCR geometry, confidence routing and safe table text', () => {
	it('normalizes actual pixel geometry and rejects malformed TSV or boxes', () => {
		const header =
			'level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext';
		const words = parseTesseractTsv(
			header + '\n5\t1\t1\t1\t1\t1\t10\t20\t30\t40\t92.5\tHELLO\n',
			100,
			200,
			2,
		);
		expect(words).toEqual([
			{ page: 2, text: 'HELLO', x: 0.1, y: 0.1, w: 0.3, h: 0.2, confidence: 0.925 },
		]);
		expect(meanOcrConfidence(words)).toBe(0.925);
		expect(() => parseTesseractTsv('wrong', 100, 200, 1)).toThrow();
		expect(() =>
			normalizeOcrWords(1, 100, 100, [
				{ text: 'bad', left: 90, top: 0, width: 20, height: 10, confidence: 1 },
			]),
		).toThrow();
		expect(() =>
			normalizeOcrWords(1, 100, 100, [
				{ text: 'bad', left: 0, top: 0, width: 1, height: 1, confidence: 2 },
			]),
		).toThrow();
	});
	it('routes observed confidence and never invents absent enhanced evidence', () => {
		expect(selectConfidenceRoutedEngine(0.94, false)).toBe('tesseract-cpu');
		expect(selectConfidenceRoutedEngine(0.94, true)).toBe('surya-layout');
		expect(selectConfidenceRoutedEngine(0.76, false)).toBe('paddle-ocr');
		expect(selectConfidenceRoutedEngine(0.2, false)).toBe('minicpm-v');
		const cpu: CpuOcrPage = {
			engine: 'tesseract-cpu',
			page: 1,
			width: 100,
			height: 100,
			rasterDigest: 'a'.repeat(64),
			words: [{ page: 1, text: 'actual', x: 0, y: 0, w: 0.1, h: 0.1, confidence: 0.4 }],
			observedMs: 250,
		};
		expect(routeVerifiedOcrPage(cpu, false, 'binding', null)).toMatchObject({
			selectedEngine: 'minicpm-v',
			executedEngine: 'tesseract-cpu',
			degraded: true,
			reviewStatus: 'quarantined',
			words: cpu.words,
		});
		expect(() =>
			routeVerifiedOcrPage(cpu, false, 'binding', {
				engine: 'minicpm-v',
				binding: 'wrong',
				page: 1,
				width: 100,
				height: 100,
				rasterDigest: cpu.rasterDigest,
				words: [],
				tableRows: [],
			}),
		).toThrow();
		expect(
			formatMarkdownTable([
				['a', 'b'],
				['x|y', '<script>'],
			]),
		).toContain('x\\|y');
		expect(formatMarkdownTable([['<script>', '[x](y)']])).not.toContain('<script>');
		expect(() => formatMarkdownTable([['a', 'b'], ['x']])).toThrow();
	});
});
