import { parseIndex, parseSearch } from './nrj8n-hybrid-search.api';

describe('Native F14 versioned client', () => {
	test('decodes only authorized identities, scores and consistent fallback metadata', () => {
		const hit = {
			documentId: 'doc',
			revision: 'r1',
			score: 0.02,
			lexicalRank: 1,
			vectorRank: null,
			contentRef: 'r24:opaque',
		};
		const response = {
			schemaVersion: 1,
			mode: 'lexical_only',
			degradedFallbackUsed: true,
			elapsedMs: 12,
			results: [hit],
		};
		expect(parseSearch(response)).toEqual({
			mode: 'lexical_only',
			degradedFallbackUsed: true,
			elapsedMs: 12,
			results: [hit],
		});
		expect(() =>
			parseSearch({ ...response, results: [{ ...hit, snippet: 'not authorized evidence' }] }),
		).toThrow();
		expect(() => parseSearch({ ...response, results: [{ ...hit, vectorRank: 1 }] })).toThrow();
		expect(() => parseSearch({ ...response, results: [hit, hit] })).toThrow();
		expect(() => parseSearch({ ...response, degradedFallbackUsed: false })).toThrow();
		expect(() =>
			parseSearch({ ...response, results: [{ ...hit, contentRef: '<script>' }] }),
		).toThrow();
	});
	test('requires actual receipt for indexed status and checks scope', () => {
		const fixture = {
			id: 'a'.repeat(64),
			indexName: 'approved',
			documentId: 'doc',
			revision: 'r1',
			status: 'indexed',
			version: 2,
			receiptId: 'receipt',
			degradedFallbackUsed: false,
		};
		expect(parseIndex(fixture, 'approved')).toMatchObject({
			status: 'indexed',
			receiptId: 'receipt',
		});
		expect(() => parseIndex({ ...fixture, receiptId: null })).toThrow();
		expect(() => parseIndex(fixture, 'other')).toThrow();
		expect(() =>
			parseIndex({ ...fixture, status: 'degraded_lexical', degradedFallbackUsed: false }),
		).toThrow();
	});
});
