#!/usr/bin/env node
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import {
	compileIcuBundle,
	parseIcuMessage,
	messageSignature,
	validIcuKey,
} from '../packages/core/dist/prod-batch-7/features/r03-f33-icu.js';
const [source, revision, out] = process.argv.slice(2);
if (!source || !out || !/^([a-f0-9]{40}|[a-f0-9]{64})$/.test(revision ?? ''))
	throw Error(
		'Usage: node scripts/nrj8n-icu-extract.mjs SOURCE BASE_REVISION OUTPUT_DIR',
	);
const bytes = readFileSync(source),
	native = JSON.parse(bytes.toString('utf8'));
if (!native || typeof native !== 'object' || Array.isArray(native))
	throw Error('Native locale source must be a flat map.');
const accepted = new Map(),
	unsupported = [];
for (const key of Object.keys(native).sort()) {
	const value = native[key];
	try {
		if (!validIcuKey(key) || typeof value !== 'string')
			throw Error('Non-string or unsafe flat catalog key');
		// Vue-i18n links and pipe plurals have different semantics from ICU.
		if (/@[:.]|\|/.test(value))
			throw Error('Native Vue link/pipe syntax; explicit migration required');
		messageSignature(parseIcuMessage(value));
		const group = key.split('.')[0],
			entries = accepted.get(group) ?? [];
		entries.push([key, value]);
		accepted.set(group, entries);
	} catch (e) {
		unsupported.push({ key, reason: e instanceof Error ? e.message : 'Unsupported native syntax' });
	}
}
mkdirSync(out, { recursive: true });
const chunks = [];
const hash = (b) => createHash('sha256').update(b).digest('hex');
for (const [group, entries] of [...accepted.entries()].sort(([a], [b]) =>
	a < b ? -1 : a > b ? 1 : 0,
)) {
	let number = 0;
	const emit = (pairs) => {
		const messages = Object.fromEntries(pairs),
			ref =
				group.slice(0, 80) +
				'-' +
				hash(group).slice(0, 8) +
				'-' +
				String(++number).padStart(3, '0');
		let artifact;
		try {
			artifact = compileIcuBundle(messages, {}, 'en', 'en', revision);
		} catch (e) {
			if (
				pairs.length <= 1 ||
				(!String(e).includes('exceeds 15 KiB') && !String(e).includes('too large'))
			)
				throw e;
			number--;
			const middle = Math.floor(pairs.length / 2);
			emit(pairs.slice(0, middle));
			emit(pairs.slice(middle));
			return;
		}
		const catalog = { baseLocale: 'en', baseRevision: revision, catalogRef: ref, messages };
		// Keys and message map are already sorted in canonical order.
		const catalogDigest = hash(JSON.stringify(catalog));
		writeFileSync(
			join(out, ref + '.json'),
			JSON.stringify({ ...catalog, catalogDigest }, null, 2) + '\n',
		);
		writeFileSync(join(out, ref + '.json.gz'), artifact.compressed);
		chunks.push({
			catalogRef: ref,
			keys: pairs.length,
			catalogDigest,
			artifactDigest: artifact.digest,
			gzippedBytes: artifact.gzippedBytes,
		});
	};
	for (let i = 0; i < entries.length; i += 128) emit(entries.slice(i, i + 128));
}
const supported = chunks.reduce((n, c) => n + c.keys, 0),
	total = Object.keys(native).length;
if (
	supported === 0 ||
	supported + unsupported.length !== total ||
	chunks.some((c) => c.gzippedBytes >= 15360)
)
	throw Error('Extraction coverage/budget mismatch.');
const index = {
	baseRevision: revision,
	sourceDigest: hash(bytes),
	total,
	supported,
	unsupported,
	chunks,
};
writeFileSync(join(out, 'catalog-index.json'), JSON.stringify(index, null, 2) + '\n');
console.log(
	JSON.stringify({
		total,
		supported,
		unsupported: unsupported.length,
		chunks: chunks.length,
		maxGzip: Math.max(...chunks.map((c) => c.gzippedBytes)),
	}),
);
