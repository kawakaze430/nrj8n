#!/usr/bin/env node
import { createPublicKey } from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const {
	PROPOSED_TIER1_MATRIX,
	connectorDigest,
	validateConnectorContract,
	verifyConnectorObservation,
	summarizeConnector,
	aggregateNightly,
} = require('../packages/core/dist/prod-batch-10/features/r03-f49-connector-protocol.js');
const expected = PROPOSED_TIER1_MATRIX.map((row) => row.id);
const raw = process.env.NRJ8N_F49_NIGHTLY_CONFIG,
	token = process.env.NRJ8N_F49_CERTIFIER_TOKEN;
const fail = (message) => {
	console.error(message);
	process.exitCode = 1;
};
if (!raw || !token) {
	console.log(
		JSON.stringify({
			configured: false,
			nightlyTargetMet: false,
			missing: expected,
			reason: 'Live certifier configuration or service credential unavailable.',
		}),
	);
	fail(
		'Nightly upstream certification unavailable. Native-registration checks are not live API certification.',
	);
} else {
	const now = Date.now(),
		runId =
			'nightly-' +
			new Date(now).toISOString().slice(0, 10) +
			'-' +
			(process.env.GITHUB_RUN_ID ?? String(now));
	try {
		if (
			Buffer.byteLength(raw, 'utf8') > 256 * 1024 ||
			token.length > 8192 ||
			Array.from(token).some((c) => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)
		)
			throw Error('Invalid certifier deployment config.');
		const config = JSON.parse(raw);
		if (
			!config ||
			Object.keys(config).sort().join(',') !== 'contracts,endpoint,keys' ||
			!Array.isArray(config.contracts) ||
			config.contracts.length !== expected.length ||
			new Set(config.contracts.map((c) => c.connectorId)).size !== expected.length ||
			config.contracts.some((c) => !expected.includes(c.connectorId)) ||
			new Set(config.contracts.map((c) => c.tenantId)).size !== 1 ||
			new Set(config.contracts.map((c) => c.workspaceId)).size !== 1 ||
			!Array.isArray(config.keys) ||
			config.keys.length > 100
		)
			throw Error('Exact configured nightly cohort required.');
		const endpoint = new URL(config.endpoint);
		if (
			endpoint.protocol !== 'https:' ||
			endpoint.username ||
			endpoint.password ||
			endpoint.search ||
			endpoint.hash
		)
			throw Error('Certifier endpoint must be an operator-approved HTTPS URL.');
		for (const c of config.contracts) validateConnectorContract(c);
		const seen = new Set(),
			keys = new Map();
		for (const k of config.keys) {
			const identity = connectorDigest([k.keyScope, k.keyId]);
			if (
				seen.has(identity) ||
				typeof k.pem !== 'string' ||
				!k.pem.startsWith('-----BEGIN PUBLIC KEY-----') ||
				k.pem.length > 512 ||
				!Number.isSafeInteger(k.expiresAtMs) ||
				k.expiresAtMs <= now
			)
				throw Error('Invalid certifier key configuration.');
			const key = createPublicKey(k.pem);
			if (key.asymmetricKeyType !== 'ed25519' || key.type !== 'public')
				throw Error('Certifier key must be Ed25519 public.');
			seen.add(identity);
			keys.set(identity, { key, expiresAtMs: k.expiresAtMs });
		}
		const observed = [],
			redacted = [];
		async function probe(c) {
			const controller = new AbortController(),
				timer = setTimeout(() => controller.abort(), 15000);
			try {
				const response = await fetch(endpoint, {
					method: 'POST',
					redirect: 'error',
					signal: controller.signal,
					headers: {
						Authorization: 'Bearer ' + token,
						'Content-Type': 'application/json',
						Accept: 'application/json',
					},
					body: JSON.stringify({ runId, contract: c }),
				});
				if (
					!response.ok ||
					!response.body ||
					!response.headers.get('content-type')?.startsWith('application/json')
				)
					throw Error('Unavailable');
				const reader = response.body.getReader(),
					chunks = [];
				let length = 0;
				try {
					for (;;) {
						const item = await reader.read();
						if (item.done) break;
						length += item.value.byteLength;
						if (length > 131072) {
							await reader.cancel();
							throw Error('Response too large');
						}
						chunks.push(item.value);
					}
				} finally {
					reader.releaseLock();
				}
				const signed = JSON.parse(
					new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
				);
				if (
					Object.keys(signed).sort().join(',') !== 'body,signature' ||
					signed.body.runId !== runId
				)
					throw Error('Invalid cohort receipt');
				const signer = keys.get(connectorDigest([c.keyScope, signed.body.keyId]));
				if (!signer || signer.expiresAtMs <= Date.now()) throw Error('Signer unavailable');
				const verified = verifyConnectorObservation(
					signed.body,
					c,
					Date.now(),
					signed.signature,
					signer.key,
				);
				observed.push(verified);
				const summary = summarizeConnector(verified, Date.now());
				redacted.push({
					connectorId: c.connectorId,
					passed: summary.passed,
					failed: summary.failed,
					unavailable: summary.unavailable,
					total: summary.total,
					p95Ms: summary.p95Ms,
					health: summary.health,
				});
			} catch {
				redacted.push({ connectorId: c.connectorId, health: 'unavailable' });
			} finally {
				clearTimeout(timer);
			}
		}
		for (let i = 0; i < config.contracts.length; i += 3)
			await Promise.all(config.contracts.slice(i, i + 3).map(probe));
		const result = aggregateNightly(expected, observed, Date.now());
		console.log(
			JSON.stringify({
				configured: true,
				runId,
				...result,
				connectors: redacted.sort((a, b) => a.connectorId.localeCompare(b.connectorId)),
			}),
		);
		if (!result.nightlyTargetMet)
			fail('Live 30-connector nightly contract gate failed or evidence missing.');
	} catch {
		fail(
			'Live nightly certifier configuration or verification invalid. No credentials or provider content logged.',
		);
	}
}
