#!/usr/bin/env node
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { createReadStream, constants } from 'node:fs';
import { readdir, realpath, lstat, readFile, writeFile } from 'node:fs/promises';
import { resolve, join, dirname, relative, sep } from 'node:path';
import {
	safeBundlePath,
	hashSovereignFile,
	signSovereignManifest,
	verifySovereignBundle,
} from '../packages/core/src/prod-batch-7/features/r03-f31-bundle-protocol.ts';

const [mode, bundlePath, parameter, keyPath] = process.argv.slice(2);
if (
	!['stage', 'verify'].includes(mode) ||
	!bundlePath ||
	!parameter ||
	(mode === 'stage' && !keyPath)
) {
	console.error(
		'Usage: node --experimental-transform-types scripts/nrj8n-sovereign-bundle.mjs stage BUNDLE RELEASE_IDENTITY_JSON PRIVATE_KEY_PEM',
	);
	console.error(
		'   or: node --experimental-transform-types scripts/nrj8n-sovereign-bundle.mjs verify BUNDLE TRUSTED_PUBLIC_KEY_PEM',
	);
	process.exit(2);
}
const root = await realpath(resolve(bundlePath));
const rootStat = await lstat(root);
if (!rootStat.isDirectory()) throw Error('Bundle must be a directory.');
const within = (p) => p === root || p.startsWith(root + sep);
const reader = {
	async list() {
		const names = [];
		const walk = async (dir) => {
			for (const ent of await readdir(dir, { withFileTypes: true })) {
				const absolute = join(dir, ent.name),
					path = relative(root, absolute).split(sep).join('/');
				if (ent.isSymbolicLink()) throw Error('Symlinks are forbidden in offline packages.');
				if (ent.isDirectory()) {
					if (!safeBundlePath(path)) throw Error('Unsafe package directory.');
					await walk(absolute);
					continue;
				}
				if (!ent.isFile()) throw Error('Nonregular package file.');
				if (path === 'manifest.json' || path === 'signature.hex') continue;
				if (!safeBundlePath(path)) throw Error('Unsafe package path.');
				names.push(path);
			}
		};
		await walk(root);
		return names.sort();
	},
	async *open(path, signal) {
		if (!safeBundlePath(path)) throw Error('Unsafe artifact path.');
		const file = resolve(root, path);
		const parent = await realpath(dirname(file)),
			actual = await realpath(file),
			stat = await lstat(file);
		if (
			!within(parent) ||
			!within(actual) ||
			actual !== file ||
			!stat.isFile() ||
			stat.isSymbolicLink()
		)
			throw Error('Artifact must stay within regular bundle files.');
		const stream = createReadStream(file, {
			flags: constants.O_RDONLY | constants.O_NOFOLLOW,
			signal,
		});
		for await (const chunk of stream) yield Buffer.from(chunk);
	},
};
async function readSmall(path, max = 2 * 1024 * 1024) {
	const stat = await lstat(path);
	if (!stat.isFile() || stat.isSymbolicLink() || stat.size > max)
		throw Error('Invalid bounded control file.');
	return await readFile(path);
}
if (mode === 'stage') {
	const identity = JSON.parse(await readSmall(resolve(parameter), 1048576));
	const privatePath = await realpath(resolve(keyPath));
	if (within(privatePath)) throw Error('Signing key must remain outside package.');
	const privateKey = createPrivateKey(await readSmall(privatePath, 65536));
	const files = [];
	for (const path of await reader.list()) {
		const { size } = await lstat(resolve(root, path));
		const got = await hashSovereignFile(reader, path, size);
		if (got.bytes !== size) throw Error('Artifact changed during staging.');
		files.push({ path, bytes: got.bytes, sha256: got.sha256 });
	}
	const manifest = { ...identity, files },
		signature = signSovereignManifest(manifest, privateKey);
	const proof = await verifySovereignBundle(
		manifest,
		signature,
		createPublicKey(privateKey),
		reader,
	);
	await writeFile(join(root, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', {
		flag: 'wx',
		mode: 0o600,
	});
	await writeFile(join(root, 'signature.hex'), signature + '\n', { flag: 'wx', mode: 0o600 });
	console.log(JSON.stringify(proof, null, 2));
} else {
	const trustedPath = await realpath(resolve(parameter));
	if (within(trustedPath))
		throw Error('Trusted public key must be supplied independently of package.');
	const publicKey = createPublicKey(await readSmall(trustedPath, 65536)),
		manifest = JSON.parse(await readSmall(join(root, 'manifest.json'))),
		signature = (await readSmall(join(root, 'signature.hex'), 1024)).toString('utf8').trim();
	console.log(
		JSON.stringify(await verifySovereignBundle(manifest, signature, publicKey, reader), null, 2),
	);
}
