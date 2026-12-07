import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseAllDocuments } from 'yaml';

const root = fileURLToPath(new URL('../', import.meta.url));
const errors = [];
const tarballs = new Map([
	['@n8n/sandbox-client', 'n8n-sandbox-client-1.5.0.tgz'],
	['eslint-plugin-n8n-nodes-base', 'eslint-plugin-n8n-nodes-base-2.0.0.tgz'],
	['@n8n_io/ai-assistant-sdk', 'n8n_io-ai-assistant-sdk-1.27.0.tgz'],
	['@n8n_io/license-sdk', 'n8n_io-license-sdk-4.4.0.tgz'],
	['wa-sqlite', 'wa-rjsqlite-40a49b3d.tgz'],
]);

// These five Playwright packages contain hand-written nodes at their published paths.
const fixturePackages = 'packages/quality/testing/playwright/fixtures/community-packages/packages';
const fixtureDistFiles = new Set(
	[
		'n8n-nodes-compat-legacy-1.0.0',
		'n8n-nodes-compat-legacy-2.0.0',
		'n8n-nodes-compat-malformed-1.0.0',
		'n8n-nodes-compat-v1-1.0.0',
		'n8n-nodes-compat-v3-1.0.0',
	].map((name) => `${fixturePackages}/${name}/dist/CompatProbe.node.js`),
);
const gitEntries = execFileSync('git', ['ls-files', '--stage', '-z'], {
	cwd: root,
	encoding: 'utf8',
	maxBuffer: 32 * 1024 * 1024,
}).split('\0');

for (const entry of gitEntries.filter(Boolean)) {
	const separator = entry.indexOf('\t');
	const path = entry.slice(separator + 1);
	if (entry.startsWith('160000 ')) errors.push(`Gitlink: ${path}`);
	if (/(?:^|\/)(?:node_modules|dist|\.turbo|\.venv)\//.test(path) && !fixtureDistFiles.has(path)) {
		errors.push(`Tracked build output: ${path}`);
	}
	if (/(?:^|\/)\.gitmodules$/.test(path)) errors.push(`Tracked .gitmodules: ${path}`);
}

function checkGitMetadata(directory) {
	for (const entry of readdirSync(directory, { withFileTypes: true })) {
		const path = join(directory, entry.name);
		if (entry.name === '.git') {
			if (directory !== root) errors.push(`Nested Git metadata: ${relative(root, path)}`);
		} else if (entry.name === '.gitmodules') {
			const checkoutPath = relative(root, path);
			if (!checkoutPath.split(sep).includes('node_modules')) {
				errors.push(`Found .gitmodules: ${checkoutPath}`);
			}
		} else if (entry.isDirectory()) {
			checkGitMetadata(path);
		}
	}
}

checkGitMetadata(root);

const manifest = readFileSync(join(root, 'vendor/MANIFEST.md'), 'utf8');
const lockText = readFileSync(join(root, 'pnpm-lock.yaml'), 'utf8');
const lockDocuments = parseAllDocuments(lockText);
const parseErrors = lockDocuments.flatMap((document) => document.errors);
if (parseErrors.length > 0) throw new AggregateError(parseErrors, 'Invalid pnpm lockfile');
const locks = lockDocuments.map((document) => document.toJS());
const packages = locks.flatMap((lock) => Object.entries(lock.packages ?? {}));
const snapshots = locks.flatMap((lock) => Object.entries(lock.snapshots ?? {}));
const dependencyOwners = [
	...locks.flatMap((lock) => Object.values(lock.importers ?? {})),
	...snapshots.map(([, snapshot]) => snapshot),
];
const manifestRows = manifest.split('\n');
if (/codeload\.github\.com|github:/i.test(lockText)) {
	errors.push('Lockfile contains a GitHub tarball URL or a github: specifier');
}

for (const [name, filename] of tarballs) {
	const archivePath = `vendor/tarballs/${filename}`;
	const archive = join(root, archivePath);
	const locator = `file:${archivePath}`;
	const lockKey = `${name}@${locator}`;
	const rows = manifestRows.filter((line) =>
		line.startsWith(`| [\`${filename}\`](tarballs/${filename})`),
	);
	const expectedHash = rows.length === 1 && rows[0].match(/\|\s*`([a-f0-9]{64})`\s*\|\s*$/)?.[1];

	if (!expectedHash) errors.push(`Expected one SHA-256 row for ${archivePath} in the manifest`);
	if (!existsSync(archive) || !lstatSync(archive).isFile()) {
		errors.push(`Missing tarball: ${archivePath}`);
	} else {
		const bytes = readFileSync(archive);
		const sha256 = createHash('sha256').update(bytes).digest('hex');
		const integrity = `sha512-${createHash('sha512').update(bytes).digest('base64')}`;
		if (sha256 !== expectedHash) errors.push(`Manifest hash mismatch: ${archivePath}`);
		if (packages.find(([key]) => key === lockKey)?.[1].resolution?.integrity !== integrity) {
			errors.push(`Lockfile integrity mismatch: ${archivePath}`);
		}
	}

	const matchingPackages = packages.filter(([key]) => key.startsWith(`${name}@`));
	if (
		matchingPackages.length !== 1 ||
		matchingPackages[0][0] !== lockKey ||
		matchingPackages[0][1].resolution?.tarball !== locator
	) {
		errors.push(`Expected only ${lockKey} in lockfile packages`);
	}

	const isLocal = (version) => version === locator || version?.startsWith(`${locator}(`);
	const packageSnapshots = snapshots.filter(([key]) => key.startsWith(`${name}@`));
	if (
		packageSnapshots.length === 0 ||
		packageSnapshots.some(([key]) => !isLocal(key.slice(name.length + 1)))
	) {
		errors.push(`Expected all snapshots for ${name} to use ${locator}`);
	}

	const dependencies = dependencyOwners.flatMap((entry) =>
		['dependencies', 'devDependencies', 'optionalDependencies']
			.map((section) => entry[section]?.[name])
			.filter(Boolean),
	);
	if (
		dependencies.length === 0 ||
		dependencies.some((dependency) => {
			const version = typeof dependency === 'string' ? dependency : dependency.version;
			return !isLocal(version);
		})
	) {
		errors.push(`Expected all lockfile references to ${name} to use ${locator}`);
	}
}

if (errors.length > 0) {
	for (const error of errors) console.error(error);
	process.exitCode = 1;
} else {
	console.log('Standalone verification passed. Git tree and all five tarballs match the policy.');
}
