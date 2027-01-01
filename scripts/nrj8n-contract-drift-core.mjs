import { posix } from 'node:path';
import { createHash } from 'node:crypto';

const methods = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace']);
const annotations = new Set([
	'description',
	'summary',
	'example',
	'examples',
	'title',
	'externalDocs',
]);
const nameMaps = new Set([
	'properties',
	'patternProperties',
	'schemas',
	'definitions',
	'$defs',
	'responses',
	'headers',
	'content',
	'securitySchemes',
	'callbacks',
]);
const root = 'packages/cli/src/public-api/';
const plain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const canonical = (v) =>
	v === null || typeof v !== 'object'
		? JSON.stringify(v)
		: Array.isArray(v)
			? '[' + v.map(canonical).join(',') + ']'
			: '{' +
				Object.keys(v)
					.sort()
					.map((k) => JSON.stringify(k) + ':' + canonical(v[k]))
					.join(',') +
				'}';
function pointer(doc, fragment) {
	if (!fragment) return doc;
	const raw = decodeURIComponent(fragment);
	if (!raw.startsWith('/')) throw Error('Unsupported OpenAPI reference fragment.');
	let value = doc;
	for (const token of raw.slice(1).split('/')) {
		const key = token.replaceAll('~1', '/').replaceAll('~0', '~');
		if (!value || typeof value !== 'object' || !Object.hasOwn(value, key))
			throw Error('Missing OpenAPI reference target.');
		value = value[key];
	}
	return value;
}
export function fingerprintPublicContract(load, rootPath, routePath) {
	const files = new Map();
	function doc(path) {
		if (!path.startsWith(root) || !/\.(ya?ml|json)$/.test(path))
			throw Error('OpenAPI reference outside approved version tree.');
		if (!files.has(path)) {
			if (files.size >= 2000) throw Error('Too many OpenAPI source files.');
			files.set(path, load(path));
		}
		return files.get(path);
	}
	function expand(v, path, stack = new Set(), names = false, budget = { n: 0 }, depth = 0) {
		if (++budget.n > 200000 || depth > 100)
			throw Error('OpenAPI reference expansion exceeds bound.');
		if (v === null || typeof v !== 'object') return v;
		if (Array.isArray(v)) return v.map((x) => expand(x, path, stack, false, budget, depth + 1));
		const out = Object.create(null);
		for (const key of Object.keys(v).sort()) {
			if (!names && annotations.has(key)) continue;
			if (key === '$ref' && !names) {
				const value = v[key];
				if (
					typeof value !== 'string' ||
					/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value) ||
					value.startsWith('/') ||
					value.includes('\\')
				)
					throw Error('Remote or invalid OpenAPI reference denied.');
				const [file, fragment = ''] = value.split('#');
				const target = file ? posix.normalize(posix.join(posix.dirname(path), file)) : path;
				const identity = target + '#' + fragment;
				if (stack.has(identity)) {
					out.$cycle = identity;
					continue;
				}
				const next = new Set(stack);
				next.add(identity);
				// Cache only non-cyclic top-level expansions so a recursive branch
				// cannot accidentally reuse a context-dependent cycle marker.
				const raw = pointer(doc(target), fragment);
				out.$ref = identity;
				out.$resolved = expand(raw, target, next, false, budget, depth + 1);
			} else {
				const child = v[key];
				if (['required', 'enum'].includes(key) && Array.isArray(child) && !names)
					out[key] = [...child]
						.sort((a, b) => canonical(a).localeCompare(canonical(b)))
						.map((x) => expand(x, path, stack, false, budget, depth + 1));
				else out[key] = expand(child, path, stack, !names && nameMaps.has(key), budget, depth + 1);
			}
		}
		return out;
	}
	const global = doc(rootPath),
		routes = doc(routePath);
	if (!plain(global) || !plain(routes)) throw Error('Invalid OpenAPI roots.');
	const operations = new Map();
	for (const [file, spec] of [
		[rootPath, global],
		[routePath, routes],
	]) {
		if (!plain(spec.paths ?? {})) throw Error('Invalid OpenAPI paths.');
		for (const [route, entry] of Object.entries(spec.paths ?? {})) {
			if (!plain(entry) || Object.hasOwn(entry, '$ref'))
				throw Error('Unsupported path-level reference; expand route contract explicitly.');
			for (const [method, op] of Object.entries(entry))
				if (methods.has(method)) {
					const id = method.toUpperCase() + ' ' + route;
					if (operations.has(id)) throw Error('Duplicate OpenAPI route ' + id);
					const value = {
						operation: expand(op, file),
						parameters: expand(entry.parameters ?? [], file),
						pathRef: entry.$ref ?? null,
					};
					operations.set(id, createHash('sha256').update(canonical(value)).digest('hex'));
				}
		}
	}
	if (!operations.size) throw Error('No public operations resolved.');
	const security = expand(
		{
			security: global.security ?? [],
			securitySchemes: global.components?.securitySchemes ?? {},
			servers: global.servers ?? [],
		},
		rootPath,
	);
	return {
		operations,
		security: createHash('sha256').update(canonical(security)).digest('hex'),
		files: files.size,
	};
}
export function comparePublicContracts(before, after) {
	const removed = [],
		changed = [],
		added = [];
	for (const [route, digest] of before.operations) {
		if (!after.operations.has(route)) removed.push(route);
		else if (after.operations.get(route) !== digest) changed.push(route);
	}
	for (const route of after.operations.keys()) if (!before.operations.has(route)) added.push(route);
	const globalSecurityChanged = before.security !== after.security;
	return {
		removed: removed.sort(),
		changed: changed.sort(),
		added: added.sort(),
		globalSecurityChanged,
		passed: removed.length === 0 && changed.length === 0 && !globalSecurityChanged,
	};
}
