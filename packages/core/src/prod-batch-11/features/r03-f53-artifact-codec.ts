import { createHash } from 'node:crypto';
import { canonicalNrj8nJson, type Nrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';

export type GitOpsArtifactFormat = 'yaml' | 'typescript';
export class GitOpsArtifactError extends Error {}
const MAX_BYTES = 256 * 1024,
	MAX_ARTIFACT_BYTES = 1024 * 1024,
	MAX_DEPTH = 32,
	MAX_ENTRIES = 50000;
const forbidden = new Set(['__proto__', 'prototype', 'constructor']);
const object = (v: unknown): v is Record<string, unknown> =>
	!!v &&
	typeof v === 'object' &&
	!Array.isArray(v) &&
	(Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
function validateJson(raw: unknown) {
	let entries = 0;
	const visit = (v: unknown, depth: number): Nrj8nJson => {
		if (++entries > MAX_ENTRIES || depth > MAX_DEPTH)
			throw new GitOpsArtifactError('Workflow exceeds structural bounds.');
		if (v === null || typeof v === 'boolean' || typeof v === 'string') return v;
		if (typeof v === 'number' && Number.isFinite(v) && !Object.is(v, -0)) return v;
		if (Array.isArray(v)) {
			const result: Nrj8nJson[] = [];
			for (let i = 0; i < v.length; i++) {
				if (!Object.hasOwn(v, i)) throw new GitOpsArtifactError('Sparse workflow array.');
				result.push(visit(v[i], depth + 1));
			}
			return result;
		}
		if (object(v)) {
			const result: Record<string, Nrj8nJson> = Object.create(null) as Record<string, Nrj8nJson>;
			for (const k of Object.keys(v).sort()) {
				if (forbidden.has(k) || k.includes('\0') || k.length > 512)
					throw new GitOpsArtifactError('Unsafe workflow object key.');
				const descriptor = Object.getOwnPropertyDescriptor(v, k);
				if (!descriptor || !('value' in descriptor))
					throw new GitOpsArtifactError('Workflow accessor prohibited.');
				result[k] = visit(descriptor.value, depth + 1);
			}
			return result;
		}
		throw new GitOpsArtifactError('Workflow must contain finite JSON only.');
	};
	const value = visit(raw, 0),
		canonical = canonicalNrj8nJson(value);
	if (Buffer.byteLength(canonical, 'utf8') > MAX_BYTES)
		throw new GitOpsArtifactError('Workflow exceeds 256 KiB.');
	return { value, canonical };
}
export type GitOpsWorkflowDefinition = Record<string, Nrj8nJson> & {
	nodes: Nrj8nJson[];
	connections: Record<string, Nrj8nJson>;
};
function validateNativeNodes(nodes: unknown[]) {
	const ids = new Set<string>(),
		names = new Set<string>();
	for (const node of nodes) {
		if (
			!object(node) ||
			typeof node.id !== 'string' ||
			!node.id ||
			node.id.length > 160 ||
			ids.has(node.id) ||
			typeof node.name !== 'string' ||
			!node.name ||
			node.name.length > 256 ||
			names.has(node.name) ||
			typeof node.type !== 'string' ||
			!node.type ||
			node.type.length > 256
		)
			throw new GitOpsArtifactError('Invalid or duplicate native node identity.');
		ids.add(node.id);
		names.add(node.name);
	}
	return names;
}
function validateNativeConnections(
	connections: Record<string, unknown>,
	names: ReadonlySet<string>,
) {
	for (const [source, ports] of Object.entries(connections)) {
		if (!names.has(source) || !object(ports))
			throw new GitOpsArtifactError('Unknown workflow connection source.');
		for (const channels of Object.values(ports)) {
			if (!Array.isArray(channels))
				throw new GitOpsArtifactError('Malformed workflow connection channels.');
			for (const links of channels) {
				if (links === null) continue;
				if (!Array.isArray(links))
					throw new GitOpsArtifactError('Malformed workflow connection links.');
				for (const link of links) {
					if (
						!object(link) ||
						typeof link.node !== 'string' ||
						!names.has(link.node) ||
						typeof link.type !== 'string' ||
						!link.type ||
						typeof link.index !== 'number' ||
						!Number.isSafeInteger(link.index) ||
						link.index < 0 ||
						link.index > 1000
					)
						throw new GitOpsArtifactError('Invalid native connection target or port.');
				}
			}
		}
	}
}
export function validateGitOpsWorkflow(raw: unknown) {
	const { value, canonical } = validateJson(raw);
	if (
		!object(value) ||
		!Array.isArray(value.nodes) ||
		value.nodes.length < 1 ||
		value.nodes.length > 500 ||
		!object(value.connections)
	)
		throw new GitOpsArtifactError('Workflow nodes and connection object required.');
	const names = validateNativeNodes(value.nodes);
	validateNativeConnections(value.connections, names);
	// Cyclic native workflow graphs are valid (loop nodes). Preserve full graph,
	// array order, metadata, credentials references, settings and parameters.
	return {
		definition: value as GitOpsWorkflowDefinition,
		canonical,
		contentDigest: createHash('sha256').update(canonical, 'utf8').digest('hex'),
	};
}
function compound(v: Nrj8nJson) {
	return v !== null && typeof v === 'object' && Object.keys(v).length > 0;
}
function yamlScalar(value: unknown) {
	return JSON.stringify(value).replace(
		/[\u0085\u2028\u2029]/g,
		(ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'),
	);
}
function yamlLines(value: Nrj8nJson, depth = 0): string[] {
	const pad = ' '.repeat(depth * 2);
	if (!compound(value)) return [pad + yamlScalar(value)];
	const lines: string[] = [];
	if (Array.isArray(value)) {
		for (const child of value) {
			if (compound(child)) lines.push(pad + '-', ...yamlLines(child, depth + 1));
			else lines.push(pad + '- ' + yamlScalar(child));
		}
	} else {
		for (const key of Object.keys(value as Record<string, Nrj8nJson>).sort()) {
			const child = (value as Record<string, Nrj8nJson>)[key],
				prefix = pad + yamlScalar(key) + ':';
			if (compound(child)) lines.push(prefix, ...yamlLines(child, depth + 1));
			else lines.push(prefix + ' ' + yamlScalar(child));
		}
	}
	return lines;
}
function scalar(text: string): Nrj8nJson {
	let result: unknown;
	try {
		result = JSON.parse(text) as unknown;
	} catch {
		throw new GitOpsArtifactError('Unsupported noncanonical YAML scalar.');
	}
	if (result !== null && typeof result === 'object' && Object.keys(result).length !== 0)
		throw new GitOpsArtifactError('Noncanonical YAML collection.');
	if (yamlScalar(result) !== text)
		throw new GitOpsArtifactError('Noncanonical YAML scalar encoding.');
	return result as Nrj8nJson;
}
function parseCanonicalYaml(text: string): unknown {
	if (!text.endsWith('\n') || text.includes('\r') || text.includes('\t'))
		throw new GitOpsArtifactError('Canonical YAML line format required.');
	const lines = text.slice(0, -1).split('\n');
	let cursor = 0;
	const read = (depth: number): Nrj8nJson => {
		if (depth > MAX_DEPTH || cursor >= lines.length)
			throw new GitOpsArtifactError('Truncated YAML collection.');
		const pad = ' '.repeat(depth * 2),
			first = lines[cursor];
		if (!first.startsWith(pad) || first.startsWith(pad + ' '))
			throw new GitOpsArtifactError('Invalid YAML indentation.');
		const array = first.slice(pad.length).startsWith('-'),
			out: Nrj8nJson[] | Record<string, Nrj8nJson> = array
				? []
				: (Object.create(null) as Record<string, Nrj8nJson>);
		while (cursor < lines.length) {
			const line = lines[cursor];
			if (!line.startsWith(pad) || line.startsWith(pad + ' ')) break;
			const part = line.slice(pad.length);
			cursor++;
			if (array) {
				if (part === '-') (out as Nrj8nJson[]).push(read(depth + 1));
				else if (part.startsWith('- ')) (out as Nrj8nJson[]).push(scalar(part.slice(2)));
				else throw new GitOpsArtifactError('Mixed YAML collection types.');
			} else {
				const match = /^("(?:[^"\\]|\\.)*"):(?: (.+))?$/.exec(part);
				if (!match) throw new GitOpsArtifactError('Expected canonical quoted YAML mapping key.');
				const key: unknown = JSON.parse(match[1]);
				if (typeof key !== 'string' || forbidden.has(key) || Object.hasOwn(out, key))
					throw new GitOpsArtifactError('Unsafe or duplicate YAML mapping key.');
				(out as Record<string, Nrj8nJson>)[key] =
					match[2] === undefined ? read(depth + 1) : scalar(match[2]);
			}
		}
		if (!Object.keys(out).length)
			throw new GitOpsArtifactError('Empty YAML collection must use canonical scalar.');
		return out;
	};
	const value = read(0);
	if (cursor !== lines.length) throw new GitOpsArtifactError('Unexpected YAML trailing data.');
	return value;
}
export function serializeGitOpsArtifact(raw: unknown, format: GitOpsArtifactFormat) {
	const { definition, canonical, contentDigest } = validateGitOpsWorkflow(raw);
	const artifact =
		format === 'yaml'
			? yamlLines(definition).join('\n') + '\n'
			: format === 'typescript'
				? 'export default ' + JSON.stringify(JSON.parse(canonical), null, 2) + ' as const;\n'
				: null;
	if (artifact === null || Buffer.byteLength(artifact, 'utf8') > MAX_ARTIFACT_BYTES)
		throw new GitOpsArtifactError('Unsupported or oversized workflow artifact.');
	return {
		artifact,
		contentDigest,
		artifactDigest: createHash('sha256').update(artifact, 'utf8').digest('hex'),
		format,
	};
}
export function parseGitOpsArtifact(artifact: string, format: GitOpsArtifactFormat) {
	if (typeof artifact !== 'string' || Buffer.byteLength(artifact, 'utf8') > MAX_ARTIFACT_BYTES)
		throw new GitOpsArtifactError('Workflow artifact exceeds bound.');
	let raw: unknown;
	try {
		if (format === 'yaml') raw = parseCanonicalYaml(artifact);
		else if (
			format === 'typescript' &&
			artifact.startsWith('export default ') &&
			artifact.endsWith(' as const;\n')
		)
			raw = JSON.parse(artifact.slice('export default '.length, -' as const;\n'.length)) as unknown;
		else
			throw new GitOpsArtifactError(
				'Only declarative canonical YAML or TypeScript data literals are supported.',
			);
	} catch (error) {
		if (error instanceof GitOpsArtifactError) throw error;
		throw new GitOpsArtifactError('Malformed declarative workflow artifact.');
	}
	const value = validateGitOpsWorkflow(raw),
		expected = serializeGitOpsArtifact(value.definition, format);
	if (expected.artifact !== artifact)
		throw new GitOpsArtifactError('Artifact is not in canonical lossless form.');
	return { ...value, artifactDigest: expected.artifactDigest };
}
export function computeGitOpsDiff(beforeRaw: unknown, afterRaw: unknown) {
	const before = validateGitOpsWorkflow(beforeRaw),
		after = validateGitOpsWorkflow(afterRaw);
	const a = new Map(
			before.definition.nodes.map((node) => [
				(node as Record<string, Nrj8nJson>).id as string,
				node,
			]),
		),
		b = new Map(
			after.definition.nodes.map((node) => [
				(node as Record<string, Nrj8nJson>).id as string,
				node,
			]),
		);
	const added = [...b.keys()].filter((id) => !a.has(id)).sort(),
		removed = [...a.keys()].filter((id) => !b.has(id)).sort(),
		modified = [...b.keys()]
			.filter((id) => a.has(id) && canonicalNrj8nJson(a.get(id)) !== canonicalNrj8nJson(b.get(id)))
			.sort();
	const connections = (v: GitOpsWorkflowDefinition) => {
		const nodes = new Map(
			v.nodes.map((node) => [
				(node as Record<string, Nrj8nJson>).name as string,
				(node as Record<string, Nrj8nJson>).id as string,
			]),
		);
		const links: string[] = [];
		for (const [source, outputs] of Object.entries(v.connections)) {
			for (const [type, ports] of Object.entries(outputs as Record<string, Nrj8nJson>)) {
				for (const [port, items] of (ports as Nrj8nJson[]).entries()) {
					if (items === null) continue;
					for (const [index, item] of (items as Nrj8nJson[]).entries()) {
						const target = item as Record<string, Nrj8nJson>;
						links.push(
							canonicalNrj8nJson([
								nodes.get(source),
								type,
								port,
								index,
								nodes.get(target.node as string),
								target,
							]),
						);
					}
				}
			}
		}
		return new Set(links);
	};
	const beforeEdges = connections(before.definition),
		afterEdges = connections(after.definition),
		addedEdges = [...afterEdges].filter((v) => !beforeEdges.has(v)).length,
		removedEdges = [...beforeEdges].filter((v) => !afterEdges.has(v)).length;
	const topFields = [
		...new Set([...Object.keys(before.definition), ...Object.keys(after.definition)]),
	]
		.filter((k) => k !== 'nodes' && k !== 'connections')
		.filter(
			(k) =>
				!Object.hasOwn(before.definition, k) ||
				!Object.hasOwn(after.definition, k) ||
				canonicalNrj8nJson(before.definition[k]) !== canonicalNrj8nJson(after.definition[k]),
		)
		.sort();
	return {
		baseContentDigest: before.contentDigest,
		targetContentDigest: after.contentDigest,
		addedNodeIds: added,
		removedNodeIds: removed,
		modifiedNodeIds: modified,
		addedEdges,
		removedEdges,
		metadataFieldsChanged: topFields,
		orderedNodesChanged:
			canonicalNrj8nJson(
				before.definition.nodes.map((n) => (n as Record<string, Nrj8nJson>).id),
			) !==
			canonicalNrj8nJson(after.definition.nodes.map((n) => (n as Record<string, Nrj8nJson>).id)),
	};
}
