import { createHash } from 'node:crypto';

export interface RunbookNode {
	id: string;
	label: string;
	type: string;
	disabled: boolean;
}
export interface RunbookEdge {
	from: string;
	to: string;
	channel: string;
	output: number;
	input: number;
}
export interface RunbookGraph {
	nodes: RunbookNode[];
	edges: RunbookEdge[];
}
export interface RunbookPolicy {
	credentialScopes: string[];
	slaTargetMs: number;
	escalationRef: string;
	policyDigest: string;
}
export interface RunbookRevision {
	workflowId: string;
	revisionRef: string;
	sequence: number;
	gitCommitSha: string | null;
	workflowContentDigest: string;
	title: string;
	graph: RunbookGraph;
	policy: RunbookPolicy;
}
const id = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,128}$/.test(v);
const nodeType = (v: unknown): v is string =>
	typeof v === 'string' && /^[@A-Za-z0-9_.:/-]{1,128}$/.test(v);
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const int = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const rec = (v: unknown): Record<string, unknown> | null =>
	v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const hash = (v: unknown) => createHash('sha256').update(JSON.stringify(v)).digest('hex');
/** Conservative text-only labels; no Mermaid syntax, Markdown links, HTML,
 * bidi controls or raw untrusted credential values. The snapshot provider
 * must already apply workflow-authorized DLP to all display labels. */
function display(value: unknown, max = 160) {
	if (typeof value !== 'string' || value.length > 400)
		throw new Error('Invalid authorized display label.');
	const text = value
		.normalize('NFC')
		.replace(/[^\p{L}\p{N} ._/-]+/gu, ' ')
		.replace(/\s+/g, ' ')
		.trim()
		.slice(0, max);
	return text || 'Unnamed';
}
function uniqueBy<T>(values: readonly T[], key: (x: T) => string) {
	return new Set(values.map(key)).size === values.length;
}
function extractNodes(rawNodes: readonly unknown[], safeLabels: Record<string, string>) {
	const names = new Map<string, string>(),
		nodes: RunbookNode[] = [];
	for (const value of rawNodes) {
		const node = rec(value);
		if (
			!node ||
			!id(node.id) ||
			!nodeType(node.type) ||
			typeof node.name !== 'string' ||
			node.name.length < 1 ||
			node.name.length > 256 ||
			names.has(node.name) ||
			!Object.hasOwn(safeLabels, node.id)
		)
			throw new Error('Invalid or unlabelled workflow node.');
		names.set(node.name, node.id);
		nodes.push({
			id: node.id,
			label: display(safeLabels[node.id], 128),
			type: node.type,
			disabled: node.disabled === true,
		});
	}
	if (!uniqueBy(nodes, (n) => n.id) || Object.keys(safeLabels).length !== nodes.length)
		throw new Error('Duplicate node identity or incomplete approved display labels.');
	return { names, nodes };
}
function extractEdges(connections: Record<string, unknown>, names: ReadonlyMap<string, string>) {
	const edges: RunbookEdge[] = [];
	for (const [source, channels] of Object.entries(connections)) {
		const from = names.get(source),
			types = rec(channels);
		if (!from || !types) throw new Error('Unknown source node or invalid connection channels.');
		for (const [channel, outputs] of Object.entries(types)) {
			if (!id(channel) || !Array.isArray(outputs) || outputs.length > 100)
				throw new Error('Invalid workflow connection channel.');
			for (let output = 0; output < outputs.length; output++) {
				const targets = outputs[output];
				if (targets === null || targets === undefined) continue;
				if (!Array.isArray(targets) || targets.length > 200)
					throw new Error('Invalid workflow connection output.');
				for (const value of targets) {
					const target = rec(value);
					if (
						!target ||
						typeof target.node !== 'string' ||
						!id(target.type) ||
						target.type !== channel ||
						!int(target.index, 0, 99)
					)
						throw new Error('Invalid workflow connection target.');
					const to = names.get(target.node);
					if (!to) throw new Error('Connection target does not exist.');
					edges.push({ from, to, channel, output, input: target.index });
					if (edges.length > 2000) throw new Error('Workflow edge limit exceeded.');
				}
			}
		}
	}
	return edges;
}

/** Walk the real workflow AST: node names are only used for resolving
 * connection keys; names, parameters, credentials and static data never
 * leave the extractor. The display label map is trusted DLP output. */
export function extractRunbookGraph(
	raw: unknown,
	safeLabels: Record<string, string>,
): RunbookGraph {
	const workflow = rec(raw);
	if (
		!workflow ||
		!Array.isArray(workflow.nodes) ||
		workflow.nodes.length < 1 ||
		workflow.nodes.length > 200 ||
		!rec(workflow.connections) ||
		!rec(safeLabels)
	)
		throw new Error('Invalid workflow snapshot graph.');
	const { names, nodes } = extractNodes(workflow.nodes, safeLabels);
	const edges = extractEdges(rec(workflow.connections) ?? {}, names);
	const key = (e: RunbookEdge) => JSON.stringify([e.from, e.to, e.channel, e.output, e.input]);
	if (!uniqueBy(edges, key)) throw new Error('Duplicate workflow edge.');
	return {
		nodes: nodes.sort((a, b) => cmp(a.id, b.id)),
		edges: edges.sort((a, b) => cmp(key(a), key(b))),
	};
}
function graphOrder(graph: RunbookGraph) {
	const child = new Map(graph.nodes.map((n) => [n.id, [] as string[]])),
		indegree = new Map(graph.nodes.map((n) => [n.id, 0]));
	for (const e of graph.edges) {
		const targets = child.get(e.from);
		if (!targets || !indegree.has(e.to)) throw new Error('Invalid runbook edge.');
		targets.push(e.to);
		indegree.set(e.to, (indegree.get(e.to) ?? 0) + 1);
	}
	const roots = [...indegree]
			.filter(([, v]) => v === 0)
			.map(([k]) => k)
			.sort(cmp),
		queue = [...roots],
		order: string[] = [];
	while (queue.length) {
		const current = queue.shift();
		if (current === undefined) break;
		order.push(current);
		for (const next of child.get(current) ?? []) {
			const n = (indegree.get(next) ?? 0) - 1;
			indegree.set(next, n);
			if (n === 0) {
				queue.push(next);
				queue.sort(cmp);
			}
		}
	}
	const unresolved = graph.nodes.map((n) => n.id).filter((n) => !order.includes(n));
	return {
		roots,
		terminal: [...child]
			.filter(([, v]) => !v.length)
			.map(([k]) => k)
			.sort(cmp),
		order: [...order, ...unresolved],
		unresolved,
	};
}
function validateRevision(revision: RunbookRevision) {
	if (
		!revision ||
		!id(revision.workflowId) ||
		!id(revision.revisionRef) ||
		!int(revision.sequence, 1, Number.MAX_SAFE_INTEGER) ||
		!digest(revision.workflowContentDigest) ||
		(revision.gitCommitSha !== null &&
			!(
				typeof revision.gitCommitSha === 'string' &&
				/^([a-f0-9]{40}|[a-f0-9]{64})$/.test(revision.gitCommitSha)
			)) ||
		!revision.policy ||
		!Array.isArray(revision.policy.credentialScopes) ||
		revision.policy.credentialScopes.length > 100 ||
		!revision.policy.credentialScopes.every(id) ||
		!uniqueBy(revision.policy.credentialScopes, (x) => x) ||
		!int(revision.policy.slaTargetMs, 100, 3_600_000) ||
		!id(revision.policy.escalationRef) ||
		!digest(revision.policy.policyDigest)
	)
		throw new Error('Invalid approved runbook revision or SLA policy.');
}
export function compileRunbook(revision: RunbookRevision) {
	validateRevision(revision);
	const graph = revision.graph;
	if (
		!graph ||
		!Array.isArray(graph.nodes) ||
		graph.nodes.length < 1 ||
		graph.nodes.length > 200 ||
		!uniqueBy(graph.nodes, (n) => n.id) ||
		!Array.isArray(graph.edges) ||
		graph.edges.length > 2000 ||
		graph.nodes.some((n) => !id(n.id) || !nodeType(n.type) || typeof n.disabled !== 'boolean') ||
		graph.edges.some(
			(e) =>
				!id(e.from) || !id(e.to) || !id(e.channel) || !int(e.output, 0, 99) || !int(e.input, 0, 99),
		)
	)
		throw new Error('Invalid normalized runbook graph.');
	const normalized = {
		nodes: graph.nodes
			.map((n) => ({ id: n.id, label: display(n.label, 128), type: n.type, disabled: n.disabled }))
			.sort((a, b) => cmp(a.id, b.id)),
		edges: [...graph.edges].sort((a, b) => cmp(JSON.stringify(a), JSON.stringify(b))),
	};
	if (
		!uniqueBy(normalized.edges, (e) => JSON.stringify([e.from, e.to, e.channel, e.output, e.input]))
	)
		throw new Error('Duplicate workflow edge.');
	const topology = graphOrder(normalized),
		byId = new Map(normalized.nodes.map((n, i) => [n.id, { ...n, alias: 'n' + (i + 1) }]));
	const diagram = [
		'flowchart TD',
		...normalized.nodes.map((n) => {
			const alias = byId.get(n.id)?.alias;
			return (
				'  ' +
				alias +
				'["' +
				display(n.label + ' ' + n.type + (n.disabled ? ' disabled' : ''), 160) +
				'"]'
			);
		}),
		...normalized.edges.map(
			(e) =>
				'  ' +
				byId.get(e.from)?.alias +
				' -->|' +
				display(e.channel + ' out ' + e.output + ' in ' + e.input, 64) +
				'| ' +
				byId.get(e.to)?.alias,
		),
	].join('\n');
	const label = (nodeId: string) => byId.get(nodeId)?.label ?? 'Unknown';
	const scopes = [...revision.policy.credentialScopes].sort(cmp),
		title = display(revision.title);
	const markdown = [
		'# ' + title,
		'',
		'Workflow ' + display(revision.workflowId) + ' — revision ' + display(revision.revisionRef),
		'Git commit ' + (revision.gitCommitSha ?? 'not linked to Git'),
		'Workflow content digest ' + revision.workflowContentDigest,
		'Policy digest ' + revision.policy.policyDigest,
		'',
		'## Operational controls',
		'- SLA target ' + revision.policy.slaTargetMs + ' ms',
		'- Escalation route ' + '`' + revision.policy.escalationRef + '`',
		'- Credential permission scopes ' +
			(scopes.length ? scopes.map((s) => '`' + s + '`').join(', ') : 'none recorded'),
		'',
		'## Topology',
		'- ' +
			normalized.nodes.length +
			' nodes and ' +
			normalized.edges.length +
			' directed connections.',
		'- Entry nodes ' + (topology.roots.map(label).join(', ') || 'none; inspect loops'),
		'- Terminal nodes ' + (topology.terminal.map(label).join(', ') || 'none; inspect loops'),
		...(topology.unresolved.length
			? [
					'- Loop or dependency cycle prevents a full topological order. Review ' +
						topology.unresolved.map(label).join(', ') +
						' before deployment.',
				]
			: ['- Graph has a complete topological order.']),
		'',
		'### Execution outline',
		...topology.order.map(
			(n, i) =>
				i +
				1 +
				'. ' +
				label(n) +
				' (`' +
				byId.get(n)?.type +
				'`)' +
				(byId.get(n)?.disabled ? ' (disabled)' : ''),
		),
		'',
		'## Failure response',
		'1. Inspect the failing node in the execution log without copying credential values.',
		'2. Verify retry and downstream side effects before replaying a failed step.',
		'3. If the SLA target is exceeded, follow escalation route ' +
			display(revision.policy.escalationRef) +
			'.',
		'4. Compare this revision with the last reviewed deployment; do not infer a successful rollback.',
		'',
		'## Workflow diagram',
		'```mermaid',
		diagram,
		'```',
		'',
	].join('\n');
	const sourceDigest = hash([
		'nrj8n-f73-source-v1',
		revision.workflowId,
		revision.revisionRef,
		revision.sequence,
		revision.gitCommitSha,
		revision.workflowContentDigest,
		title,
		normalized,
		scopes,
		revision.policy.slaTargetMs,
		revision.policy.escalationRef,
		revision.policy.policyDigest,
	]);
	return {
		workflowId: revision.workflowId,
		revisionRef: revision.revisionRef,
		sequence: revision.sequence,
		gitCommitSha: revision.gitCommitSha,
		nodeCount: normalized.nodes.length,
		edgeCount: normalized.edges.length,
		cycleDetected: topology.unresolved.length > 0,
		sourceDigest,
		mermaidDiagram: diagram,
		markdownRunbook: markdown,
		runbookDigestSha256: hash(['nrj8n-f73-runbook-v1', sourceDigest, markdown, diagram]),
	};
}
