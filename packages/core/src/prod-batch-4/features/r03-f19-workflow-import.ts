export type ImportPlatform = 'n8n' | 'make' | 'zapier' | 'custom';
export interface ImportNode {
	id: string;
	targetType: string | null;
	sourceLabel: string;
	needsConfiguration: boolean;
}
export interface ImportEdge {
	from: string;
	to: string;
	outputIndex: number;
	inputIndex: number;
}
export interface ImportPreview {
	nodes: ImportNode[];
	edges: ImportEdge[];
	topologicalOrder: string[];
	unmappedCount: number;
}
const object = (v: unknown): v is Record<string, unknown> =>
	!!v &&
	typeof v === 'object' &&
	!Array.isArray(v) &&
	(Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
const field = (v: unknown, key: string) => {
	if (!object(v)) return undefined;
	const d = Object.getOwnPropertyDescriptor(v, key);
	return d && 'value' in d ? d.value : undefined;
};
const array = (v: unknown): unknown[] => {
	if (!Array.isArray(v)) throw Error('Invalid import collection.');
	return v;
};
const ref = (v: unknown): string => {
	if (typeof v === 'number' && Number.isSafeInteger(v)) return String(v);
	if (
		typeof v === 'string' &&
		v.trim() &&
		v.length <= 160 &&
		!Array.from(v).some((ch) => ch.charCodeAt(0) < 32)
	)
		return v;
	throw Error('Invalid import reference.');
};
const mapping: Record<string, string> = {
	'n8n-nodes-base.manualTrigger': 'n8n-nodes-base.manualTrigger',
	'n8n-nodes-base.scheduleTrigger': 'n8n-nodes-base.scheduleTrigger',
	'n8n-nodes-base.webhook': 'n8n-nodes-base.webhook',
	'n8n-nodes-base.set': 'n8n-nodes-base.set',
	'n8n-nodes-base.if': 'n8n-nodes-base.if',
	'n8n-nodes-base.httpRequest': 'n8n-nodes-base.httpRequest',
	'n8n-nodes-base.slack': 'n8n-nodes-base.slack',
	'n8n-nodes-base.gmail': 'n8n-nodes-base.gmail',
	'n8n-nodes-base.googleSheets': 'n8n-nodes-base.googleSheets',
	'n8n-nodes-base.noOp': 'n8n-nodes-base.noOp',
	'make:http:ActionSendData': 'n8n-nodes-base.httpRequest',
	'make:google-sheets:addRow': 'n8n-nodes-base.googleSheets',
	'make:slack:CreateMessage': 'n8n-nodes-base.slack',
	'make:gateway:CustomWebHook': 'n8n-nodes-base.webhook',
	'zapier:Slack:send_channel_message': 'n8n-nodes-base.slack',
	'zapier:GoogleSheets:create_spreadsheet_row': 'n8n-nodes-base.googleSheets',
	'zapier:Webhooks:post': 'n8n-nodes-base.httpRequest',
};
function mapped(type: unknown) {
	return typeof type === 'string' && Object.hasOwn(mapping, type) ? mapping[type] : null;
}
export function validateDagAcyclicKahn(
	nodes: ReadonlyArray<{ id: string }>,
	edges: ReadonlyArray<{ from: string; to: string }>,
): string[] {
	const indegree = new Map<string, number>(),
		next = new Map<string, string[]>();
	for (const n of nodes) {
		if (indegree.has(n.id)) throw Error('Duplicate import node.');
		indegree.set(n.id, 0);
		next.set(n.id, []);
	}
	const seen = new Set<string>();
	for (const e of edges) {
		if (!indegree.has(e.from) || !indegree.has(e.to)) throw Error('Unknown import edge.');
		const key = JSON.stringify([e.from, e.to]);
		if (seen.has(key)) continue;
		seen.add(key);
		next.get(e.from)?.push(e.to);
		indegree.set(e.to, (indegree.get(e.to) ?? 0) + 1);
	}
	const q = nodes.filter((n) => indegree.get(n.id) === 0).map((n) => n.id),
		order: string[] = [];
	for (let i = 0; i < q.length; i++) {
		const id = q[i];
		order.push(id);
		for (const n of next.get(id) ?? []) {
			const degree = (indegree.get(n) ?? 0) - 1;
			indegree.set(n, degree);
			if (degree === 0) q.push(n);
		}
	}
	if (order.length !== nodes.length)
		throw Error('Import graph contains a cycle; manual migration required.');
	return order;
}
/** Import only safe topology and allowlisted native types. NEVER retain source
 * parameters, credentials, expressions, executable code, raw display names,
 * URLs or connection tokens. Unsupported steps remain explicit blockers. */
export function convertWorkflowExport(platform: ImportPlatform, raw: unknown): ImportPreview {
	if (!object(raw)) throw Error('Invalid import document.');
	const nodes: ImportNode[] = [],
		edges: ImportEdge[] = [],
		external = new Map<string, string>();
	function node(externalId: unknown, type: unknown) {
		const key = ref(externalId);
		if (external.has(key) || nodes.length >= 200)
			throw Error('Duplicate or excessive import node.');
		const id = 'step-' + (nodes.length + 1),
			targetType = mapped(type);
		external.set(key, id);
		nodes.push({
			id,
			targetType,
			sourceLabel: targetType ? (targetType.split('.').at(-1) ?? 'mapped') : 'unmapped',
			needsConfiguration:
				targetType !== 'n8n-nodes-base.manualTrigger' && targetType !== 'n8n-nodes-base.noOp',
		});
		return id;
	}
	function edge(from: string, to: string, outputIndex = 0, inputIndex = 0) {
		if (
			edges.length >= 500 ||
			!Number.isInteger(outputIndex) ||
			outputIndex < 0 ||
			outputIndex > 15 ||
			!Number.isInteger(inputIndex) ||
			inputIndex < 0 ||
			inputIndex > 15
		)
			throw Error('Invalid import connection bounds.');
		if (
			edges.some(
				(e) =>
					e.from === from &&
					e.to === to &&
					e.outputIndex === outputIndex &&
					e.inputIndex === inputIndex,
			)
		)
			throw Error('Duplicate import connection.');
		edges.push({ from, to, outputIndex, inputIndex });
	}
	function lookup(v: unknown) {
		const id = external.get(ref(v));
		if (!id) throw Error('Unknown import connection.');
		return id;
	}
	if (platform === 'n8n') {
		for (const n of array(field(raw, 'nodes'))) node(field(n, 'name'), field(n, 'type'));
		const connections = field(raw, 'connections');
		if (!object(connections)) throw Error('Invalid n8n connections.');
		for (const [name, channels] of Object.entries(connections)) {
			if (!object(channels) || Object.keys(channels).some((k) => k !== 'main'))
				throw Error('Unsupported non-main connection; manual import required.');
			for (const [o, items] of array(field(channels, 'main')).entries()) {
				if (items === null) continue;
				for (const target of array(items)) {
					if (field(target, 'type') !== 'main') throw Error('Unsupported connection channel.');
					const idx = field(target, 'index');
					if (typeof idx !== 'number') throw Error('Invalid input port.');
					edge(lookup(name), lookup(field(target, 'node')), o, idx);
				}
			}
		}
	} else if (platform === 'make') {
		function flow(items: unknown[], prior?: string, branch = 0, depth = 0) {
			if (depth > 12) throw Error('Make route nesting exceeds limit.');
			let last = prior;
			for (const m of items) {
				const module = field(m, 'module'),
					id = node(field(m, 'id'), typeof module === 'string' ? 'make:' + module : null);
				if (last) edge(last, id, last === prior ? branch : 0);
				const routes = field(m, 'routes');
				if (routes !== undefined) {
					const branches = array(routes);
					if (branches.length > 16) throw Error('Too many Make router branches.');
					for (const [i, b] of branches.entries()) flow(array(field(b, 'flow')), id, i, depth + 1);
					// Router nodes remain unmapped; flattening a join would invent semantics.
					if (m !== items.at(-1))
						throw Error('Make post-router continuation needs manual migration.');
				}
				last = id;
			}
		}
		flow(array(field(raw, 'flow')));
	} else if (platform === 'zapier') {
		let prior: string | undefined;
		for (const step of array(field(raw, 'steps'))) {
			if (field(step, 'paths') !== undefined || field(step, 'branches') !== undefined)
				throw Error('Zapier paths require explicit manual import.');
			const app = field(step, 'app'),
				action = field(step, 'action'),
				id = node(
					field(step, 'id'),
					typeof app === 'string' && typeof action === 'string'
						? 'zapier:' + app + ':' + action
						: null,
				);
			if (prior) edge(prior, id);
			prior = id;
		}
	} else if (platform === 'custom') {
		for (const n of array(field(raw, 'nodes'))) node(field(n, 'id'), field(n, 'type'));
		for (const e of array(field(raw, 'edges') ?? []))
			edge(lookup(field(e, 'from')), lookup(field(e, 'to')));
	} else throw Error('Unsupported import platform.');
	if (!nodes.length) throw Error('Empty import graph.');
	return {
		nodes,
		edges,
		topologicalOrder: validateDagAcyclicKahn(nodes, edges),
		unmappedCount: nodes.filter((n) => n.targetType === null).length,
	};
}
/** Only a disabled draft shell, requiring configuration in native editor. */
export function buildDisabledWorkflow(
	preview: ImportPreview,
	name: string,
	versions: Readonly<Record<string, number>>,
) {
	if (preview.unmappedCount || preview.nodes.some((n) => !n.targetType))
		throw Error('Unmapped steps must be resolved before creating a native draft.');
	for (const n of preview.nodes) {
		const version = versions[n.targetType ?? ''];
		if (!Number.isFinite(version) || version < 1 || version > 100)
			throw Error('Native node version unavailable.');
	}
	const connections: Record<
		string,
		{ main: Array<Array<{ node: string; type: 'main'; index: number }>> }
	> = Object.create(null);
	for (const e of preview.edges) {
		const entry = (connections[e.from] ??= { main: [] });
		while (entry.main.length <= e.outputIndex) entry.main.push([]);
		entry.main[e.outputIndex].push({ node: e.to, type: 'main', index: e.inputIndex });
	}
	return {
		name,
		active: false as const,
		nodes: preview.nodes.map((n, i) => ({
			id: n.id,
			name: n.id,
			type: n.targetType ?? '',
			typeVersion: versions[n.targetType ?? ''],
			disabled: n.needsConfiguration,
			position: [240 * (i % 8), 160 * Math.floor(i / 8)],
			parameters: {},
		})),
		connections,
	};
}
