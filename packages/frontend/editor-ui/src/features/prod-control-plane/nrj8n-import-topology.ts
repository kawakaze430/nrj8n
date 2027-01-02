export type ImportPlatform = 'n8n' | 'make' | 'zapier' | 'custom';
type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => {
	if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('Invalid import document.');
	return v as Obj;
};
const arr = (v: unknown): unknown[] => {
	if (!Array.isArray(v)) throw new Error('Invalid import collection.');
	return v;
};
const ref = (v: unknown) => {
	if (typeof v === 'number' && Number.isSafeInteger(v)) return String(v);
	if (typeof v === 'string' && v.length > 0 && v.length <= 160) return v;
	throw new Error('Invalid import reference.');
};
const native = new Set(
	[
		'manualTrigger',
		'scheduleTrigger',
		'webhook',
		'set',
		'if',
		'httpRequest',
		'slack',
		'gmail',
		'googleSheets',
		'noOp',
	].map((n) => 'n8n-nodes-base.' + n),
);
const make = new Set([
	'http:ActionSendData',
	'google-sheets:addRow',
	'slack:CreateMessage',
	'gateway:CustomWebHook',
]);
const zapier = new Set([
	'Slack:send_channel_message',
	'GoogleSheets:create_spreadsheet_row',
	'Webhooks:post',
]);
const mapped = (v: unknown, s: Set<string>) =>
	typeof v === 'string' && s.has(v) ? v : 'unsupported';
/** Strip every source parameter, credential, unknown label, raw identifier and
 * untrusted field locally; the server independently validates the remaining graph. */
export function sanitizeImportTopology(platform: ImportPlatform, document: unknown): Obj {
	const root = obj(document),
		ids = new Map<string, string>();
	let nodeCount = 0,
		edgeCount = 0;
	function alias(id: unknown) {
		const raw = ref(id);
		if (ids.has(raw) || ++nodeCount > 200) throw new Error('Duplicate or excessive nodes.');
		const safe = 'node-' + nodeCount;
		ids.set(raw, safe);
		return safe;
	}
	function lookup(id: unknown) {
		const value = ids.get(ref(id));
		if (!value) throw new Error('Invalid connection reference.');
		return value;
	}
	function countEdge() {
		if (++edgeCount > 500) throw new Error('Too many connections.');
	}
	if (platform === 'n8n') {
		const nodes = arr(root.nodes).map((raw) => {
			const n = obj(raw);
			return { name: alias(n.name), type: mapped(n.type, native) };
		});
		const connections: Obj = Object.create(null);
		for (const [name, raw] of Object.entries(obj(root.connections))) {
			const c = obj(raw);
			if (Object.keys(c).some((k) => k !== 'main'))
				throw new Error('Unsupported connection channel.');
			connections[lookup(name)] = {
				main: arr(c.main).map((port) =>
					port === null
						? null
						: arr(port).map((rawEdge) => {
								countEdge();
								const e = obj(rawEdge);
								if (
									e.type !== 'main' ||
									!Number.isInteger(e.index) ||
									Number(e.index) < 0 ||
									Number(e.index) > 15
								)
									throw new Error('Unsupported connection port.');
								return { node: lookup(e.node), type: 'main', index: e.index };
							}),
				),
			};
		}
		return { nodes, connections };
	}
	if (platform === 'make') {
		const flow = (items: unknown[], depth: number): Obj[] => {
			if (depth > 12) throw new Error('Route depth exceeds limit.');
			return items.map((raw) => {
				const n = obj(raw),
					id = alias(n.id),
					module = mapped(n.module, make);
				if (n.routes === undefined) return { id, module };
				const routes = arr(n.routes);
				if (routes.length > 16) throw new Error('Too many routes.');
				return {
					id,
					module,
					routes: routes.map((r) => ({ flow: flow(arr(obj(r).flow), depth + 1) })),
				};
			});
		};
		return { flow: flow(arr(root.flow), 0) };
	}
	if (platform === 'zapier') {
		return {
			steps: arr(root.steps).map((raw) => {
				const n = obj(raw);
				if (n.paths !== undefined || n.branches !== undefined)
					throw new Error('Unsupported Zapier branch.');
				const pair =
					typeof n.app === 'string' && typeof n.action === 'string' ? n.app + ':' + n.action : '';
				return {
					id: alias(n.id),
					app: zapier.has(pair) ? n.app : 'unsupported',
					action: zapier.has(pair) ? n.action : 'unsupported',
				};
			}),
		};
	}
	const nodes = arr(root.nodes).map((raw) => {
		const n = obj(raw);
		return { id: alias(n.id), type: mapped(n.type, native) };
	});
	const edges = arr(root.edges ?? []).map((raw) => {
		countEdge();
		const e = obj(raw);
		return { from: lookup(e.from), to: lookup(e.to) };
	});
	return { nodes, edges };
}
export const localTemplates = [
	{
		id: 'hello',
		name: 'Manual workflow starter',
		description: 'Manual trigger connected to a safe no-operation node.',
		document: {
			nodes: [
				{ id: 'start', type: 'n8n-nodes-base.manualTrigger' },
				{ id: 'finish', type: 'n8n-nodes-base.noOp' },
			],
			edges: [{ from: 'start', to: 'finish' }],
		},
	},
	{
		id: 'http',
		name: 'Scheduled HTTP workflow',
		description:
			'Schedule and request nodes require configuration; neither is enabled automatically.',
		document: {
			nodes: [
				{ id: 'start', type: 'n8n-nodes-base.scheduleTrigger' },
				{ id: 'request', type: 'n8n-nodes-base.httpRequest' },
			],
			edges: [{ from: 'start', to: 'request' }],
		},
	},
	{
		id: 'webhook',
		name: 'Webhook to spreadsheet',
		description:
			'Configure the webhook and spreadsheet account in the native editor before enabling.',
		document: {
			nodes: [
				{ id: 'start', type: 'n8n-nodes-base.webhook' },
				{ id: 'sheet', type: 'n8n-nodes-base.googleSheets' },
			],
			edges: [{ from: 'start', to: 'sheet' }],
		},
	},
] as const;
