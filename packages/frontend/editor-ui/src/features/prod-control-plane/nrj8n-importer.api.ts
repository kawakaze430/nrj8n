import type { ImportPlatform } from './nrj8n-import-topology';
type Obj = Record<string, unknown>;
export interface ImportPreviewDto {
	schemaVersion: 1;
	id: string;
	workspaceId: string;
	name: string;
	sourcePlatform: ImportPlatform;
	preview: {
		nodes: Array<{
			id: string;
			targetType: string | null;
			sourceLabel: string;
			needsConfiguration: boolean;
		}>;
		edges: Array<{ from: string; to: string; outputIndex: number; inputIndex: number }>;
		topologicalOrder: string[];
		unmappedCount: number;
	};
	previewDigest: string;
	status: 'preview' | 'instantiated' | 'archived';
	version: number;
	workflowId: string | null;
}
const obj = (v: unknown): Obj => {
	if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('Invalid import response.');
	return v as Obj;
};
const safe = (v: unknown) =>
	typeof v === 'string' && /^[A-Za-z0-9_.:-]{1,160}$/.test(v) && v !== '.' && v !== '..';
const id = (v: unknown) =>
	typeof v === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(v);
export function decodeImportPreview(raw: unknown, workspace: string): ImportPreviewDto {
	const v = obj(raw),
		p = obj(v.preview);
	if (
		v.schemaVersion !== 1 ||
		!id(v.id) ||
		v.workspaceId !== workspace ||
		typeof v.name !== 'string' ||
		v.name.length > 128 ||
		!['n8n', 'make', 'zapier', 'custom'].includes(String(v.sourcePlatform)) ||
		!['preview', 'instantiated', 'archived'].includes(String(v.status)) ||
		!Number.isSafeInteger(v.version) ||
		Number(v.version) < 1 ||
		typeof v.previewDigest !== 'string' ||
		!/^[a-f0-9]{64}$/.test(v.previewDigest) ||
		(v.workflowId !== null && !safe(v.workflowId)) ||
		(v.status === 'instantiated' && !safe(v.workflowId)) ||
		!Array.isArray(p.nodes) ||
		p.nodes.length > 200 ||
		p.nodes.length < 1 ||
		!Array.isArray(p.edges) ||
		p.edges.length > 500 ||
		!Array.isArray(p.topologicalOrder) ||
		p.topologicalOrder.length !== p.nodes.length ||
		!Number.isSafeInteger(p.unmappedCount)
	)
		throw new Error('Invalid import response.');
	const nodes = p.nodes.map((rawNode) => {
		const n = obj(rawNode);
		if (
			typeof n.id !== 'string' ||
			!/^step-[1-9][0-9]{0,2}$/.test(n.id) ||
			(n.targetType !== null &&
				(typeof n.targetType !== 'string' ||
					!/^n8n-nodes-base\.[a-zA-Z0-9]+$/.test(n.targetType))) ||
			typeof n.sourceLabel !== 'string' ||
			!/^[-A-Za-z0-9]+$/.test(n.sourceLabel) ||
			typeof n.needsConfiguration !== 'boolean'
		)
			throw new Error('Invalid import node.');
		return {
			id: n.id,
			targetType: n.targetType as string | null,
			sourceLabel: n.sourceLabel,
			needsConfiguration: n.needsConfiguration,
		};
	});
	const ids = new Set(nodes.map((n) => n.id));
	if (
		ids.size !== nodes.length ||
		nodes.filter((n) => n.targetType === null).length !== p.unmappedCount ||
		new Set(p.topologicalOrder).size !== nodes.length ||
		p.topologicalOrder.some((v) => typeof v !== 'string' || !ids.has(v))
	)
		throw new Error('Invalid import order.');
	const edges = p.edges.map((rawEdge) => {
		const e = obj(rawEdge);
		if (
			typeof e.from !== 'string' ||
			!ids.has(e.from) ||
			typeof e.to !== 'string' ||
			!ids.has(e.to) ||
			!Number.isInteger(e.outputIndex) ||
			Number(e.outputIndex) < 0 ||
			Number(e.outputIndex) > 15 ||
			!Number.isInteger(e.inputIndex) ||
			Number(e.inputIndex) < 0 ||
			Number(e.inputIndex) > 15
		)
			throw new Error('Invalid import edge.');
		return {
			from: e.from,
			to: e.to,
			outputIndex: Number(e.outputIndex),
			inputIndex: Number(e.inputIndex),
		};
	});
	return {
		schemaVersion: 1,
		id: String(v.id),
		workspaceId: workspace,
		name: String(v.name),
		sourcePlatform: v.sourcePlatform as ImportPlatform,
		status: v.status as ImportPreviewDto['status'],
		version: Number(v.version),
		workflowId: v.workflowId === null ? null : String(v.workflowId),
		previewDigest: String(v.previewDigest),
		preview: {
			nodes,
			edges,
			topologicalOrder: p.topologicalOrder as string[],
			unmappedCount: Number(p.unmappedCount),
		},
	};
}
export class NativeImporterClient {
	constructor(
		private readonly transport: typeof fetch = async (input, init) => await fetch(input, init),
	) {}
	private path(project: string, preview?: string) {
		if (!safe(project) || (preview !== undefined && !id(preview)))
			throw new Error('Invalid project or preview ID.');
		return (
			'/api/v2/nrj8n/zero-friction-importer-interactive-templates/' +
			encodeURIComponent(project) +
			(preview ? '/' + encodeURIComponent(preview) : '')
		);
	}
	private async request(
		path: string,
		method: 'GET' | 'POST' | 'PATCH',
		body: unknown,
		key: string | undefined,
		signal: AbortSignal,
	) {
		const response = await this.transport(path, {
			method,
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'error',
			headers: {
				accept: 'application/json',
				...(method !== 'GET' ? { 'content-type': 'application/json' } : {}),
				...(key ? { 'idempotency-key': key } : {}),
			},
			...(method === 'GET' ? {} : { body: JSON.stringify(body) }),
			signal,
		});
		if (!response.ok) throw new Error('Import request failed (HTTP ' + response.status + ').');
		const text = await response.text();
		if (text.length > 2 * 1024 * 1024) throw new Error('Import response too large.');
		return obj(JSON.parse(text)).data;
	}
	async create(
		project: string,
		name: string,
		platform: ImportPlatform,
		document: Obj,
		key: string,
		signal: AbortSignal,
	) {
		return decodeImportPreview(
			await this.request(
				this.path(project),
				'POST',
				{
					schemaVersion: 1,
					template: {
						workspaceId: project,
						templateName: name,
						sourcePlatform: platform,
						document,
					},
				},
				key,
				signal,
			),
			project,
		);
	}
	async read(project: string, preview: string, signal: AbortSignal) {
		return decodeImportPreview(
			await this.request(this.path(project, preview), 'GET', undefined, undefined, signal),
			project,
		);
	}
	async change(
		project: string,
		preview: string,
		version: number,
		action: 'instantiate' | 'archive',
		key: string,
		signal: AbortSignal,
	) {
		return decodeImportPreview(
			await this.request(
				this.path(project, preview),
				'PATCH',
				{ schemaVersion: 1, change: { version, action } },
				key,
				signal,
			),
			project,
		);
	}
}
