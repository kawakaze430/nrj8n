import { createHash } from 'node:crypto';

export interface GraphEntity {
	id: string;
	label: string;
	entityType: string;
}
export interface GraphEdge {
	source: string;
	target: string;
	relation: string;
	weight: number;
}
const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const digest = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
function validText(value: unknown, limit: number) {
	return (
		typeof value === 'string' &&
		value.trim().length > 0 &&
		value.length <= limit &&
		!value.includes('\0')
	);
}

/** Deterministic canonical validation, no silently discarded malformed edges. */
export function normalizeGraph(entities: readonly GraphEntity[], edges: readonly GraphEdge[]) {
	if (
		!Array.isArray(entities) ||
		!Array.isArray(edges) ||
		entities.length < 1 ||
		entities.length > 200 ||
		edges.length > 500
	) {
		throw new RangeError('Graph snapshot limits exceeded.');
	}
	const ids = new Set<string>();
	const nodes = entities
		.map(({ id, label, entityType }) => {
			if (
				!validText(id, 128) ||
				!validText(label, 128) ||
				!validText(entityType, 64) ||
				ids.has(id)
			) {
				throw new Error('Invalid or duplicate graph entity.');
			}
			ids.add(id);
			return { id, label, entityType };
		})
		.sort((a, b) => compare(a.id, b.id));
	const keys = new Set<string>();
	const links = edges
		.map(({ source, target, relation, weight }) => {
			const key = JSON.stringify([source, target, relation]);
			if (
				!ids.has(source) ||
				!ids.has(target) ||
				!validText(relation, 64) ||
				!Number.isFinite(weight) ||
				weight < 0 ||
				weight > 1 ||
				keys.has(key)
			) {
				throw new Error('Invalid, dangling or duplicate graph edge.');
			}
			keys.add(key);
			return { source, target, relation, weight };
		})
		.sort(
			(a, b) =>
				compare(a.source, b.source) ||
				compare(a.target, b.target) ||
				compare(a.relation, b.relation),
		);
	return { entities: nodes, edges: links };
}

export function traverseBoundedMultiHop(
	entities: readonly GraphEntity[],
	edges: readonly GraphEdge[],
	seedEntityId: string,
	maxHops: number,
) {
	if (!Number.isSafeInteger(maxHops) || maxHops < 1 || maxHops > 3)
		throw new RangeError('Invalid graph hop bound.');
	const graph = normalizeGraph(entities, edges);
	const ids = new Set(graph.entities.map((node) => node.id));
	if (!ids.has(seedEntityId)) throw new Error('Seed entity not found.');
	const outgoing = new Map<string, GraphEdge[]>();
	const inDegree = new Map<string, number>();
	for (const id of ids) {
		outgoing.set(id, []);
		inDegree.set(id, 0);
	}
	for (const edge of graph.edges) {
		outgoing.get(edge.source)?.push(edge);
		inDegree.set(edge.target, (inDegree.get(edge.target) ?? 0) + 1);
	}
	const kahn = [...ids].filter((id) => inDegree.get(id) === 0);
	for (let i = 0; i < kahn.length; i += 1) {
		const id = kahn[i];
		if (id === undefined) continue;
		for (const edge of outgoing.get(id) ?? []) {
			const degree = (inDegree.get(edge.target) ?? 0) - 1;
			inDegree.set(edge.target, degree);
			if (degree === 0) kahn.push(edge.target);
		}
	}
	const hasCycle = kahn.length !== ids.size;
	const frontier: Array<{ id: string; depth: number }> = [{ id: seedEntityId, depth: 0 }];
	const visited = new Set<string>([seedEntityId]);
	const traversed: GraphEdge[] = [];
	for (let i = 0; i < frontier.length; i += 1) {
		const current = frontier[i];
		if (!current || current.depth >= maxHops) continue;
		for (const edge of outgoing.get(current.id) ?? []) {
			traversed.push(edge);
			if (!visited.has(edge.target)) {
				visited.add(edge.target);
				frontier.push({ id: edge.target, depth: current.depth + 1 });
			}
		}
	}
	const visitedEntityIds = [...visited].sort(compare);
	const reached = graph.entities.filter((entity) => visited.has(entity.id));
	const orderedEdges = traversed.sort(
		(a, b) =>
			compare(a.source, b.source) || compare(a.target, b.target) || compare(a.relation, b.relation),
	);
	return {
		visitedEntityIds,
		traversedEdgeCount: traversed.length,
		hasCycle,
		subgraphDigestSha256: digest({
			seedEntityId,
			maxHops,
			hasCycle,
			entities: reached,
			edges: orderedEdges,
		}),
	};
}
