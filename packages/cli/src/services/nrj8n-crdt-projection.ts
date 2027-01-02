import type { CausalState } from 'n8n-core';

export type SafePosition = [number, number];
export type PositionNode = { id: string; position: SafePosition };
export function validPosition(value: unknown): value is SafePosition {
	return (
		Array.isArray(value) &&
		value.length === 2 &&
		[value[0], value[1]].every(
			(v) => typeof v === 'number' && Number.isFinite(v) && Math.abs(v) <= 1_000_000,
		)
	);
}
/** No workflow parameter, credential, expression, name or executable data enters the
 * collaboration journal. Conflicts are visible, never resolved by wall clock. */
export function resolvePositionOverrides(state: CausalState, nativeNodes: readonly PositionNode[]) {
	const byNode = new Map(nativeNodes.map((n) => [n.id, n.position]));
	if (byNode.size !== nativeNodes.length) throw new Error('Native node identities are ambiguous.');
	const changes: PositionNode[] = [];
	for (const r of state.registers) {
		if (r.field !== 'position' || !byNode.has(r.nodeId) || r.values.length !== 1)
			throw new Error('Resolve conflicts or missing nodes before saving the native draft.');
		const v = r.values[0];
		if (v.kind === 'delete' && v.value === null) continue;
		if (v.kind !== 'set' || !validPosition(v.value))
			throw new Error('Invalid collaboration position.');
		const current = byNode.get(r.nodeId);
		if (!current || current[0] !== v.value[0] || current[1] !== v.value[1])
			changes.push({ id: r.nodeId, position: [v.value[0], v.value[1]] });
	}
	return changes;
}
