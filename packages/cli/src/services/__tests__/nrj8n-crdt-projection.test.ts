import type { CausalState } from 'n8n-core';
import { resolvePositionOverrides, validPosition } from '../nrj8n-crdt-projection';

describe('F22 native position projection', () => {
	it('preserves concurrent conflicts and refuses executable fields or deleted nodes', () => {
		const native = [{ id: 'n1', position: [0, 0] as [number, number] }];
		const state: CausalState = {
			vector: { a: 1 },
			registers: [
				{
					nodeId: 'n1',
					field: 'position',
					values: [{ clientId: 'a', seq: 1, kind: 'set', value: [10, 20] }],
				},
			],
		};
		expect(resolvePositionOverrides(state, native)).toEqual([{ id: 'n1', position: [10, 20] }]);
		expect(resolvePositionOverrides(state, [{ id: 'n1', position: [10, 20] }])).toEqual([]);
		expect(() => resolvePositionOverrides(state, [])).toThrow();
		const concurrent = structuredClone(state);
		concurrent.registers[0].values.push({ clientId: 'b', seq: 1, kind: 'set', value: [30, 40] });
		expect(() => resolvePositionOverrides(concurrent, native)).toThrow();
		const arbitrary = structuredClone(state);
		arbitrary.registers[0].field = 'parameters';
		expect(() => resolvePositionOverrides(arbitrary, native)).toThrow();
		const deleted = structuredClone(state);
		deleted.registers[0].values = [{ clientId: 'a', seq: 2, kind: 'delete', value: null }];
		expect(resolvePositionOverrides(deleted, native)).toEqual([]);
		expect(validPosition(Array(2))).toBe(false);
		expect(validPosition([Infinity, 0])).toBe(false);
		expect(validPosition([0, 1000001])).toBe(false);
	});
});
