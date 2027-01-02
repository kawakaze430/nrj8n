import {
	effectivePosition,
	makeEdit,
	NativeCrdtClient,
	type Collaboration,
} from './nrj8n-crdt.api';

const snapshot = {
	id: '00000000-0000-4000-8000-000000000001',
	documentId: 'w',
	status: 'active' as const,
	version: 3,
	stateDigest: 'a'.repeat(64),
	state: {
		vector: { a: 1, b: 1 },
		registers: [
			{
				nodeId: 'n',
				field: 'position' as const,
				values: [
					{ clientId: 'a', seq: 1, kind: 'set' as const, value: [10, 20] as [number, number] },
					{ clientId: 'b', seq: 1, kind: 'set' as const, value: [30, 40] as [number, number] },
				],
			},
		],
	},
};
const data: Collaboration = {
	baseline: {
		workflowId: 'w',
		versionId: 'v',
		checksum: 'checksum',
		nodes: [{ id: 'n', position: [0, 0] }],
	},
	snapshot,
	presence: 2,
};
describe('Native collaboration browser protocol', () => {
	it('requires explicit causal conflict resolution and constructs the next observed edit', () => {
		expect(effectivePosition(data, 'n')).toEqual({ value: [0, 0], conflict: true });
		expect(makeEdit(snapshot, { clientId: 'a', token: 'device' }, 'n', [50, 60])).toEqual({
			seq: 2,
			deps: { a: 1, b: 1 },
			nodeId: 'n',
			field: 'position',
			kind: 'set',
			value: [50, 60],
		});
		expect(() =>
			makeEdit(snapshot, { clientId: 'a', token: 'device' }, 'n', [Infinity, 0]),
		).toThrow();
	});
	it('parses only the same authorized native layout protocol and rejects executable data', async () => {
		const wire = {
			data: {
				schemaVersion: 1,
				protocol: 'nrj8n-causal-register-v1',
				baseline: data.baseline,
				snapshot,
				presence: [{}, {}],
			},
		};
		const transport = vi
			.fn<typeof fetch>()
			.mockResolvedValue(new Response(JSON.stringify(wire), { status: 200 }));
		const client = new NativeCrdtClient(transport);
		const read = await client.read('project', 'w', new AbortController().signal);
		expect(read.presence).toBe(2);
		expect(read.snapshot?.state.vector).toEqual({ a: 1, b: 1 });
		expect(transport.mock.calls[0][0]).toContain('/project/w');
		expect(transport.mock.calls[0][1]?.credentials).toBe('same-origin');
		const hostile = structuredClone(wire);
		Object.assign(hostile.data.snapshot.state.registers[0], { field: 'parameters' });
		transport.mockResolvedValueOnce(new Response(JSON.stringify(hostile), { status: 200 }));
		await expect(client.read('project', 'w', new AbortController().signal)).rejects.toThrow();
	});
});
