import { sanitizeImportTopology, localTemplates } from './nrj8n-import-topology';
describe('F19 safe browser topology', () => {
	it('strips raw ids, source names, executable parameters and credentials from all supported inputs', () => {
		const secret = 'PRIVATE_FIXTURE',
			n8n = {
				nodes: [
					{ name: secret, type: 'n8n-nodes-base.manualTrigger' },
					{
						name: 'end',
						type: 'n8n-nodes-base.httpRequest',
						parameters: { url: secret },
						credentials: { api: secret },
					},
				],
				connections: { [secret]: { main: [[{ node: 'end', type: 'main', index: 0 }]] } },
			};
		const sanitized = sanitizeImportTopology('n8n', n8n);
		expect(JSON.stringify(sanitized)).not.toContain(secret);
		expect(sanitized).toEqual({
			nodes: [
				{ name: 'node-1', type: 'n8n-nodes-base.manualTrigger' },
				{ name: 'node-2', type: 'n8n-nodes-base.httpRequest' },
			],
			connections: { 'node-1': { main: [[{ node: 'node-2', type: 'main', index: 0 }]] } },
		});
		expect(
			JSON.stringify(
				sanitizeImportTopology('make', {
					flow: [{ id: secret, module: 'http:ActionSendData', mapper: { secret } }],
				}),
			),
		).not.toContain(secret);
		expect(
			JSON.stringify(
				sanitizeImportTopology('zapier', {
					steps: [{ id: secret, app: 'Slack', action: 'send_channel_message', input: { secret } }],
				}),
			),
		).not.toContain(secret);
		expect(
			JSON.stringify(
				sanitizeImportTopology('custom', { nodes: [{ id: secret, type: secret }], edges: [] }),
			),
		).not.toContain(secret);
		expect(() =>
			sanitizeImportTopology('n8n', { ...n8n, connections: { [secret]: { other: [] } } }),
		).toThrow();
		expect(() => sanitizeImportTopology('zapier', { steps: [{ id: '1', paths: [] }] })).toThrow();
		for (const template of localTemplates)
			expect(sanitizeImportTopology('custom', template.document).nodes).toHaveLength(2);
	});
});
