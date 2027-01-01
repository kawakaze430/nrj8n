import { makeRestApiRequest } from '@n8n/rest-api-client';
import { fetchNrj8nProjectUsage } from '../nrj8n-foundation.api';

vi.mock('@n8n/rest-api-client', () => ({ makeRestApiRequest: vi.fn() }));

const context = { baseUrl: '/rest', pushRef: 'test' };
const row = {
	id: 'id',
	tenantId: 'project/a',
	featureId: 'F01',
	action: 'create',
	latencyMs: 5,
	createdAt: '2027-01-01T00:00:00.000Z',
};

describe('NRJ8N native session usage API client', () => {
	it('encodes project id and uses the host REST context', async () => {
		vi.mocked(makeRestApiRequest).mockResolvedValue({ entries: [row] });
		expect(await fetchNrj8nProjectUsage(context, 'project/a')).toEqual([row]);
		expect(makeRestApiRequest).toHaveBeenCalledWith(
			context,
			'GET',
			'/nrj8n/projects/project%2Fa/usage',
		);
	});

	it('rejects the entire response if even one entry belongs to another tenant', async () => {
		vi.mocked(makeRestApiRequest).mockResolvedValue({
			entries: [row, { ...row, tenantId: 'other-project' }],
		});
		await expect(fetchNrj8nProjectUsage(context, 'project/a')).rejects.toThrow(
			'Invalid project usage response.',
		);
	});
});
