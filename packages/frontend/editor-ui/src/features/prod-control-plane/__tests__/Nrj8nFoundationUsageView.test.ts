import { fireEvent, render, waitFor } from '@testing-library/vue';
import { nextTick } from 'vue';
import Nrj8nFoundationUsageView from '../Nrj8nFoundationUsageView.vue';

const mocks = vi.hoisted(() => ({
	fetchUsage: vi.fn(),
	getProjects: vi.fn(),
	projects: [
		{ id: 'a', name: 'Project A', scopes: ['project:update'] },
		{ id: 'b', name: 'Project B', scopes: ['project:update'] },
		{ id: 'read', name: 'Read-only project', scopes: ['project:read'] },
	],
}));
vi.mock('@/features/collaboration/projects/projects.store', () => ({
	useProjectsStore: () => ({
		availableProjects: mocks.projects,
		globalProjectPermissions: { update: false },
		getAvailableProjects: mocks.getProjects,
	}),
}));
vi.mock('@n8n/stores/useRootStore', () => ({
	useRootStore: () => ({ restApiContext: { baseUrl: '/rest', pushRef: 'test' } }),
}));
vi.mock('../nrj8n-foundation.api', () => ({
	fetchNrj8nProjectUsage: mocks.fetchUsage,
}));

const renderView = () =>
	render(Nrj8nFoundationUsageView, {
		global: { stubs: { RouterLink: { template: '<a><slot /></a>' } } },
	});
const entry = (project: string, feature: string) => ({
	id: project + '-entry',
	tenantId: project,
	featureId: feature,
	action: 'create',
	latencyMs: 5,
	createdAt: '2027-01-01T00:00:00.000Z',
});

describe('NRJ8N foundation usage view', () => {
	beforeEach(() => {
		mocks.fetchUsage.mockReset();
		mocks.getProjects.mockReset();
		mocks.getProjects.mockResolvedValue(undefined);
	});

	it('uses the host session for permitted projects and renders read-only project usage', async () => {
		mocks.fetchUsage.mockResolvedValue([entry('a', 'F01')]);
		const view = renderView();
		expect(await view.findByText('F01')).toBeInTheDocument();
		expect(mocks.fetchUsage).toHaveBeenCalledWith({ baseUrl: '/rest', pushRef: 'test' }, 'a');
		expect(view.queryByText('Read-only project')).not.toBeInTheDocument();
		expect(view.getByText('5 ms')).toBeInTheDocument();
	});

	it('clears stale project data immediately and ignores out-of-order responses', async () => {
		let resolveA: ((value: Array<ReturnType<typeof entry>>) => void) | undefined;
		mocks.fetchUsage.mockImplementation(async (_context, project) => {
			if (project === 'a') {
				return await new Promise<Array<ReturnType<typeof entry>>>((resolve) => {
					resolveA = resolve;
				});
			}
			return [entry('b', 'F52')];
		});
		const view = renderView();
		await waitFor(() => expect(mocks.fetchUsage).toHaveBeenCalledWith(expect.anything(), 'a'));
		await fireEvent.update(view.getByTestId('nrj8n-usage-project'), 'b');
		expect(await view.findByText('F52')).toBeInTheDocument();
		if (!resolveA) throw new Error('First request was not issued.');
		resolveA([entry('a', 'F01')]);
		await Promise.resolve();
		await nextTick();
		expect(view.queryByText('F01')).not.toBeInTheDocument();
	});

	it('shows a failure state and can refresh without retaining data', async () => {
		mocks.fetchUsage.mockRejectedValueOnce(new Error('failed')).mockResolvedValue([]);
		const view = renderView();
		expect(await view.findByRole('alert')).toHaveTextContent('Could not load project usage');
		await fireEvent.click(view.getByText('Refresh'));
		expect(await view.findByText('No usage entries yet.')).toBeInTheDocument();
	});
});
