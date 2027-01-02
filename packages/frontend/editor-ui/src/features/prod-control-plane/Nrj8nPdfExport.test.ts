import { flushPromises, mount } from '@vue/test-utils';
import { vi } from 'vitest';
import Nrj8nPdfExport from './Nrj8nPdfExport.vue';
import { listPdfExports } from './nrj8n-pdf-export.api';

vi.mock('@/features/collaboration/projects/projects.store', () => ({
	useProjectsStore: () => ({
		availableProjects: [{ id: 'project1', name: 'Workspace' }],
		getAvailableProjects: async () => undefined,
	}),
}));
vi.mock('./nrj8n-pdf-export.api', async (importOriginal) => {
	const real = await importOriginal<typeof import('./nrj8n-pdf-export.api')>();
	return {
		...real,
		listPdfExports: vi.fn(),
		readPdfExport: vi.fn(),
		createPdfExport: vi.fn(),
		downloadPdfExport: vi.fn(),
	};
});
describe('F24 native branded export view', () => {
	it('loads only the selected workspace and exposes a real form and explicit fallback state', async () => {
		vi.mocked(listPdfExports).mockResolvedValue([]);
		const wrapper = mount(Nrj8nPdfExport);
		await flushPromises();
		expect(listPdfExports).toHaveBeenCalledWith('project1');
		expect(wrapper.get('[data-test-id="pdf-title"]').exists()).toBe(true);
		expect(wrapper.get('[data-test-id="pdf-markup"]').exists()).toBe(true);
		expect(wrapper.text()).toContain('No exports in this workspace.');
		expect(wrapper.find('iframe').exists()).toBe(false);
		wrapper.unmount();
	});
});
