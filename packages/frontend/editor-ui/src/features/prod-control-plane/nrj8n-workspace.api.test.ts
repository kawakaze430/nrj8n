import { describe, expect, it } from 'vitest';
import { parseBootstrap, parsePreferences } from './nrj8n-workspace.api';
describe('F38 standalone workspace response validation', () => {
	it('requires exact project and known native route, excludes stale unauthorized state', () => {
		const valid = {
			projectId: 'project',
			version: 1,
			standaloneMode: true,
			preferences: { activeRoute: '/workflows', completedSteps: ['choose-workspace'] },
			allowedRoutes: ['/workflows', '/credentials'],
			degradedBanner: 'Native mode',
		};
		expect(parseBootstrap(valid, 'project')).toEqual(valid);
		expect(() => parseBootstrap(valid, 'other')).toThrow();
		expect(() =>
			parseBootstrap({ ...valid, allowedRoutes: ['/credentials'] }, 'project'),
		).toThrow();
		expect(() =>
			parseBootstrap(
				{ ...valid, preferences: { activeRoute: 'https://attacker.test', completedSteps: [] } },
				'project',
			),
		).toThrow();
		expect(() =>
			parsePreferences({
				activeRoute: '/workflows',
				completedSteps: ['choose-workspace', 'choose-workspace'],
			}),
		).toThrow();
	});
});
