export const WEB_ROUTES = [
	'/workflows',
	'/executions',
	'/credentials',
	'/ai-agents',
	'/admin/queues',
] as const;
export const ONBOARDING_STEPS = [
	'choose-workspace',
	'open-workflows',
	'open-credentials',
	'open-executions',
] as const;
export type WebRoute = (typeof WEB_ROUTES)[number];
export type OnboardingStep = (typeof ONBOARDING_STEPS)[number];
export type WebPreferences = { activeRoute: WebRoute; completedSteps: OnboardingStep[] };
export type Bootstrap = {
	projectId: string;
	version: number;
	preferences: WebPreferences;
	allowedRoutes: WebRoute[];
	degradedBanner: string;
	standaloneMode: true;
};
const isRecord = (value: unknown): value is Record<string, unknown> =>
	typeof value === 'object' && value !== null && !Array.isArray(value);
const route = (value: unknown): value is WebRoute =>
	typeof value === 'string' && WEB_ROUTES.includes(value as WebRoute);
const step = (value: unknown): value is OnboardingStep =>
	typeof value === 'string' && ONBOARDING_STEPS.includes(value as OnboardingStep);
export function parsePreferences(value: unknown): WebPreferences {
	if (
		!isRecord(value) ||
		!route(value.activeRoute) ||
		!Array.isArray(value.completedSteps) ||
		!value.completedSteps.every(step) ||
		new Set(value.completedSteps).size !== value.completedSteps.length
	)
		throw Error('Invalid workspace preference response.');
	return { activeRoute: value.activeRoute, completedSteps: value.completedSteps };
}
export function parseBootstrap(value: unknown, projectId: string): Bootstrap {
	if (
		!isRecord(value) ||
		value.projectId !== projectId ||
		typeof value.version !== 'number' ||
		!Number.isSafeInteger(value.version) ||
		value.version < 0 ||
		!Array.isArray(value.allowedRoutes) ||
		!value.allowedRoutes.every(route) ||
		typeof value.degradedBanner !== 'string' ||
		value.standaloneMode !== true
	)
		throw Error('Invalid workspace bootstrap response.');
	const preferences = parsePreferences(value.preferences);
	if (!value.allowedRoutes.includes(preferences.activeRoute))
		throw Error('Unavailable workspace route.');
	return {
		projectId,
		version: value.version,
		preferences,
		allowedRoutes: value.allowedRoutes,
		degradedBanner: value.degradedBanner,
		standaloneMode: true,
	};
}
function endpoint(projectId: string) {
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw Error('Invalid app base path.');
	const url = new URL(base.pathname.replace(/\/?$/, '/') + 'api/v2/session/bootstrap', base.origin);
	url.searchParams.set('projectId', projectId);
	return url;
}
async function request(projectId: string, init?: RequestInit): Promise<unknown> {
	const response = await fetch(endpoint(projectId), {
		credentials: 'same-origin',
		cache: 'no-store',
		...init,
	});
	if (!response.ok) throw Error('Workspace request failed: ' + response.status);
	const body: unknown = await response.json();
	if (!isRecord(body) || !Object.hasOwn(body, 'data')) throw Error('Invalid workspace response.');
	return body.data;
}
export async function bootstrap(projectId: string) {
	return parseBootstrap(await request(projectId), projectId);
}
export async function savePreferences(
	projectId: string,
	version: number,
	preferences: WebPreferences,
	idempotencyKey: string,
) {
	const value = await request(projectId, {
		method: 'PATCH',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ idempotencyKey, input: { version, preferences } }),
	});
	if (
		!isRecord(value) ||
		!isRecord(value.result) ||
		typeof value.result.version !== 'number' ||
		value.result.version !== version + 1
	)
		throw Error('Invalid preference mutation response.');
	return { version: value.result.version, preferences: parsePreferences(value.result.preferences) };
}
