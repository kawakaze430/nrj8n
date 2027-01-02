import { z } from 'zod';
import {
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
	type MutationResult,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { buildCloudEventEnvelope } from '../../prod-batch-1/shared/resilience-and-crypto';
export const STANDALONE_WEB_EVENT_TYPE = 'com.kestrel.r03.standalone_web_application.v1';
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
const Preferences = z
	.object({
		activeRoute: z.enum(WEB_ROUTES),
		completedSteps: z
			.array(z.enum(ONBOARDING_STEPS))
			.max(4)
			.refine((list) => new Set(list).size === list.length),
	})
	.strict();
export const CreateWebSessionSchema = Preferences;
export const UpdateWebSessionSchema = z
	.object({ version: z.number().int().nonnegative(), preferences: Preferences })
	.strict();
export type WebPreferences = z.infer<typeof Preferences>;
type Principal = { tenantId: string; actorId: string };
type SessionRow = { version: number; prefs_jsonb: WebPreferences; updated_at: Date | string };
export type WebSessionSnapshot = {
	projectId: string;
	version: number;
	preferences: WebPreferences;
	updatedAt: string | null;
	standaloneMode: true;
	features: { siblingFlags: 'unconfigured'; billing: 'native-only'; shell: 'native-n8n' };
	allowedRoutes: WebRoute[];
	degradedBanner: string;
};
export class StandaloneWebError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'StandaloneWebError';
	}
}
function scope(p: Principal, routes: readonly WebRoute[]) {
	if (
		!p.tenantId ||
		!p.actorId ||
		p.tenantId.length > 160 ||
		p.actorId.length > 160 ||
		!routes.length ||
		new Set(routes).size !== routes.length ||
		routes.some((r) => !WEB_ROUTES.includes(r))
	)
		throw new StandaloneWebError(403, 'WEB_SCOPE_DENIED', 'No authorized native workspace route.');
}
const defaults = (routes: readonly WebRoute[]): WebPreferences => ({
	activeRoute: routes[0],
	completedSteps: [],
});
export class StandaloneWebService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly tx: Nrj8nMutationCoordinator,
	) {}
	async bootstrap(p: Principal, routes: readonly WebRoute[]): Promise<WebSessionSnapshot> {
		scope(p, routes);
		const table = qualifyNrj8nTable(this.db, 'nrj8n_web_workspace_sessions_f38'),
			row = (
				await this.db.query<SessionRow>(
					`SELECT version,prefs_jsonb,updated_at FROM ${table} WHERE tenant_id=$1 AND user_id=$2`,
					[p.tenantId, p.actorId],
				)
			).rows[0];
		const preferences = row ? Preferences.parse(row.prefs_jsonb) : defaults(routes);
		return {
			projectId: p.tenantId,
			version: row?.version ?? 0,
			preferences: {
				...preferences,
				activeRoute: routes.includes(preferences.activeRoute) ? preferences.activeRoute : routes[0],
			},
			updatedAt: row ? new Date(row.updated_at).toISOString() : null,
			standaloneMode: true,
			features: { siblingFlags: 'unconfigured', billing: 'native-only', shell: 'native-n8n' },
			allowedRoutes: [...routes],
			degradedBanner:
				'Sibling platform services are not configured. Native n8n workspace remains available.',
		};
	}
	async update(
		p: Principal,
		routes: readonly WebRoute[],
		idempotencyKey: string,
		raw: unknown,
	): Promise<MutationResult<{ version: number; preferences: WebPreferences }>> {
		scope(p, routes);
		const i = UpdateWebSessionSchema.parse(raw);
		if (!routes.includes(i.preferences.activeRoute))
			throw new StandaloneWebError(
				403,
				'WEB_ROUTE_DENIED',
				'Route is not available for this workspace.',
			);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f38.preferences',
				idempotencyKey,
				request: { version: i.version, preferences: i.preferences },
			},
			async (db) => {
				const started = Date.now(),
					table = qualifyNrj8nTable(db, 'nrj8n_web_workspace_sessions_f38'),
					json = canonicalNrj8nJson(i.preferences);
				const written =
					i.version === 0
						? await db.query<{ version: number }>(
								`INSERT INTO ${table}(tenant_id,user_id,version,prefs_jsonb) VALUES($1,$2,1,$3::jsonb) ON CONFLICT(tenant_id,user_id) DO NOTHING RETURNING version`,
								[p.tenantId, p.actorId, json],
							)
						: await db.query<{ version: number }>(
								`UPDATE ${table} SET version=version+1,prefs_jsonb=$4::jsonb,updated_at=clock_timestamp() WHERE tenant_id=$1 AND user_id=$2 AND version=$3 RETURNING version`,
								[p.tenantId, p.actorId, i.version, json],
							);
				const version = written.rows[0]?.version;
				if (!version)
					throw new StandaloneWebError(
						409,
						'WEB_PREFERENCE_CONFLICT',
						'Workspace preferences changed; reload before retrying.',
					);
				const event = buildCloudEventEnvelope({
					type: STANDALONE_WEB_EVENT_TYPE,
					source: '/nrj8n/ui/standalone-web',
					subject: p.actorId,
					tenantId: p.tenantId,
					data: {
						version,
						activeRoute: i.preferences.activeRoute,
						completedStepCount: i.preferences.completedSteps.length,
					},
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f38:' + event.id,
					topic: STANDALONE_WEB_EVENT_TYPE,
					payload: {
						...event,
						data: {
							version,
							activeRoute: i.preferences.activeRoute,
							completedStepCount: i.preferences.completedSteps.length,
						},
					},
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F38',
					entityId: p.actorId,
					action: 'preferences_updated',
					latencyMs: Math.max(0, Date.now() - started),
				});
				return { version, preferences: i.preferences };
			},
		);
	}
}
