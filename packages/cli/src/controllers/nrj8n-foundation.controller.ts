import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository, type AuthenticatedRequest } from '@n8n/db';
import { Get, Param, ProjectScope, RestController } from '@n8n/decorators';
import {
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import type { Response } from 'express';
import {
	createNrj8nQueryExecutor,
	PostgresUsageLedgerRepository,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';

/**
 * Shared foundation read surface. The host controller registry enforces its
 * native session/API authentication and project scope, so the tenant comes
 * from an authorized project route parameter, never a client identity header.
 *
 * Feature-specific /api/v2/nrj8n routes are owned by the feature PRs and
 * cannot be exposed before they have real domain modules and migrations.
 */
@RestController('/nrj8n')
export class Nrj8nFoundationController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
	) {}

	@Get('/projects/:projectId/usage')
	@ProjectScope('project:update')
	async getProjectUsage(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	) {
		// Reject rather than ignore spoofed identity information, including an
		// empty header. Authorization is exclusively the host's trusted principal.
		for (const [key, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((header) => header === key.toLowerCase())
			) {
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
			}
		}
		// Owners with global scope must still target an existing project.
		if (!(await this.projectRepository.existsBy({ id: projectId }))) {
			throw new NotFoundError('Project not found.');
		}
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres') {
			throw new ServiceUnavailableError('NRJ8N foundation usage requires PostgreSQL.');
		}

		const runner = this.dataSource.createQueryRunner();
		try {
			await runner.connect();
			const executor = createNrj8nQueryExecutor(runner, this.databaseConfig.tablePrefix);
			const limiter = new PostgresTenantRateLimiter(executor, { capacity: 60, refillPerSecond: 1 });
			const admission = await limiter.consume(projectId, 'foundation:usage-read');
			if (!admission.allowed) {
				res.setHeader('Retry-After', String(admission.retryAfterSeconds));
				throw new TooManyRequestsError('Project usage request rate exceeded.');
			}
			const ledger = new PostgresUsageLedgerRepository(executor);
			const entries = await ledger.listByTenant(projectId, 50);
			return { entries, limit: 50 };
		} finally {
			await runner.release();
		}
	}
}
