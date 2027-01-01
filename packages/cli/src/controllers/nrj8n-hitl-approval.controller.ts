import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectRelation,
	ProjectRepository,
	SharedWorkflow,
	WorkflowEntity,
	type AuthenticatedRequest,
	type EntityManager,
} from '@n8n/db';
import { Get, Param, Post, ProjectScope, RestController } from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import { In } from '@n8n/typeorm';
import type { Response } from 'express';
import {
	createHitlApprovalTransaction,
	CreateHitlApprovalSchema,
	createNrj8nQueryExecutor,
	decideHitlApprovalTransaction,
	HitlApprovalError,
	type HitlApprovalPayload,
	type HitlWorkflowAuthorizer,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	PostgresFeatureStateRepository,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
	type SqlQueryExecutor,
	UpdateHitlApprovalSchema,
} from 'n8n-core';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';

import { userHasScopes } from '@/permissions.ee/check-access';

type ApprovalRow = NonNullable<
	Awaited<ReturnType<PostgresFeatureStateRepository<HitlApprovalPayload>['findById']>>
>;

const USER_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function snapshot(row: ApprovalRow, actorId: string) {
	return {
		id: row.id,
		workflowId: row.payload.workflowId,
		nodeId: row.payload.nodeId,
		title: row.payload.title,
		status: row.status,
		version: row.version,
		lamportClock: row.payload.lamportClock,
		requiredQuorum: row.payload.requiredQuorum,
		approvals: row.payload.decisions.filter((vote) => vote.decision === 'approve').length,
		decisionCount: row.payload.decisions.length,
		ownDecision: row.payload.decisions.find((vote) => vote.actorId === actorId)?.decision ?? null,
		expired: Date.now() >= Date.parse(row.payload.expiresAt),
		expiresAt: row.payload.expiresAt,
		quorumMet: row.payload.quorumMet,
		degradedFallbackUsed: row.payload.degradedFallbackUsed,
		updatedAt: row.updatedAt,
	};
}

function readIdempotencyKey(req: AuthenticatedRequest) {
	const key = req.headers['idempotency-key'];
	const occurrences = req.rawHeaders.filter(
		(value, index) => index % 2 === 0 && value.toLowerCase() === 'idempotency-key',
	).length;
	if (
		typeof key !== 'string' ||
		!key.trim() ||
		Buffer.byteLength(key, 'utf8') > 255 ||
		occurrences !== 1
	) {
		throw new BadRequestError('Exactly one valid Idempotency-Key is required.');
	}
	return key;
}

function translateError(error: unknown): never {
	if (error instanceof HitlApprovalError) {
		if (error.statusCode === 400) throw new BadRequestError(error.message);
		if (error.statusCode === 403) throw new ForbiddenError(error.message);
		if (error.statusCode === 404) throw new NotFoundError(error.message);
		if (error.statusCode === 409)
			throw new ConflictError(error.message, undefined, { code: error.code });
	}
	if (error instanceof Nrj8nIdempotencyConflict) {
		throw new ConflictError(error.message, undefined, { code: error.code });
	}
	throw error;
}

@RestController('/nrj8n')
export class Nrj8nHitlApprovalController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
	) {}

	private async requireProject(req: AuthenticatedRequest, projectId: string) {
		for (const [header, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			) {
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
			}
		}
		if (!(await this.projectRepository.existsBy({ id: projectId }))) {
			throw new NotFoundError('Project not found.');
		}
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres') {
			throw new ServiceUnavailableError('NRJ8N approval persistence requires PostgreSQL.');
		}
	}

	private async withExecutor<T>(work: (db: SqlQueryExecutor) => Promise<T>): Promise<T> {
		const runner = this.dataSource.createQueryRunner();
		try {
			await runner.connect();
			return await work(createNrj8nQueryExecutor(runner, this.databaseConfig.tablePrefix));
		} finally {
			await runner.release();
		}
	}

	private async admit(projectId: string, bucket: string, res: Response) {
		await this.withExecutor(async (db) => {
			const limits =
				bucket === 'f03:stream'
					? { capacity: 5, refillPerSecond: 0.2 }
					: { capacity: 60, refillPerSecond: 1 };
			const result = await new PostgresTenantRateLimiter(db, limits).consume(projectId, bucket);
			if (!result.allowed) {
				res.setHeader('Retry-After', String(result.retryAfterSeconds));
				throw new TooManyRequestsError('Project approval request rate exceeded.');
			}
		});
	}

	/** Always read current person, workflow ownership and ACL. No header, body
	 * actor, global role alone or workflow shared from another tenant is trusted. */
	private async hasWorkflowAccess(
		manager: EntityManager,
		actorId: string,
		projectId: string,
		workflowId: string,
		mode: 'create' | 'read',
		nodeId?: string,
	) {
		if (!USER_UUID.test(actorId)) return false;
		const actor = await manager.findOne(Person, {
			where: { id: actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (!actor || actor.isPending) return false;
		const ownership = await manager.findOne(SharedWorkflow, {
			where: { projectId, workflowId, role: 'workflow:owner' },
		});
		if (!ownership) return false;
		const workflow = await manager.findOne(WorkflowEntity, {
			where: { id: workflowId, isArchived: false },
			select: { id: true, nodes: true },
		});
		if (!workflow || (nodeId !== undefined && !workflow.nodes.some((node) => node.id === nodeId))) {
			return false;
		}
		const scope = mode === 'create' ? 'workflow:update' : 'workflow:read';
		if (!(await userHasScopes(actor, [scope], false, { projectId }, manager))) return false;
		return await userHasScopes(actor, [scope], false, { workflowId }, manager);
	}

	private async validApprovers(
		manager: EntityManager,
		projectId: string,
		workflowId: string,
		approvers: readonly string[],
	) {
		const ids = [...new Set(approvers)];
		if (!ids.length || ids.some((id) => !USER_UUID.test(id))) return false;
		const relations = await manager.find(ProjectRelation, {
			where: { projectId, userId: In(ids) },
			select: { userId: true },
		});
		if (new Set(relations.map((relation) => relation.userId)).size !== ids.length) return false;
		for (const id of ids) {
			if (!(await this.hasWorkflowAccess(manager, id, projectId, workflowId, 'read'))) return false;
		}
		return true;
	}

	private async loadApproval(projectId: string, id: string) {
		return await this.withExecutor(
			async (db) =>
				await new PostgresFeatureStateRepository<HitlApprovalPayload>(
					db,
					'nrj8n_core_f03_state_f03',
				).findById(projectId, id),
		);
	}

	private async authorizedApproval(
		actorId: string,
		projectId: string,
		workflowId: string,
		id: string,
	) {
		const row = await this.loadApproval(projectId, id);
		if (
			!row ||
			row.payload.workflowId !== workflowId ||
			!(await this.hasWorkflowAccess(
				this.dataSource.manager,
				actorId,
				projectId,
				workflowId,
				'read',
			))
		)
			return null;
		if (row.payload.createdBy === actorId) return row;
		if (!row.payload.approvers.includes(actorId)) return null;
		if (!(await this.validApprovers(this.dataSource.manager, projectId, workflowId, [actorId])))
			return null;
		return row;
	}

	/** Coordinator's callback shares exactly the active TypeORM query runner.
	 * The pre-check also covers cached idempotency responses. */
	private transactionContext(
		actorId: string,
		projectId: string,
		workflowId: string,
		mode: 'create' | 'read',
		nodeId?: string,
	) {
		let runner: ReturnType<DataSource['createQueryRunner']> | undefined;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: this.dataSource.options.type,
			createRunner: () => {
				runner = this.dataSource.createQueryRunner();
				return runner;
			},
			tablePrefix: this.databaseConfig.tablePrefix,
		});
		const authorize: HitlWorkflowAuthorizer = async (
			_db,
			principal,
			requestedWorkflowId,
			approvers,
		) => {
			if (
				!runner?.isTransactionActive ||
				principal.actorId !== actorId ||
				principal.tenantId !== projectId ||
				requestedWorkflowId !== workflowId
			)
				return false;
			return (
				(await this.hasWorkflowAccess(
					runner.manager,
					actorId,
					projectId,
					workflowId,
					mode,
					nodeId,
				)) && (await this.validApprovers(runner.manager, projectId, workflowId, approvers))
			);
		};
		return { coordinator, authorize };
	}

	@Post('/projects/:projectId/workflows/:workflowId/human-in-the-loop-approval-nodes')
	@ProjectScope('workflow:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	) {
		await this.requireProject(req, projectId);
		const key = readIdempotencyKey(req);
		const parsed = CreateHitlApprovalSchema.safeParse(req.body);
		if (!parsed.success || parsed.data.workflowId !== workflowId)
			throw new BadRequestError('Invalid approval request.');
		const actorId = req.user.id;
		await this.admit(projectId, 'f03:write', res);
		if (
			!(await this.hasWorkflowAccess(
				this.dataSource.manager,
				actorId,
				projectId,
				workflowId,
				'create',
				parsed.data.nodeId,
			))
		) {
			throw new NotFoundError('Workflow or node not found.');
		}
		if (
			!(await this.validApprovers(
				this.dataSource.manager,
				projectId,
				workflowId,
				parsed.data.approvers,
			))
		) {
			throw new ForbiddenError('One or more approvers lack active project and workflow access.');
		}
		const { coordinator, authorize } = this.transactionContext(
			actorId,
			projectId,
			workflowId,
			'create',
			parsed.data.nodeId,
		);
		try {
			const result = await createHitlApprovalTransaction(
				coordinator,
				{ tenantId: projectId, actorId },
				key,
				parsed.data,
				authorize,
			);
			res.status(result.deduplicated ? 200 : 201);
			return { ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			translateError(error);
		}
	}

	@Get('/projects/:projectId/workflows/:workflowId/human-in-the-loop-approval-nodes/:approvalId')
	@ProjectScope('workflow:read')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('approvalId') approvalId: string,
	) {
		await this.requireProject(req, projectId);
		await this.admit(projectId, 'f03:read', res);
		const row = await this.authorizedApproval(req.user.id, projectId, workflowId, approvalId);
		if (!row) throw new NotFoundError('Approval not found.');
		return snapshot(row, req.user.id);
	}

	@Post(
		'/projects/:projectId/workflows/:workflowId/human-in-the-loop-approval-nodes/:approvalId/decision',
	)
	@ProjectScope('workflow:read')
	async decide(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('approvalId') approvalId: string,
	) {
		await this.requireProject(req, projectId);
		const key = readIdempotencyKey(req);
		const parsed = UpdateHitlApprovalSchema.safeParse(req.body);
		if (!parsed.success) throw new BadRequestError('Invalid approval decision.');
		const actorId = req.user.id;
		const row = await this.authorizedApproval(actorId, projectId, workflowId, approvalId);
		if (
			!row?.payload.approvers.includes(actorId) ||
			!(await this.validApprovers(this.dataSource.manager, projectId, workflowId, [actorId]))
		) {
			throw new NotFoundError('Approval not found.');
		}
		await this.admit(projectId, 'f03:write', res);
		const { coordinator, authorize } = this.transactionContext(
			actorId,
			projectId,
			workflowId,
			'read',
		);
		try {
			const result = await decideHitlApprovalTransaction(
				coordinator,
				{ tenantId: projectId, actorId },
				approvalId,
				key,
				parsed.data,
				authorize,
			);
			return { ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			translateError(error);
		}
	}

	@Get(
		'/projects/:projectId/workflows/:workflowId/human-in-the-loop-approval-nodes/:approvalId/progress',
	)
	@ProjectScope('workflow:read')
	async progress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('approvalId') approvalId: string,
	) {
		await this.requireProject(req, projectId);
		const actorId = req.user.id;
		const first = await this.authorizedApproval(actorId, projectId, workflowId, approvalId);
		if (!first) throw new NotFoundError('Approval not found.');
		await this.admit(projectId, 'f03:stream', res);
		const last = req.headers['last-event-id'];
		if (
			last !== undefined &&
			(typeof last !== 'string' || !/^\d{1,10}$/.test(last) || Number(last) > first.version)
		) {
			throw new BadRequestError('Invalid progress cursor.');
		}
		res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
		res.setHeader('Cache-Control', 'no-store');
		res.setHeader('X-Accel-Buffering', 'no');
		const abort = new AbortController();
		const close = () => abort.abort();
		res.once('close', close);
		const authorizedApproval = this.authorizedApproval.bind(this);
		async function* frames() {
			let version = typeof last === 'string' ? Number(last) : 0;
			try {
				for (let attempt = 0; attempt < 15 && !abort.signal.aborted; attempt += 1) {
					const row = await authorizedApproval(
						actorId,
						projectId,
						workflowId,
						approvalId,
					);
					if (!row) return;
					const data = snapshot(row, actorId);
					if (
						row.version !== version ||
						data.expired ||
						['approved', 'rejected'].includes(row.status)
					) {
						version = row.version;
						yield `id: ${version}\nevent: progress\ndata: ${JSON.stringify(data)}\n\n`;
					} else {
						yield ': heartbeat\n\n';
					}
					if (data.expired || ['approved', 'rejected'].includes(row.status) || attempt === 14)
						return;
					await sleep(1000, undefined, { signal: abort.signal });
				}
			} catch (error) {
				if (!abort.signal.aborted) throw error;
			} finally {
				res.off('close', close);
			}
		}
		return Readable.from(frames());
	}
}
