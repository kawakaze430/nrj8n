import { DatabaseConfig } from '@n8n/config';
import { Container } from '@n8n/di';
import {
	DataSource,
	ProjectRepository,
	type AuthenticatedRequest,
	type EntityManager,
} from '@n8n/db';
import {
	Get,
	Param,
	Post,
	ProjectScope,
	RestController,
	RootLevelController,
} from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import type { Request, Response } from 'express';
import {
	ConfiguredHitlRuntimeAuthority,
	HitlRuntimeEnvelopeSchema,
	HITL_RUNTIME_KEY_PREFIX,
	HITL_RUNTIME_METADATA,
	hitlRuntimeIdempotencyKey,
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
	qualifyNrj8nTable,
	SPOOFABLE_IDENTITY_HEADERS,
	type SqlQueryExecutor,
	UpdateHitlApprovalSchema,
} from 'n8n-core';
import { Readable } from 'node:stream';
import { z } from 'zod';
import { AUTH_COOKIE_NAME } from '@/constants';
import { AuthService } from '@/auth/auth.service';
import { issueHitlStreamTicket } from '@/services/nrj8n-hitl-stream-ticket';
import { validateWebSocketOrigin } from '@/push/origin-validator';

import { authorizedApproval, hasWorkflowAccess, validApprovers, snapshot, notifyHitlChange, waitForChange, reserveStream, updateKey, USER_UUID } from '@/services/nrj8n-hitl-access';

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
		if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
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

	private async requireProject(req: Request, projectId: string) {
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
			const limits = bucket.startsWith('f03:stream:')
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
	private async hasWorkflowAccess(manager: EntityManager, actorId: string, projectId: string, workflowId: string, mode: 'create' | 'read', nodeId?: string) {
		return await hasWorkflowAccess(manager, actorId, projectId, workflowId, mode, nodeId);
	}

	private async validApprovers(manager: EntityManager, projectId: string, workflowId: string, approvers: readonly string[]) {
		return await validApprovers(manager, projectId, workflowId, approvers);
	}

	private async authorizedApproval(actorId: string, projectId: string, workflowId: string, id: string) {
		return await authorizedApproval(this.dataSource, this.databaseConfig, actorId, projectId, workflowId, id);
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
		if (
			!parsed.success ||
			parsed.data.workflowId !== workflowId ||
			key.startsWith(HITL_RUNTIME_KEY_PREFIX) ||
			(parsed.data.metadata !== undefined &&
				Object.hasOwn(parsed.data.metadata, HITL_RUNTIME_METADATA))
		)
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

	@Get('/projects/:projectId/workflows/:workflowId/human-in-the-loop-approval-nodes')
	@ProjectScope('workflow:read')
	async inbox(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	) {
		await this.requireProject(req, projectId);
		const actorId = req.user.id;
		await this.admit(projectId, 'f03:read', res);
		if (
			!(await this.hasWorkflowAccess(
				this.dataSource.manager,
				actorId,
				projectId,
				workflowId,
				'read',
			))
		)
			throw new NotFoundError('Workflow not found.');
		const after = (req.query as Record<string, unknown>).after;
		if (after !== undefined && (typeof after !== 'string' || !USER_UUID.test(after)))
			throw new BadRequestError('Invalid approval cursor.');
		const assignedAllowed = await this.validApprovers(
			this.dataSource.manager,
			projectId,
			workflowId,
			[actorId],
		);
		const result = await this.withExecutor(async (db) => {
			const table = qualifyNrj8nTable(db, 'nrj8n_core_f03_state_f03'),
				repo = new PostgresFeatureStateRepository<HitlApprovalPayload>(
					db,
					'nrj8n_core_f03_state_f03',
				);
			const ids = await db.query<{ id: string }>(
				`SELECT id FROM ${table} WHERE tenant_id=$1 AND payload_json->>'workflowId'=$2 AND (payload_json->>'createdBy'=$3 OR ($4::boolean AND payload_json->'approvers' ? $3)) AND id>$5 ORDER BY id LIMIT 51`,
				[projectId, workflowId, actorId, assignedAllowed, after ?? ''],
			);
			const page = ids.rows.slice(0, 50),
				items = [];
			for (const item of page) {
				const row = await repo.findById(projectId, item.id);
				if (
					row &&
					row.payload.workflowId === workflowId &&
					(row.payload.createdBy === actorId ||
						(assignedAllowed && row.payload.approvers.includes(actorId)))
				)
					items.push(snapshot(row, actorId));
			}
			return { items, nextCursor: ids.rows.length > 50 ? (page.at(-1)?.id ?? null) : null };
		});
		res.setHeader('Cache-Control', 'no-store');
		return result;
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
			if (!result.deduplicated) notifyHitlChange(projectId, approvalId);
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
		await this.admit(projectId, 'f03:stream:' + actorId, res);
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
		const release = reserveStream(projectId, actorId);
		const abort = new AbortController();
		const close = () => {
			abort.abort();
			release();
		};
		res.once('close', close);
		const authorizedApproval = this.authorizedApproval.bind(this);
		const token = req.cookies?.[AUTH_COOKIE_NAME];
		const auth = Container.get(AuthService);
		async function* frames() {
			let version = typeof last === 'string' ? Number(last) : 0;
			const deadline = Date.now() + 15000;
			let heartbeat = Date.now();
			try {
				while (Date.now() < deadline && !abort.signal.aborted) {
					if (typeof token === 'string' && (await auth.authenticateUserByCookie(token)).id !== actorId) return;
					const row = await authorizedApproval(actorId, projectId, workflowId, approvalId);
					if (!row) return;
					const data = snapshot(row, actorId);
					if (
						row.version !== version ||
						data.expired ||
						['approved', 'rejected'].includes(row.status)
					) {
						version = row.version;
						yield `id: ${version}\nevent: progress\ndata: ${JSON.stringify(data)}\n\n`;
					} else if (Date.now() - heartbeat >= 5000) {
						heartbeat = Date.now();
						yield ': heartbeat\n\n';
					}
					if (data.expired || ['approved', 'rejected'].includes(row.status)) return;
					await waitForChange(updateKey(projectId, approvalId), abort.signal);
				}
			} catch {
				// No driver or session rejection detail in the progress payload.
				return;
			} finally {
				res.off('close', close);
				release();
			}
		}
		return Readable.from(frames());
	}
	async streamTicket(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		workflowId: string,
		approvalId: string,
	) {
		await this.requireProject(req, projectId);
		const input = z.object({
			schemaVersion: z.literal(1),
			afterVersion: z.number().int().min(0).max(2147483647),
		}).strict().safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid approval stream cursor.');
		const origin = req.headers.origin;
		const cookie = req.cookies?.[AUTH_COOKIE_NAME];
		if (typeof origin !== 'string' || !validateWebSocketOrigin(req.headers).isValid ||
			typeof cookie !== 'string' || !cookie) throw new ForbiddenError('Approval stream origin or session denied.');
		const row = await this.authorizedApproval(req.user.id, projectId, workflowId, approvalId);
		if (!row) throw new NotFoundError('Approval not found.');
		if (input.data.afterVersion > row.version) throw new BadRequestError('Invalid approval stream cursor.');
		await this.admit(projectId, 'f03:stream:' + req.user.id, res);
		res.setHeader('Cache-Control', 'no-store');
		return await this.withExecutor(async db => await issueHitlStreamTicket(db, {
			tenant_id: projectId,
			actor_id: req.user.id,
			workflow_id: workflowId,
			approval_id: approvalId,
			after_version: input.data.afterVersion,
		}, cookie, origin));
	}

	/** Worker-facing F41 gate. Only pinned immutable requests are accepted.
	 * No HTTP caller can supply a decision, receipt, assignment or deadline. */
	async runtimeStep(
		req: Request,
		res: Response,
		purpose: 'step/idempotency' | 'step/lookup' | 'step/execute' | 'step/output',
	): Promise<void> {
		const parsed = HitlRuntimeEnvelopeSchema.safeParse(req.body);
		if (!parsed.success) throw new BadRequestError('Invalid canonical HITL runtime request.');
		const { principal, workflowId, request } = parsed.data,
			token = req.get('Authorization')?.match(/^Bearer ([!-~]{32,8192})$/)?.[1];
		if (!token) throw new ForbiddenError('Scoped HITL worker credential required.');
		let authority: ConfiguredHitlRuntimeAuthority;
		try {
			authority = new ConfiguredHitlRuntimeAuthority(
				process.env.NRJ8N_F03_AUTHORITY ?? '',
				(name) => process.env[name],
			);
		} catch {
			throw new ServiceUnavailableError('Canonical HITL runtime authority not configured.');
		}
		try {
			const binding = authority.authenticate(principal, workflowId, request, token),
				policy = binding.policy;
			await this.requireProject(req, principal.tenantId);
			await this.admit(principal.tenantId, 'f03:runtime:' + principal.actorId, res);
			if (
				!(await this.hasWorkflowAccess(
					this.dataSource.manager,
					principal.actorId,
					principal.tenantId,
					workflowId,
					'create',
					policy.nodeId,
				)) ||
				!(await this.validApprovers(
					this.dataSource.manager,
					principal.tenantId,
					workflowId,
					policy.approvers,
				))
			)
				throw new ForbiddenError('Current native workflow or assigned approver access denied.');
			res.setHeader('Cache-Control', 'no-store');
			const key = hitlRuntimeIdempotencyKey(request);
			const load = async () =>
				await this.withExecutor(
					async (db) =>
						await new PostgresFeatureStateRepository<HitlApprovalPayload>(
							db,
							'nrj8n_core_f03_state_f03',
						).findByIdempotencyKey(principal.tenantId, key),
				);
			let result: unknown;
			if (purpose === 'step/idempotency') result = { idempotent: true };
			else {
				let row = await load();
				if (purpose === 'step/execute' && !row) {
					const { coordinator, authorize } = this.transactionContext(
						principal.actorId,
						principal.tenantId,
						workflowId,
						'create',
						policy.nodeId,
					);
					await createHitlApprovalTransaction(
						coordinator,
						principal,
						key,
						authority.createInput(binding),
						authorize,
					);
					row = await load();
					if (!row) throw new ServiceUnavailableError('Durable approval gate unavailable.');
				}
				if (!row) {
					if (purpose !== 'step/lookup')
						throw new NotFoundError('Canonical approval gate not found.');
					result = { state: 'absent' };
				} else {
					const now = await this.withExecutor(async (db) =>
						Number(
							(
								await db.query<{ ms: string | number }>(
									'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms',
								)
							).rows[0]?.ms,
						),
					);
					if (purpose === 'step/output') result = authority.output(binding, row, now);
					else {
						const receipt = authority.stepReceipt(binding, row, now);
						result =
							purpose === 'step/lookup'
								? receipt
									? { state: 'found', receipt }
									: { state: 'unknown' }
								: receipt;
					}
				}
			}
			res.status(200).json(authority.signResponse(principal, workflowId, purpose, request, result));
		} catch (error) {
			translateError(error);
		}
	}
}

/** Canonical versioned route; retains the existing /rest API for deployed
 * clients. All native actions delegate to exactly the same guarded controller. */
@RootLevelController('/api/v2/nrj8n/human-in-the-loop-approval-nodes')
export class Nrj8nHitlApprovalV2Controller {
	private readonly legacy: Nrj8nHitlApprovalController;
	constructor(source: DataSource, config: DatabaseConfig, projects: ProjectRepository) {
		this.legacy = new Nrj8nHitlApprovalController(source, config, projects);
	}
	@Post('/:projectId/:workflowId')
	@ProjectScope('workflow:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	) {
		return await this.legacy.create(req, res, projectId, workflowId);
	}
	@Get('/:projectId/:workflowId')
	@ProjectScope('workflow:read')
	async inbox(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	) {
		return await this.legacy.inbox(req, res, projectId, workflowId);
	}
	@Get('/:projectId/:workflowId/:approvalId')
	@ProjectScope('workflow:read')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('approvalId') id: string,
	) {
		return await this.legacy.read(req, res, projectId, workflowId, id);
	}
	@Post('/:projectId/:workflowId/:approvalId/decision')
	@ProjectScope('workflow:read')
	async decide(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('approvalId') id: string,
	) {
		return await this.legacy.decide(req, res, projectId, workflowId, id);
	}
	@Get('/:projectId/:workflowId/:approvalId/progress')
	@ProjectScope('workflow:read')
	async progress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('approvalId') id: string,
	) {
		return await this.legacy.progress(req, res, projectId, workflowId, id);
	}
	@Post('/:projectId/:workflowId/:approvalId/stream-ticket')
	@ProjectScope('workflow:read')
	async streamTicket(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('approvalId') id: string,
	) {
		return await this.legacy.streamTicket(req, res, projectId, workflowId, id);
	}

	@Post('/bridge/step/idempotency', { skipAuth: true, ipRateLimit: true })
	async idempotency(req: Request, res: Response): Promise<void> {
		await this.legacy.runtimeStep(req, res, 'step/idempotency');
	}
	@Post('/bridge/step/lookup', { skipAuth: true, ipRateLimit: true })
	async lookup(req: Request, res: Response): Promise<void> {
		await this.legacy.runtimeStep(req, res, 'step/lookup');
	}
	@Post('/bridge/step/execute', { skipAuth: true, ipRateLimit: true })
	async execute(req: Request, res: Response): Promise<void> {
		await this.legacy.runtimeStep(req, res, 'step/execute');
	}
	@Post('/bridge/step/output', { skipAuth: true, ipRateLimit: true })
	async output(req: Request, res: Response): Promise<void> {
		await this.legacy.runtimeStep(req, res, 'step/output');
	}
}
