import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	type SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch3FeatureRepository } from '../db/batch3-postgres-repository';

export const R03_F13_FEATURE_ID = 'R03-F13' as const;
export const R03_F13_EVENT_TYPE =
	'com.kestrel.r03.r03_cloudevents_durable_workflow_bridge.v1' as const;

export const CreateBridgeRuleSchema = z.strictObject({
	sourceEventType: z.string().trim().min(1).max(255),
	targetWorkflowId: z.string().trim().min(1).max(255),
	filterExpression: z.string().trim().min(1).max(1024).optional(),
	maxRetries: z.number().int().min(0).max(20).default(3),
	deadLetterEnabled: z.boolean().default(true),
});

export type CreateBridgeRuleInput = z.infer<typeof CreateBridgeRuleSchema>;

export const BridgeRuleStatusSchema = z.enum(['active', 'paused', 'draining', 'degraded']);

export type BridgeRuleStatus = z.infer<typeof BridgeRuleStatusSchema>;

export const UpdateBridgeRuleSchema = z.strictObject({
	version: z.number().int().min(1),
	status: BridgeRuleStatusSchema,
	maxRetries: z.number().int().min(0).max(20).optional(),
});

export type UpdateBridgeRuleInput = z.infer<typeof UpdateBridgeRuleSchema>;

export interface BridgePrincipal {
	tenantId: string;
	actorId: string;
}

export interface CloudEventsBridgePayload {
	sourceEventType: string;
	targetWorkflowId: string;
	filterExpression?: string;
	maxRetries: number;
	deadLetterEnabled: boolean;
	dispatchedCount: number;
	requestDigestSha256: string;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	degradedFallbackUsed: boolean;
}

export interface CreateBridgeRuleResult {
	record: FeatureStateRow<CloudEventsBridgePayload>;
	deduplicated: boolean;
	degradedFallbackUsed: boolean;
}

export interface RemoveBridgeRuleResult {
	deleted: boolean;
	id: string;
}

export interface CloudEventsBridgeServiceOptions {
	circuitBreaker?: SlidingWindowCircuitBreaker;
	dispatchBridgeFn?: (sourceEventType: string, targetWorkflowId: string) => Promise<void>;
}

export class CloudEventsBridgeError extends Error {
	readonly statusCode: number;
	readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'CloudEventsBridgeError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

function assertNonEmptyString(value: string, fieldName: string, code: string): string {
	const trimmed = value.trim();
	if (trimmed.length === 0) {
		throw new CloudEventsBridgeError(400, code, `${fieldName} must be a non-empty string.`);
	}
	return trimmed;
}

export function assertBridgeRuleIntegrity(row: FeatureStateRow<CloudEventsBridgePayload>) {
	const expected =
		row.version === 1
			? sha256Canonical({
					tenantId: row.tenantId,
					idempotencyKey: row.idempotencyKey,
					status: row.status,
					payload: row.payload,
				})
			: sha256Canonical({
					tenantId: row.tenantId,
					id: row.id,
					expectedVersion: row.version - 1,
					status: row.status,
					payload: row.payload,
				});
	if (expected !== row.auditChecksum)
		throw new CloudEventsBridgeError(
			409,
			'BRIDGE_INTEGRITY_FAILED',
			'Bridge rule integrity failed.',
		);
}

function validatePrincipal(principal: BridgePrincipal): BridgePrincipal {
	return {
		tenantId: assertNonEmptyString(principal.tenantId, 'tenantId', 'INVALID_TENANT_ID'),
		actorId: assertNonEmptyString(principal.actorId, 'actorId', 'INVALID_ACTOR_ID'),
	};
}

const FilterSchema = z.strictObject({
	path: z.string().min(1).max(128),
	equals: z.union([z.string().max(1024), z.number(), z.boolean(), z.null()]),
});

function parseFilter(filterExpression: string) {
	try {
		const filter = FilterSchema.parse(JSON.parse(filterExpression));
		const parts = filter.path.split('.');
		if (
			parts.length > 8 ||
			parts.some(
				(part) =>
					!/^[a-zA-Z0-9_-]+$/.test(part) ||
					['__proto__', 'prototype', 'constructor'].includes(part),
			)
		) {
			throw new Error('invalid path');
		}
		if (typeof filter.equals === 'number' && !Number.isFinite(filter.equals)) {
			throw new Error('invalid number');
		}
		return filter;
	} catch {
		throw new CloudEventsBridgeError(
			400,
			'INVALID_BRIDGE_FILTER',
			'Filter must be a JSON object with a safe dotted path and scalar equals value.',
		);
	}
}

/** No evaluation of arbitrary code or property traversal through prototypes. */
export function matchesBridgeFilter(data: unknown, filterExpression?: string): boolean {
	if (!filterExpression) return true;
	const filter = parseFilter(filterExpression);
	let current: unknown = data;
	for (const part of filter.path.split('.')) {
		if (
			!current ||
			typeof current !== 'object' ||
			Array.isArray(current) ||
			!Object.hasOwn(current, part)
		) {
			return false;
		}
		current = (current as Record<string, unknown>)[part];
	}
	return current === filter.equals;
}

export const InboundBridgeEventSchema = z.strictObject({
	specversion: z.literal('1.0'),
	id: z.string().min(1).max(255),
	source: z.string().min(1).max(1024),
	type: z.string().min(1).max(255),
	tenantid: z.string().min(1).max(128),
	subject: z.string().max(512).optional(),
	time: z.string().datetime().optional(),
	datacontenttype: z.literal('application/json').optional(),
	data: z.record(z.string(), z.unknown()),
});

type TargetAuthorizer = (
	db: SqlQueryExecutor,
	tenantId: string,
	workflowId: string,
) => Promise<boolean>;

export class CloudEventsBridgeService {
	private readonly repository: PostgresBatch3FeatureRepository<CloudEventsBridgePayload>;
	private readonly ledger: PostgresUsageLedgerRepository;

	constructor(
		repository: PostgresBatch3FeatureRepository<CloudEventsBridgePayload>,
		ledger: PostgresUsageLedgerRepository,
		_options?: CloudEventsBridgeServiceOptions,
	) {
		this.repository = repository;
		this.ledger = ledger;
	}

	async create(
		principal: BridgePrincipal,
		idempotencyKey: string,
		rawInput: unknown,
	): Promise<CreateBridgeRuleResult> {
		const validatedPrincipal = validatePrincipal(principal);
		const normalizedKey = assertNonEmptyString(
			idempotencyKey,
			'idempotencyKey',
			'INVALID_IDEMPOTENCY_KEY',
		);

		const parsedResult = CreateBridgeRuleSchema.safeParse(rawInput);
		if (!parsedResult.success) {
			throw new CloudEventsBridgeError(
				400,
				'VALIDATION_ERROR',
				parsedResult.error.issues.map((issue) => issue.message).join('; '),
			);
		}
		const input = parsedResult.data;
		if (normalizedKey.length > 256) {
			throw new CloudEventsBridgeError(
				400,
				'INVALID_IDEMPOTENCY_KEY',
				'Idempotency key exceeds 256 characters.',
			);
		}
		const filterExpression = input.filterExpression
			? canonicalNrj8nJson(parseFilter(input.filterExpression))
			: undefined;
		const requestDigestSha256 = sha256Canonical({
			tenantId: validatedPrincipal.tenantId,
			actorId: validatedPrincipal.actorId,
			sourceEventType: input.sourceEventType,
			targetWorkflowId: input.targetWorkflowId,
			filterExpression: filterExpression ?? null,
			maxRetries: input.maxRetries,
			deadLetterEnabled: input.deadLetterEnabled,
		});
		const startedAt = Date.now();

		const existing = await this.repository.findByIdempotencyKey(
			validatedPrincipal.tenantId,
			normalizedKey,
		);
		if (existing) {
			assertBridgeRuleIntegrity(existing);
			if (existing.payload.requestDigestSha256 !== requestDigestSha256) {
				throw new CloudEventsBridgeError(
					409,
					'IDEMPOTENCY_PAYLOAD_CONFLICT',
					'The key identifies another bridge rule.',
				);
			}
			return {
				record: existing,
				deduplicated: true,
				degradedFallbackUsed: existing.payload.degradedFallbackUsed,
			};
		}

		// Registration is not a dispatch. Real event ingress records a durable outbox intent.
		const status: BridgeRuleStatus = 'active';
		const dispatchedCount = 0;

		const cloudEvent: CloudEventEnvelope<Record<string, unknown>> = buildCloudEventEnvelope({
			type: R03_F13_EVENT_TYPE,
			source: '/kestrel/r03/cloudevents-bridge',
			subject: `${input.sourceEventType}->${input.targetWorkflowId}`,
			tenantId: validatedPrincipal.tenantId,
			data: {
				sourceEventType: input.sourceEventType,
				targetWorkflowId: input.targetWorkflowId,
				filterExpression: filterExpression ?? null,
				maxRetries: input.maxRetries,
				deadLetterEnabled: input.deadLetterEnabled,
				dispatchedCount,
				dispatchOutcome: 'registered-local',
				degradedFallbackUsed: true,
			},
		});

		const payload: CloudEventsBridgePayload = {
			sourceEventType: input.sourceEventType,
			targetWorkflowId: input.targetWorkflowId,
			...(filterExpression !== undefined ? { filterExpression } : {}),
			maxRetries: input.maxRetries,
			deadLetterEnabled: input.deadLetterEnabled,
			dispatchedCount,
			requestDigestSha256,
			cloudEvent,
			degradedFallbackUsed: true,
		};

		const auditChecksum = sha256Canonical({
			tenantId: validatedPrincipal.tenantId,
			idempotencyKey: normalizedKey,
			status,
			payload,
		});

		const created = await this.repository.createIdempotent({
			tenantId: validatedPrincipal.tenantId,
			idempotencyKey: normalizedKey,
			status,
			payload,
			auditChecksum,
		});

		if (created.deduplicated) {
			assertBridgeRuleIntegrity(created.record);
			if (created.record.payload.requestDigestSha256 !== requestDigestSha256) {
				throw new CloudEventsBridgeError(
					409,
					'IDEMPOTENCY_PAYLOAD_CONFLICT',
					'The key identifies another bridge rule.',
				);
			}
			return {
				record: created.record,
				deduplicated: true,
				degradedFallbackUsed: created.record.payload.degradedFallbackUsed,
			};
		}
		await this.ledger.append({
			tenantId: validatedPrincipal.tenantId,
			actorId: validatedPrincipal.actorId,
			featureId: R03_F13_FEATURE_ID,
			entityId: created.record.id,
			action: 'create',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});

		return {
			record: created.record,
			deduplicated: created.deduplicated,
			degradedFallbackUsed: true,
		};
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<CloudEventsBridgePayload>>> {
		const normalizedTenantId = assertNonEmptyString(tenantId, 'tenantId', 'INVALID_TENANT_ID');
		return await this.repository.listByTenant(normalizedTenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<CloudEventsBridgePayload>> {
		const normalizedTenantId = assertNonEmptyString(tenantId, 'tenantId', 'INVALID_TENANT_ID');
		const normalizedId = assertNonEmptyString(id, 'id', 'INVALID_ID');
		const record = await this.repository.findById(normalizedTenantId, normalizedId);
		if (!record) {
			throw new CloudEventsBridgeError(
				404,
				'BRIDGE_RULE_NOT_FOUND',
				`CloudEvents bridge rule not found: ${normalizedId}`,
			);
		}
		assertBridgeRuleIntegrity(record);
		return record;
	}

	async update(
		principal: BridgePrincipal,
		id: string,
		rawInput: unknown,
	): Promise<FeatureStateRow<CloudEventsBridgePayload>> {
		const validatedPrincipal = validatePrincipal(principal);
		const normalizedId = assertNonEmptyString(id, 'id', 'INVALID_ID');

		const parsedResult = UpdateBridgeRuleSchema.safeParse(rawInput);
		if (!parsedResult.success) {
			throw new CloudEventsBridgeError(
				400,
				'VALIDATION_ERROR',
				parsedResult.error.issues.map((issue) => issue.message).join('; '),
			);
		}
		const input = parsedResult.data;
		const startedAt = Date.now();

		const existing = await this.repository.findById(validatedPrincipal.tenantId, normalizedId);
		if (!existing) {
			throw new CloudEventsBridgeError(
				404,
				'BRIDGE_RULE_NOT_FOUND',
				`CloudEvents bridge rule not found: ${normalizedId}`,
			);
		}

		assertBridgeRuleIntegrity(existing);
		const nextMaxRetries = input.maxRetries ?? existing.payload.maxRetries;
		const updatedCloudEvent: CloudEventEnvelope<Record<string, unknown>> = buildCloudEventEnvelope({
			type: R03_F13_EVENT_TYPE,
			source: '/kestrel/r03/cloudevents-bridge',
			subject: normalizedId,
			tenantId: validatedPrincipal.tenantId,
			data: {
				id: normalizedId,
				sourceEventType: existing.payload.sourceEventType,
				targetWorkflowId: existing.payload.targetWorkflowId,
				filterExpression: existing.payload.filterExpression ?? null,
				status: input.status,
				maxRetries: nextMaxRetries,
				deadLetterEnabled: existing.payload.deadLetterEnabled,
				dispatchedCount: existing.payload.dispatchedCount,
				degradedFallbackUsed: existing.payload.degradedFallbackUsed,
				version: input.version + 1,
			},
		});

		const updatedPayload: CloudEventsBridgePayload = {
			...existing.payload,
			maxRetries: nextMaxRetries,
			cloudEvent: updatedCloudEvent,
		};

		const auditChecksum = sha256Canonical({
			tenantId: validatedPrincipal.tenantId,
			id: normalizedId,
			expectedVersion: input.version,
			status: input.status,
			payload: updatedPayload,
		});

		let updated: FeatureStateRow<CloudEventsBridgePayload>;
		try {
			updated = await this.repository.updateWithOptimisticLock({
				tenantId: validatedPrincipal.tenantId,
				id: normalizedId,
				expectedVersion: input.version,
				status: input.status,
				payload: updatedPayload,
				auditChecksum,
			});
		} catch (error: unknown) {
			if (error instanceof Error && error.name === 'OptimisticLockError') {
				throw new CloudEventsBridgeError(409, 'VERSION_CONFLICT', error.message);
			}
			throw error;
		}

		await this.ledger.append({
			tenantId: validatedPrincipal.tenantId,
			actorId: validatedPrincipal.actorId,
			featureId: R03_F13_FEATURE_ID,
			entityId: updated.id,
			action: 'update',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});

		return updated;
	}

	async remove(principal: BridgePrincipal, id: string): Promise<RemoveBridgeRuleResult> {
		const validatedPrincipal = validatePrincipal(principal);
		const normalizedId = assertNonEmptyString(id, 'id', 'INVALID_ID');
		const startedAt = Date.now();

		const existing = await this.getById(validatedPrincipal.tenantId, normalizedId);
		if (existing.status !== 'paused') {
			throw new CloudEventsBridgeError(
				409,
				'BRIDGE_RULE_ACTIVE',
				'Pause the rule before removing it.',
			);
		}
		const deleted = await this.repository.deleteVersioned(
			validatedPrincipal.tenantId,
			normalizedId,
			existing.version,
		);
		if (!deleted) {
			throw new CloudEventsBridgeError(
				409,
				'VERSION_CONFLICT',
				'Bridge rule changed before removal.',
			);
		}

		await this.ledger.append({
			tenantId: validatedPrincipal.tenantId,
			actorId: validatedPrincipal.actorId,
			featureId: R03_F13_FEATURE_ID,
			entityId: normalizedId,
			action: 'remove',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});

		return {
			deleted: true,
			id: normalizedId,
		};
	}
}

/** Verify workflow ownership inside the transaction before registering a rule. */
export async function createCloudEventsBridgeRule(
	coordinator: Nrj8nMutationCoordinator,
	principal: BridgePrincipal,
	idempotencyKey: string,
	rawInput: unknown,
	authorizeTarget: TargetAuthorizer,
) {
	const input = CreateBridgeRuleSchema.parse(rawInput);
	const normalizedFilter = input.filterExpression
		? canonicalNrj8nJson(parseFilter(input.filterExpression))
		: null;
	return await coordinator.execute(
		{
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			operation: 'nrj8n.bridge.register',
			idempotencyKey,
			request: { ...input, filterExpression: normalizedFilter },
		},
		async (db) => {
			if (!(await authorizeTarget(db, principal.tenantId, input.targetWorkflowId))) {
				throw new CloudEventsBridgeError(
					403,
					'WORKFLOW_TARGET_FORBIDDEN',
					'Workflow target is not authorized.',
				);
			}
			const service = new CloudEventsBridgeService(
				new PostgresBatch3FeatureRepository<CloudEventsBridgePayload>(
					db,
					'nrj8n_cloudevents_bridge_f13',
				),
				new PostgresUsageLedgerRepository(db),
			);
			const created = await service.create(principal, idempotencyKey, input);
			return {
				ruleId: created.record.id,
				status: created.record.status,
				version: created.record.version,
			};
		},
	);
}

/** Bounds event JSON before hashing/dispatch and disallows dangerous property keys. */
export function canonicalBridgeEvent(raw: unknown) {
	let nodes = 0,
		bytes = 0;
	const active = new WeakSet<object>();
	function visit(value: unknown, depth: number) {
		if (++nodes > 20000 || depth > 32)
			throw new CloudEventsBridgeError(
				400,
				'INVALID_EVENT_DATA',
				'Event structure exceeds bounds.',
			);
		if (typeof value === 'string') {
			bytes += Buffer.byteLength(value, 'utf8');
			if (bytes > 1048576)
				throw new CloudEventsBridgeError(400, 'EVENT_TOO_LARGE', 'Event exceeds ingress limit.');
			return;
		}
		if (
			value === null ||
			typeof value === 'boolean' ||
			(typeof value === 'number' && Number.isFinite(value))
		)
			return;
		if (!value || typeof value !== 'object' || active.has(value))
			throw new CloudEventsBridgeError(
				400,
				'INVALID_EVENT_DATA',
				'Event must contain finite JSON.',
			);
		active.add(value);
		try {
			if (Array.isArray(value)) {
				for (let n = 0; n < value.length; n++) {
					if (!Object.hasOwn(value, n))
						throw new CloudEventsBridgeError(400, 'INVALID_EVENT_DATA', 'Sparse array.');
					visit(value[n], depth + 1);
				}
				return;
			}
			if (
				Object.getPrototypeOf(value) !== Object.prototype &&
				Object.getPrototypeOf(value) !== null
			)
				throw new CloudEventsBridgeError(
					400,
					'INVALID_EVENT_DATA',
					'Event must contain plain JSON.',
				);
			for (const [key, desc] of Object.entries(Object.getOwnPropertyDescriptors(value))) {
				if (['__proto__', 'constructor', 'prototype'].includes(key) || !('value' in desc))
					throw new CloudEventsBridgeError(400, 'INVALID_EVENT_DATA', 'Unsafe event data key.');
				bytes += Buffer.byteLength(key, 'utf8');
				if (bytes > 1048576)
					throw new CloudEventsBridgeError(400, 'EVENT_TOO_LARGE', 'Event exceeds ingress limit.');
				visit(desc.value, depth + 1);
			}
		} finally {
			active.delete(value);
		}
	}
	visit(raw, 0);
	const event = InboundBridgeEventSchema.parse(raw);
	const canonical = canonicalNrj8nJson(event);
	if (Buffer.byteLength(canonical, 'utf8') > 1048576)
		throw new CloudEventsBridgeError(400, 'EVENT_TOO_LARGE', 'Event exceeds ingress limit.');
	return { event, canonical, eventDigest: sha256Canonical(canonical) };
}

/** Tenant-scoped event deduplication, safe filtering and durable workflow-dispatch intent. */
export async function enqueueCloudEventsBridgeEvent(
	coordinator: Nrj8nMutationCoordinator,
	principal: BridgePrincipal,
	ruleId: string,
	rawEvent: unknown,
	authorizeTarget: TargetAuthorizer,
) {
	const { event, canonical, eventDigest } = canonicalBridgeEvent(rawEvent);
	if (event.tenantid !== principal.tenantId) {
		throw new CloudEventsBridgeError(
			403,
			'EVENT_TENANT_MISMATCH',
			'Event tenant does not match the authorized project.',
		);
	}
	const eventKey = sha256Canonical({ ruleId, source: event.source, id: event.id });
	return await coordinator.execute(
		{
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			operation: 'nrj8n.bridge.ingress',
			idempotencyKey: eventKey,
			request: { ruleId, digest: eventDigest },
		},
		async (db) => {
			const startedAt = Date.now();
			const repo = new PostgresBatch3FeatureRepository<CloudEventsBridgePayload>(
				db,
				'nrj8n_cloudevents_bridge_f13',
			);
			const record = await repo.findById(principal.tenantId, ruleId);
			if (!record) {
				throw new CloudEventsBridgeError(404, 'BRIDGE_RULE_NOT_FOUND', 'Bridge rule not found.');
			}
			assertBridgeRuleIntegrity(record);
			if (!(await authorizeTarget(db, principal.tenantId, record.payload.targetWorkflowId))) {
				throw new CloudEventsBridgeError(
					403,
					'WORKFLOW_TARGET_FORBIDDEN',
					'Workflow target is not authorized.',
				);
			}

			const table = qualifyNrj8nTable(db, 'nrj8n_f13_event_receipts');
			const reservation = await db.query(
				`INSERT INTO ${table} (tenant_id, event_key, request_digest)
				 VALUES ($1, $2, $3) ON CONFLICT (tenant_id, event_key) DO NOTHING RETURNING event_key`,
				[principal.tenantId, eventKey, eventDigest],
			);
			if (reservation.rowCount === 0) {
				const previous = await db.query<{
					request_digest: string;
					matched: boolean | null;
					outbox_id: string | null;
				}>(
					`SELECT request_digest, matched, outbox_id FROM ${table} WHERE tenant_id=$1 AND event_key=$2`,
					[principal.tenantId, eventKey],
				);
				const receipt = previous.rows[0];
				if (!receipt || receipt.request_digest !== eventDigest || receipt.matched === null) {
					throw new CloudEventsBridgeError(
						409,
						'EVENT_IDENTITY_CONFLICT',
						'Event identity already identifies another event.',
					);
				}
				return { matched: receipt.matched, outboxId: receipt.outbox_id };
			}
			if (reservation.rowCount !== 1) throw new Error('Invalid bridge event reservation.');
			if (record.status !== 'active') {
				throw new CloudEventsBridgeError(409, 'BRIDGE_RULE_INACTIVE', 'Bridge rule is not active.');
			}
			const matched =
				event.type === record.payload.sourceEventType &&
				matchesBridgeFilter(event.data, record.payload.filterExpression);
			let outboxId: string | null = null;
			if (matched) {
				outboxId = await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: principal.tenantId,
					eventKey: `bridge:${eventKey}`,
					topic: 'nrj8n.cloudevents.bridge.dispatch',
					payload: {
						ruleId,
						actorId: principal.actorId,
						eventDigest,
						targetWorkflowId: record.payload.targetWorkflowId,
						maxRetries: record.payload.maxRetries,
						deadLetterEnabled: record.payload.deadLetterEnabled,
						event: JSON.parse(canonical) as Nrj8nJson,
					},
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: principal.tenantId,
					actorId: principal.actorId,
					featureId: R03_F13_FEATURE_ID,
					entityId: record.id,
					action: 'enqueue_event',
					latencyMs: Math.max(0, Date.now() - startedAt),
				});
			}
			const completed = await db.query(
				`UPDATE ${table} SET matched=$3, outbox_id=$4, completed_at=clock_timestamp()
				 WHERE tenant_id=$1 AND event_key=$2 AND completed_at IS NULL RETURNING event_key`,
				[principal.tenantId, eventKey, matched, outboxId],
			);
			if (completed.rowCount !== 1) throw new Error('Bridge event receipt completion conflict.');
			return { matched, outboxId };
		},
	);
}
