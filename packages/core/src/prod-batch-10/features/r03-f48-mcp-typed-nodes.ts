import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch10FeatureRepository } from '../db/batch10-postgres-repository';

export const MCP_TYPED_NODES_EVENT_TYPE =
	'com.kestrel.r03.first_class_typed_mcp_server_client_nodes.v1';

export class McpTypedNodeError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'McpTypedNodeError';
	}
}

export const CreateMcpTypedNodeSchema = z.object({
	serverName: z.string().min(2).max(128),
	transport: z.enum(['stdio', 'sse', 'streamable-http']),
	endpointUrl: z.string().url().optional(),
	toolName: z.string().min(2).max(128),
	inputSchemaJson: z.record(z.string(), z.unknown()),
	oauthScopes: z.array(z.string().min(2).max(64)).min(1).max(12),
	exportAsMcpTool: z.boolean().default(true),
	simulatedDiscoveryMs: z.number().min(1).max(10000).default(450),
});

export const UpdateMcpTypedNodeSchema = z.object({
	version: z.number().int().min(1),
	nodeStatus: z.enum(['active', 'deprecated', 'paused']),
	oauthScopes: z.array(z.string().min(2).max(64)).min(1).max(12).optional(),
});

export type CreateMcpTypedNodeInput = z.infer<typeof CreateMcpTypedNodeSchema>;
export type UpdateMcpTypedNodeInput = z.infer<typeof UpdateMcpTypedNodeSchema>;

export interface McpTypedNodePayload {
	serverName: string;
	transport: 'stdio' | 'sse' | 'streamable-http';
	endpointUrl?: string;
	toolName: string;
	inputSchemaJson: Record<string, unknown>;
	oauthScopes: string[];
	exportAsMcpTool: boolean;
	discoveryMs: number;
	slaTargetMet: boolean;
	nodeStatus: 'active' | 'deprecated' | 'paused';
	schemaDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type DiscoverMcpFn = (params: {
	serverName: string;
	toolName: string;
}) => Promise<{ discoveryMs: number }>;

export class McpTypedNodeService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch10FeatureRepository<McpTypedNodePayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly discoverMcpFn?: DiscoverMcpFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateMcpTypedNodeInput,
	): Promise<{
		record: FeatureStateRow<McpTypedNodePayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateMcpTypedNodeSchema.parse(rawInput);

		if (input.inputSchemaJson.type !== 'object') {
			throw new McpTypedNodeError(
				400,
				'INVALID_MCP_INPUT_SCHEMA',
				'MCP tool inputSchemaJson must declare type "object".',
			);
		}

		if (input.transport !== 'stdio') {
			if (!input.endpointUrl) {
				throw new McpTypedNodeError(
					400,
					'INSECURE_MCP_ENDPOINT',
					'Non-stdio MCP transports require an https:// endpointUrl (or localhost/127.0.0.1).',
				);
			}
			const parsed = new URL(input.endpointUrl);
			const isLocal = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
			if (parsed.protocol !== 'https:' && !isLocal) {
				throw new McpTypedNodeError(
					400,
					'INSECURE_MCP_ENDPOINT',
					'Non-stdio MCP endpointUrl must use https:// unless targeting localhost or 127.0.0.1.',
				);
			}
		}

		const { result: discovery, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			discoveryMs: number;
		}>(
			async () => {
				if (this.discoverMcpFn) {
					return await this.discoverMcpFn({
						serverName: input.serverName,
						toolName: input.toolName,
					});
				}
				return {
					discoveryMs: input.simulatedDiscoveryMs,
				};
			},
			() => ({
				discoveryMs: 1200,
			}),
		);

		const slaTargetMet = discovery.discoveryMs < 2000;

		const schemaDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			serverName: input.serverName,
			transport: input.transport,
			endpointUrl: input.endpointUrl ?? null,
			toolName: input.toolName,
			inputSchemaJson: input.inputSchemaJson,
			oauthScopes: input.oauthScopes,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: MCP_TYPED_NODES_EVENT_TYPE,
			source: '/nrj8n/mcp/typed-nodes',
			subject: `${input.serverName}:${input.toolName}`,
			tenantId: principal.tenantId,
			data: {
				serverName: input.serverName,
				transport: input.transport,
				toolName: input.toolName,
				exportAsMcpTool: input.exportAsMcpTool,
				discoveryMs: discovery.discoveryMs,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: McpTypedNodePayload = {
			serverName: input.serverName,
			transport: input.transport,
			endpointUrl: input.endpointUrl,
			toolName: input.toolName,
			inputSchemaJson: input.inputSchemaJson,
			oauthScopes: input.oauthScopes,
			exportAsMcpTool: input.exportAsMcpTool,
			discoveryMs: discovery.discoveryMs,
			slaTargetMet,
			nodeStatus: 'active',
			schemaDigestSha256,
			degradedFallbackUsed,
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F48',
				entityId: row.id,
				action: 'create',
				latencyMs,
			});
		}

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<McpTypedNodePayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<McpTypedNodePayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateMcpTypedNodeInput,
	): Promise<{ record: FeatureStateRow<McpTypedNodePayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateMcpTypedNodeSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextOauthScopes = input.oauthScopes ?? existing.payload.oauthScopes;

		const nextPayload: McpTypedNodePayload = {
			...existing.payload,
			nodeStatus: input.nodeStatus,
			oauthScopes: nextOauthScopes,
			schemaDigestSha256: sha256Canonical({
				prev: existing.payload.schemaDigestSha256,
				nodeStatus: input.nodeStatus,
				oauthScopes: nextOauthScopes,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: MCP_TYPED_NODES_EVENT_TYPE,
				source: '/nrj8n/mcp/typed-nodes',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					nodeStatus: input.nodeStatus,
					oauthScopes: nextOauthScopes,
				},
			}),
		};

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});
		if (!updated) {
			return null;
		}

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F48',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async delete(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F48',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
