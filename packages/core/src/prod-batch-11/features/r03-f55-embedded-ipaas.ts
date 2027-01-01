import { createCipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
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
import type { PostgresBatch11FeatureRepository } from '../db/batch11-postgres-repository';

export const EMBEDDED_IPAAS_EVENT_TYPE = 'com.kestrel.r03.embedded_white_label_ipaas_sdk.v1';

export class EmbeddedIpaasError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'EmbeddedIpaasError';
	}
}

export const CreateEmbeddedIpaasSchema = z.object({
	hostApp: z.enum(['r26_twenty', 'r21_chatwoot', 'r22_formbricks', 'isv_custom']),
	brandName: z.string().min(2).max(120),
	allowedOrigins: z.array(z.string().url()).min(1).max(20),
	oauthProvider: z.string().min(2).max(64),
	oauthAccessToken: z.string().min(8).max(2048),
	monthlyQuota: z.number().int().min(100).max(10_000_000).default(10000),
	usedExecutions: z.number().int().min(0).default(0),
	dagNodes: z.array(z.string().min(1).max(64)).min(1).max(64).default(['trigger', 'action']),
	dagEdges: z
		.array(z.object({ from: z.string().min(1), to: z.string().min(1) }))
		.default([{ from: 'trigger', to: 'action' }]),
});

export const UpdateEmbeddedIpaasSchema = z.object({
	version: z.number().int().min(1),
	scopedEmbedToken: z.string().min(20).max(2048),
	incrementExecutions: z.number().int().min(0).max(10000).default(1),
	status: z.enum(['active', 'suspended', 'revoked']).optional(),
});

export type CreateEmbeddedIpaasInput = z.infer<typeof CreateEmbeddedIpaasSchema>;
export type UpdateEmbeddedIpaasInput = z.infer<typeof UpdateEmbeddedIpaasSchema>;

export interface EncryptedOAuthToken {
	readonly ivHex: string;
	readonly authTagHex: string;
	readonly ciphertextHex: string;
}

export interface EmbeddedIpaasPayload {
	hostApp: 'r26_twenty' | 'r21_chatwoot' | 'r22_formbricks' | 'isv_custom';
	brandName: string;
	allowedOrigins: string[];
	oauthProvider: string;
	encryptedOAuthToken: EncryptedOAuthToken;
	scopedEmbedToken: string;
	monthlyQuota: number;
	usedExecutions: number;
	status: 'active' | 'suspended' | 'revoked';
	dagNodes: string[];
	dagEdges: Array<{ from: string; to: string }>;
	reactEmbedSnippet: string;
	reactSnippetLines: number;
	auditDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

interface ScopedEmbedJwtClaims {
	tenantId: string;
	hostApp: string;
	oauthProvider: string;
	iat: number;
}

function assertAcyclicDag(
	nodes: readonly string[],
	edges: ReadonlyArray<{ from: string; to: string }>,
): void {
	const nodeSet = new Set<string>(nodes);
	for (const edge of edges) {
		nodeSet.add(edge.from);
		nodeSet.add(edge.to);
	}

	const inDegree = new Map<string, number>();
	const adjacency = new Map<string, string[]>();
	for (const node of nodeSet) {
		inDegree.set(node, 0);
		adjacency.set(node, []);
	}

	for (const edge of edges) {
		const neighbors = adjacency.get(edge.from);
		if (neighbors) {
			neighbors.push(edge.to);
		}
		inDegree.set(edge.to, (inDegree.get(edge.to) ?? 0) + 1);
	}

	const queue: string[] = [];
	for (const [node, degree] of inDegree.entries()) {
		if (degree === 0) {
			queue.push(node);
		}
	}

	let visitedCount = 0;
	while (queue.length > 0) {
		const current = queue.shift();
		if (current === undefined) {
			break;
		}
		visitedCount += 1;
		const neighbors = adjacency.get(current) ?? [];
		for (const neighbor of neighbors) {
			const nextDegree = (inDegree.get(neighbor) ?? 0) - 1;
			inDegree.set(neighbor, nextDegree);
			if (nextDegree === 0) {
				queue.push(neighbor);
			}
		}
	}

	if (visitedCount !== nodeSet.size) {
		throw new EmbeddedIpaasError(
			400,
			'EMBEDDED_DAG_CYCLE_DETECTED',
			'Workflow DAG contains a cycle and cannot be embedded.',
		);
	}
}

function encryptOAuthToken(plaintext: string, encryptionKey: Buffer): EncryptedOAuthToken {
	const iv = randomBytes(12);
	const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv);
	const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
	const authTag = cipher.getAuthTag();
	return {
		ivHex: iv.toString('hex'),
		authTagHex: authTag.toString('hex'),
		ciphertextHex: encrypted.toString('hex'),
	};
}

function issueScopedEmbedJwt(claims: ScopedEmbedJwtClaims, signingSecret: string): string {
	const headerB64 = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' }), 'utf8').toString(
		'base64url',
	);
	const claimsB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
	const signatureB64 = createHmac('sha256', signingSecret)
		.update(`${headerB64}.${claimsB64}`)
		.digest('base64url');
	return `${headerB64}.${claimsB64}.${signatureB64}`;
}

function verifyScopedEmbedJwt(
	token: string,
	expectedTenantId: string,
	signingSecret: string,
): ScopedEmbedJwtClaims {
	const parts = token.split('.');
	if (parts.length !== 3) {
		throw new EmbeddedIpaasError(
			403,
			'EMBEDDED_CROSS_TENANT_FORBIDDEN',
			'Invalid scoped embed token format.',
		);
	}
	const [headerB64, claimsB64, providedSigB64] = parts;
	const expectedSigB64 = createHmac('sha256', signingSecret)
		.update(`${headerB64}.${claimsB64}`)
		.digest('base64url');

	const expectedBuf = Buffer.from(expectedSigB64, 'utf8');
	const providedBuf = Buffer.from(providedSigB64, 'utf8');
	if (expectedBuf.length !== providedBuf.length || !timingSafeEqual(expectedBuf, providedBuf)) {
		throw new EmbeddedIpaasError(
			403,
			'EMBEDDED_CROSS_TENANT_FORBIDDEN',
			'Scoped embed token signature verification failed.',
		);
	}

	let parsed: unknown;
	try {
		parsed = JSON.parse(Buffer.from(claimsB64, 'base64url').toString('utf8'));
	} catch {
		throw new EmbeddedIpaasError(
			403,
			'EMBEDDED_CROSS_TENANT_FORBIDDEN',
			'Scoped embed token claims could not be decoded.',
		);
	}

	if (
		typeof parsed !== 'object' ||
		parsed === null ||
		typeof (parsed as Record<string, unknown>).tenantId !== 'string' ||
		typeof (parsed as Record<string, unknown>).hostApp !== 'string'
	) {
		throw new EmbeddedIpaasError(
			403,
			'EMBEDDED_CROSS_TENANT_FORBIDDEN',
			'Scoped embed token claims are missing required bindings.',
		);
	}

	const claims = parsed as ScopedEmbedJwtClaims;
	if (claims.tenantId !== expectedTenantId) {
		throw new EmbeddedIpaasError(
			403,
			'EMBEDDED_CROSS_TENANT_FORBIDDEN',
			'Scoped embed token tenant binding does not match request tenant.',
		);
	}

	return claims;
}

function buildReactEmbedSnippet(params: {
	brandName: string;
	hostApp: string;
	scopedEmbedToken: string;
	allowedOrigin: string;
}): { snippet: string; lineCount: number } {
	const lines = [
		"import { KestrelEmbed } from '@kestrel/embed-sdk';",
		'',
		'export function EmbeddedAutomation() {',
		'  return (',
		'    <KestrelEmbed',
		`      brandName=${JSON.stringify(params.brandName)}`,
		`      hostApp=${JSON.stringify(params.hostApp)}`,
		`      origin=${JSON.stringify(params.allowedOrigin)}`,
		`      token=${JSON.stringify(params.scopedEmbedToken)}`,
		'    />',
		'  );',
		'}',
	];
	return {
		snippet: lines.join('\n'),
		lineCount: lines.length,
	};
}

export class EmbeddedIpaasService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch11FeatureRepository<EmbeddedIpaasPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly encryptionKey: Buffer,
	) {
		if (!signingSecret || signingSecret.length < 16) {
			throw new EmbeddedIpaasError(
				500,
				'EMBEDDED_SIGNING_SECRET_INVALID',
				'signingSecret must be at least 16 characters.',
			);
		}
		if (encryptionKey.length !== 32) {
			throw new EmbeddedIpaasError(
				500,
				'EMBEDDED_ENCRYPTION_KEY_INVALID',
				'encryptionKey must be exactly 32 bytes for AES-256-GCM.',
			);
		}
	}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateEmbeddedIpaasInput,
	): Promise<{
		record: FeatureStateRow<EmbeddedIpaasPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateEmbeddedIpaasSchema.parse(rawInput);

		assertAcyclicDag(input.dagNodes, input.dagEdges);

		if (input.usedExecutions >= input.monthlyQuota) {
			throw new EmbeddedIpaasError(
				429,
				'EMBEDDED_QUOTA_EXCEEDED',
				`Used executions (${input.usedExecutions}) have reached monthly quota (${input.monthlyQuota}).`,
			);
		}

		const encryptedOAuthToken = encryptOAuthToken(input.oauthAccessToken, this.encryptionKey);
		const scopedEmbedToken = issueScopedEmbedJwt(
			{
				tenantId: principal.tenantId,
				hostApp: input.hostApp,
				oauthProvider: input.oauthProvider,
				iat: Math.floor(Date.now() / 1000),
			},
			this.signingSecret,
		);
		const { snippet: reactEmbedSnippet, lineCount: reactSnippetLines } = buildReactEmbedSnippet({
			brandName: input.brandName,
			hostApp: input.hostApp,
			scopedEmbedToken,
			allowedOrigin: input.allowedOrigins[0],
		});

		const { result: createResult, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				const auditDigestSha256 = sha256Canonical({
					tenantId: principal.tenantId,
					hostApp: input.hostApp,
					brandName: input.brandName,
					allowedOrigins: input.allowedOrigins,
					oauthProvider: input.oauthProvider,
					monthlyQuota: input.monthlyQuota,
					usedExecutions: input.usedExecutions,
					dagNodes: input.dagNodes,
					dagEdges: input.dagEdges,
				});

				const cloudEvent = buildCloudEventEnvelope({
					type: EMBEDDED_IPAAS_EVENT_TYPE,
					source: `/nrj8n/embedded-ipaas/${input.hostApp}`,
					subject: input.brandName,
					tenantId: principal.tenantId,
					data: {
						hostApp: input.hostApp,
						brandName: input.brandName,
						oauthProvider: input.oauthProvider,
						monthlyQuota: input.monthlyQuota,
						usedExecutions: input.usedExecutions,
						reactSnippetLines,
						status: 'active',
					},
				});

				const payload: EmbeddedIpaasPayload = {
					hostApp: input.hostApp,
					brandName: input.brandName,
					allowedOrigins: input.allowedOrigins,
					oauthProvider: input.oauthProvider,
					encryptedOAuthToken,
					scopedEmbedToken,
					monthlyQuota: input.monthlyQuota,
					usedExecutions: input.usedExecutions,
					status: 'active',
					dagNodes: input.dagNodes,
					dagEdges: input.dagEdges,
					reactEmbedSnippet,
					reactSnippetLines,
					auditDigestSha256,
					degradedFallbackUsed: false,
					cloudEvent,
				};

				return await this.repo.createIdempotent({
					tenantId: principal.tenantId,
					idempotencyKey,
					payload,
					createdBy: principal.actorId,
				});
			},
			async () => {
				throw new EmbeddedIpaasError(
					503,
					'EMBEDDED_IPAAS_CIRCUIT_OPEN',
					'Embedded iPaaS repository is temporarily unavailable.',
				);
			},
		);

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (!createResult.deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F55',
				entityId: createResult.row.id,
				action: 'create',
				latencyMs,
			});
		}

		const record = degradedFallbackUsed
			? {
					...createResult.row,
					payload: { ...createResult.row.payload, degradedFallbackUsed: true },
				}
			: createResult.row;

		return { record, deduplicated: createResult.deduplicated, latencyMs };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<EmbeddedIpaasPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<EmbeddedIpaasPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateEmbeddedIpaasInput,
	): Promise<{ record: FeatureStateRow<EmbeddedIpaasPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateEmbeddedIpaasSchema.parse(rawInput);

		verifyScopedEmbedJwt(input.scopedEmbedToken, principal.tenantId, this.signingSecret);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextUsedExecutions = existing.payload.usedExecutions + input.incrementExecutions;
		if (nextUsedExecutions > existing.payload.monthlyQuota) {
			throw new EmbeddedIpaasError(
				429,
				'EMBEDDED_QUOTA_EXCEEDED',
				`Execution increment would exceed monthly quota (${existing.payload.monthlyQuota}).`,
			);
		}

		const nextStatus = input.status ?? existing.payload.status;

		const { result: updated } = await this.circuitBreaker.execute(
			async () => {
				const nextPayload: EmbeddedIpaasPayload = {
					...existing.payload,
					usedExecutions: nextUsedExecutions,
					status: nextStatus,
					auditDigestSha256: sha256Canonical({
						prev: existing.payload.auditDigestSha256,
						usedExecutions: nextUsedExecutions,
						status: nextStatus,
					}),
					cloudEvent: buildCloudEventEnvelope({
						type: EMBEDDED_IPAAS_EVENT_TYPE,
						source: `/nrj8n/embedded-ipaas/${existing.payload.hostApp}`,
						subject: id,
						tenantId: principal.tenantId,
						data: {
							hostApp: existing.payload.hostApp,
							brandName: existing.payload.brandName,
							usedExecutions: nextUsedExecutions,
							monthlyQuota: existing.payload.monthlyQuota,
							status: nextStatus,
						},
					}),
				};

				return await this.repo.updateWithOptimisticLock({
					tenantId: principal.tenantId,
					id,
					expectedVersion: input.version,
					payload: nextPayload,
				});
			},
			async () => {
				throw new EmbeddedIpaasError(
					503,
					'EMBEDDED_IPAAS_CIRCUIT_OPEN',
					'Embedded iPaaS repository is temporarily unavailable.',
				);
			},
		);

		if (!updated) {
			return null;
		}

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F55',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async remove(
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
				featureId: 'R03-F55',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}

	formatSseSnapshot(records: ReadonlyArray<FeatureStateRow<EmbeddedIpaasPayload>>): string {
		const snapshot = {
			count: records.length,
			items: records.map((row) => ({
				id: row.id,
				tenantId: row.tenantId,
				version: row.version,
				hostApp: row.payload.hostApp,
				brandName: row.payload.brandName,
				status: row.payload.status,
				monthlyQuota: row.payload.monthlyQuota,
				usedExecutions: row.payload.usedExecutions,
				reactSnippetLines: row.payload.reactSnippetLines,
				updatedAt: row.updatedAt,
			})),
		};
		return `event: embedded-ipaas-snapshot\ndata: ${JSON.stringify(snapshot)}\n\n`;
	}
}
