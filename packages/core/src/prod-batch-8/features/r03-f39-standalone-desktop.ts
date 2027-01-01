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
import type { PostgresBatch8FeatureRepository } from '../db/batch8-postgres-repository';

export const STANDALONE_DESKTOP_EVENT_TYPE = 'com.kestrel.r03.standalone_desktop_application.v1';

const DESKTOP_SHELL_CONTRACT = 'contracts.desktop.shell.v1';
const DESKTOP_IPC_NAMESPACE = 'invoke://local/standalone_desktop_app_n8n_local_automation_stud';

export class StandaloneDesktopError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'StandaloneDesktopError';
	}
}

export const CreateDesktopSyncSchema = z.object({
	deviceId: z.string().min(3).max(128),
	osTarget: z.enum(['windows-11', 'macos-14', 'ubuntu-24.04']),
	lastSeq: z.number().int().min(0),
	pendingOpsCount: z.number().int().min(0).max(10000).default(0),
	tlsPinSha256: z.string().regex(/^[a-f0-9]{64}$/, 'Expected 64-char SHA-256 TLS 1.3 pin'),
	keychainBacked: z.boolean().default(true),
	airGappedLocalMode: z.boolean().default(false),
	coldLaunchMs: z.number().min(50).max(10000).default(850),
	idleRamMb: z.number().min(20).max(2048).default(132),
});

export const UpdateDesktopSyncSchema = z.object({
	version: z.number().int().min(1),
	lastSeq: z.number().int().min(0),
	pendingOpsCount: z.number().int().min(0).max(10000).optional(),
	airGappedLocalMode: z.boolean().optional(),
});

export type CreateDesktopSyncInput = z.infer<typeof CreateDesktopSyncSchema>;
export type UpdateDesktopSyncInput = z.infer<typeof UpdateDesktopSyncSchema>;

export interface DesktopSyncPayload {
	deviceId: string;
	osTarget: 'windows-11' | 'macos-14' | 'ubuntu-24.04';
	lastSeq: number;
	pendingOpsCount: number;
	tlsPinSha256: string;
	keychainBacked: boolean;
	airGappedLocalMode: boolean;
	coldLaunchMs: number;
	idleRamMb: number;
	slaTargetMet: boolean;
	desktopShellContract: typeof DESKTOP_SHELL_CONTRACT;
	ipcNamespace: typeof DESKTOP_IPC_NAMESPACE;
	syncStatus: 'reconciled' | 'offline-local-queued';
	stateSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class StandaloneDesktopService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch8FeatureRepository<DesktopSyncPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly syncDeltaFn?: (params: {
			deviceId: string;
			lastSeq: number;
		}) => Promise<{ reconciled: boolean }>,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateDesktopSyncInput,
	): Promise<{
		record: FeatureStateRow<DesktopSyncPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateDesktopSyncSchema.parse(rawInput);

		if (input.keychainBacked !== true) {
			throw new StandaloneDesktopError(
				400,
				'HARDWARE_KEYCHAIN_REQUIRED',
				'Standalone desktop sync requires a hardware-backed OS keychain.',
			);
		}

		const { result: syncOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			reconciled: boolean;
			syncStatus: 'reconciled' | 'offline-local-queued';
		}>(
			async () => {
				if (input.airGappedLocalMode) {
					return { reconciled: false, syncStatus: 'offline-local-queued' };
				}
				if (this.syncDeltaFn) {
					const res = await this.syncDeltaFn({
						deviceId: input.deviceId,
						lastSeq: input.lastSeq,
					});
					return {
						reconciled: res.reconciled,
						syncStatus: res.reconciled ? 'reconciled' : 'offline-local-queued',
					};
				}
				return { reconciled: true, syncStatus: 'reconciled' };
			},
			() => ({
				reconciled: false,
				syncStatus: 'offline-local-queued',
			}),
		);

		const slaTargetMet = input.coldLaunchMs < 1500 && input.idleRamMb < 180;
		const stateSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			deviceId: input.deviceId,
			osTarget: input.osTarget,
			lastSeq: input.lastSeq,
			pendingOpsCount: input.pendingOpsCount,
			tlsPinSha256: input.tlsPinSha256,
			airGappedLocalMode: input.airGappedLocalMode,
			desktopShellContract: DESKTOP_SHELL_CONTRACT,
			ipcNamespace: DESKTOP_IPC_NAMESPACE,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: STANDALONE_DESKTOP_EVENT_TYPE,
			source: '/nrj8n/desktop/standalone-app',
			subject: `${input.osTarget}:${input.deviceId}`,
			tenantId: principal.tenantId,
			data: {
				deviceId: input.deviceId,
				osTarget: input.osTarget,
				lastSeq: input.lastSeq,
				syncStatus: syncOutcome.syncStatus,
				reconciled: syncOutcome.reconciled,
				slaTargetMet,
				degradedFallbackUsed,
				desktopShellContract: DESKTOP_SHELL_CONTRACT,
				ipcNamespace: DESKTOP_IPC_NAMESPACE,
			},
		});

		const payload: DesktopSyncPayload = {
			deviceId: input.deviceId,
			osTarget: input.osTarget,
			lastSeq: input.lastSeq,
			pendingOpsCount: input.pendingOpsCount,
			tlsPinSha256: input.tlsPinSha256,
			keychainBacked: input.keychainBacked,
			airGappedLocalMode: input.airGappedLocalMode,
			coldLaunchMs: input.coldLaunchMs,
			idleRamMb: input.idleRamMb,
			slaTargetMet,
			desktopShellContract: DESKTOP_SHELL_CONTRACT,
			ipcNamespace: DESKTOP_IPC_NAMESPACE,
			syncStatus: syncOutcome.syncStatus,
			stateSha256,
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
				featureId: 'R03-F39',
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
	): Promise<ReadonlyArray<FeatureStateRow<DesktopSyncPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<DesktopSyncPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateDesktopSyncInput,
	): Promise<{ record: FeatureStateRow<DesktopSyncPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateDesktopSyncSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		if (input.lastSeq < existing.payload.lastSeq) {
			throw new StandaloneDesktopError(
				409,
				'DESKTOP_SYNC_SEQ_REGRESSION',
				`Desktop sync sequence ${input.lastSeq} cannot regress below ${existing.payload.lastSeq}.`,
			);
		}

		const nextPendingOpsCount = input.pendingOpsCount ?? existing.payload.pendingOpsCount;
		const nextAirGappedLocalMode = input.airGappedLocalMode ?? existing.payload.airGappedLocalMode;

		const { result: syncOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			reconciled: boolean;
			syncStatus: 'reconciled' | 'offline-local-queued';
		}>(
			async () => {
				if (nextAirGappedLocalMode) {
					return { reconciled: false, syncStatus: 'offline-local-queued' };
				}
				if (this.syncDeltaFn) {
					const res = await this.syncDeltaFn({
						deviceId: existing.payload.deviceId,
						lastSeq: input.lastSeq,
					});
					return {
						reconciled: res.reconciled,
						syncStatus: res.reconciled ? 'reconciled' : 'offline-local-queued',
					};
				}
				return { reconciled: true, syncStatus: 'reconciled' };
			},
			() => ({
				reconciled: false,
				syncStatus: 'offline-local-queued',
			}),
		);

		const nextPayload: DesktopSyncPayload = {
			...existing.payload,
			lastSeq: input.lastSeq,
			pendingOpsCount: nextPendingOpsCount,
			airGappedLocalMode: nextAirGappedLocalMode,
			syncStatus: syncOutcome.syncStatus,
			degradedFallbackUsed,
			stateSha256: sha256Canonical({
				tenantId: principal.tenantId,
				deviceId: existing.payload.deviceId,
				osTarget: existing.payload.osTarget,
				lastSeq: input.lastSeq,
				pendingOpsCount: nextPendingOpsCount,
				tlsPinSha256: existing.payload.tlsPinSha256,
				airGappedLocalMode: nextAirGappedLocalMode,
				desktopShellContract: DESKTOP_SHELL_CONTRACT,
				ipcNamespace: DESKTOP_IPC_NAMESPACE,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: STANDALONE_DESKTOP_EVENT_TYPE,
				source: '/nrj8n/desktop/standalone-app',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					deviceId: existing.payload.deviceId,
					lastSeq: input.lastSeq,
					pendingOpsCount: nextPendingOpsCount,
					airGappedLocalMode: nextAirGappedLocalMode,
					syncStatus: syncOutcome.syncStatus,
					reconciled: syncOutcome.reconciled,
					degradedFallbackUsed,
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
			featureId: 'R03-F39',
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
				featureId: 'R03-F39',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
