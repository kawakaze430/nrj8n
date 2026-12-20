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
import type { PostgresBatch15FeatureRepository } from '../db/batch15-postgres-repository';

export const ERP_LEDGER_SYNC_EVENT_TYPE =
	'com.kestrel.r03.bidirectional_erp_accounting_idempotent_ledger_sync_kit.v1';

export class ErpLedgerSyncError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'ErpLedgerSyncError';
	}
}

export const LedgerEntryLineSchema = z.object({
	accountCode: z.string().min(2).max(32),
	debitCents: z.number().int().min(0),
	creditCents: z.number().int().min(0),
	currency: z.string().length(3).default('USD'),
});

export const CreateErpLedgerSyncSchema = z.object({
	erpSystem: z.enum(['netsuite', 'xero', 'quickbooks', 'stripe', 'r20_invoice_ninja']),
	externalInvoiceId: z.string().min(3).max(128),
	direction: z.enum(['inbound', 'outbound', 'bidirectional']).default('bidirectional'),
	lines: z.array(LedgerEntryLineSchema).min(2).max(100),
});

export const UpdateErpLedgerSyncSchema = z.object({
	version: z.number().int().min(1),
	syncStatus: z.enum(['reconciled', 'discrepancy_alert', 'posted', 'archived']),
	discrepancyNote: z.string().max(256).optional(),
});

export type CreateErpLedgerSyncInput = z.infer<typeof CreateErpLedgerSyncSchema>;
export type UpdateErpLedgerSyncInput = z.infer<typeof UpdateErpLedgerSyncSchema>;

export interface ErpLedgerSyncPayload {
	erpSystem: 'netsuite' | 'xero' | 'quickbooks' | 'stripe' | 'r20_invoice_ninja';
	externalInvoiceId: string;
	direction: 'inbound' | 'outbound' | 'bidirectional';
	lines: Array<z.infer<typeof LedgerEntryLineSchema>>;
	totalDebitCents: number;
	totalCreditCents: number;
	pennyExactBalanced: true;
	journalDigestSha256: string;
	syncStatus: 'reconciled' | 'discrepancy_alert' | 'posted' | 'archived';
	discrepancyNote: string | null;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class ErpLedgerSyncService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch15FeatureRepository<ErpLedgerSyncPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateErpLedgerSyncInput,
	): Promise<{
		record: FeatureStateRow<ErpLedgerSyncPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateErpLedgerSyncSchema.parse(rawInput);

		let totalDebitCents = 0;
		let totalCreditCents = 0;
		for (const line of input.lines) {
			totalDebitCents += line.debitCents;
			totalCreditCents += line.creditCents;
		}

		if (totalDebitCents <= 0 || totalDebitCents !== totalCreditCents) {
			throw new ErpLedgerSyncError(
				400,
				'ERP_UNBALANCED_JOURNAL_ENTRY',
				`Double-entry mismatch: debits (${totalDebitCents}c) must equal credits (${totalCreditCents}c) and be > 0.`,
			);
		}

		const journalDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			erpSystem: input.erpSystem,
			externalInvoiceId: input.externalInvoiceId,
			lines: input.lines,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: ERP_LEDGER_SYNC_EVENT_TYPE,
			source: 'urn:nrj8n:batch15:r03-f74',
			subject: input.externalInvoiceId,
			tenantId: principal.tenantId,
			data: {
				erpSystem: input.erpSystem,
				externalInvoiceId: input.externalInvoiceId,
				totalDebitCents,
				totalCreditCents,
				journalDigestSha256,
			},
		});

		const payload: ErpLedgerSyncPayload = {
			erpSystem: input.erpSystem,
			externalInvoiceId: input.externalInvoiceId,
			direction: input.direction,
			lines: input.lines,
			totalDebitCents,
			totalCreditCents,
			pennyExactBalanced: true,
			journalDigestSha256,
			syncStatus: 'reconciled',
			discrepancyNote: null,
			degradedFallbackUsed: this.circuitBreaker.getState() === 'OPEN',
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F74',
			entityId: row.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs,
		});

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		principal: { tenantId: string },
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<ErpLedgerSyncPayload>[]> {
		return await this.repo.listByTenant(principal.tenantId, limit, offset);
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<FeatureStateRow<ErpLedgerSyncPayload> | null> {
		return await this.repo.findById(principal.tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateErpLedgerSyncInput,
	): Promise<{
		record: FeatureStateRow<ErpLedgerSyncPayload> | null;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = UpdateErpLedgerSyncSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(0, Date.now() - startedAt) };
		}

		const current = existing.payload;
		const cloudEvent = buildCloudEventEnvelope({
			type: ERP_LEDGER_SYNC_EVENT_TYPE,
			source: 'urn:nrj8n:batch15:r03-f74',
			subject: current.externalInvoiceId,
			tenantId: principal.tenantId,
			data: {
				erpSystem: current.erpSystem,
				externalInvoiceId: current.externalInvoiceId,
				syncStatus: input.syncStatus,
			},
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current,
				syncStatus: input.syncStatus,
				discrepancyNote: input.discrepancyNote ?? current.discrepancyNote,
				cloudEvent,
			},
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F74',
				entityId: id,
				action: 'update',
				latencyMs,
			});
		}

		return { record: updated, latencyMs };
	}

	async delete(principal: { tenantId: string; actorId: string }, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F74',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}
