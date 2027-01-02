import { randomUUID, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
	type MutationResult,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { buildCloudEventEnvelope } from '../../prod-batch-1/shared/resilience-and-crypto';
import {
	sandboxDigest,
	validateSandboxProfile,
	verifySandboxReceipt,
	type SandboxProfile,
	type SandboxExecutionReceipt,
	type SandboxRuntime,
} from './r03-f45-sandbox-protocol';
export const CODE_SANDBOX_EVENT_TYPE =
	'com.kestrel.r03.wasmtime_gvisor_isolated_multi_tenant_code_nodes.v1';
const Topic = 'nrj8n.f45.execute',
	Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
export const CreateCodeSandboxSchema = z
	.object({
		workspaceId: Ref,
		workflowRef: Ref,
		nodeRef: Ref,
		profileRef: Ref,
		inputRef: Ref,
		inputDigest: Hex,
	})
	.strict();
export const UpdateCodeSandboxSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('terminate') })
	.strict();
type P = { tenantId: string; actorId: string };
type Request = z.infer<typeof CreateCodeSandboxSchema>;
type Signed = { receipt: SandboxExecutionReceipt; signature: string };
type Lookup = { state: 'absent' | 'unknown' } | ({ state: 'found' } & Signed);
export interface SandboxAuthority {
	authorize(
		p: P,
		scope: { workspaceId: string; workflowRef: string; nodeRef: string; profileRef: string },
		action: 'create' | 'read' | 'terminate',
	): Promise<boolean>;
	resolveProfile(p: P, input: Request): Promise<SandboxProfile | null>;
	authorizeWorker(p: P, profile?: SandboxProfile): Promise<boolean>;
	/** A native provider must enforce the exact scoped artifact/input digests,
	 * runtime image, fresh isolated session, memory/CPU/wall limits and no host
	 * filesystem/network capabilities. Only trusted attested receipt keys count. */
	lookup(p: P, profile: SandboxProfile, operationId: string, signal: AbortSignal): Promise<Lookup>;
	canExecuteIdempotently(
		p: P,
		profile: SandboxProfile,
		operationId: string,
		signal: AbortSignal,
	): Promise<boolean>;
	execute(
		p: P,
		profile: SandboxProfile,
		operationId: string,
		inputRef: string,
		inputDigest: string,
		signal: AbortSignal,
	): Promise<Signed>;
	resolveSigner(
		p: P,
		runtime: SandboxRuntime,
		imageDigest: string,
		keyId: string,
		signal: AbortSignal,
	): Promise<KeyObject | null>;
	authorizeExecution(
		p: P,
		profile: SandboxProfile,
		inputRef: string,
		inputDigest: string,
	): Promise<boolean>;
}
export class CodeSandboxError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CodeSandboxError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new CodeSandboxError(status, code, message);
const json = (v: unknown) => JSON.parse(canonicalNrj8nJson(v)) as Nrj8nJson;
type Row = {
	id: string;
	actor_id: string;
	workspace_id: string;
	profile: SandboxProfile;
	profile_digest: string;
	operation_id: string;
	input_ref: string;
	input_digest: string;
	state: 'queued' | 'terminate_requested' | 'completed' | 'trapped' | 'terminated';
	version: number;
	receipt: SandboxExecutionReceipt | null;
	signature: string | null;
	reason: string | null;
};
export class CodeSandboxService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly tx: Nrj8nMutationCoordinator,
		private readonly authority: SandboxAuthority,
	) {}
	private async allow(
		p: P,
		scope: { workspaceId: string; workflowRef: string; nodeRef: string; profileRef: string },
		action: 'create' | 'read' | 'terminate',
	) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!(await this.authority.authorize(p, scope, action)))
			throw fail('SANDBOX_ACCESS_DENIED', 'Sandbox scope denied.', 403);
	}
	private async row(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
		const table = qualifyNrj8nTable(db, 'nrj8n_isolated_code_sandboxes_f45'),
			r = (
				await db.query<Row>(
					`SELECT * FROM ${table} WHERE tenant_id=$1 AND id=$2 ${lock ? 'FOR UPDATE' : ''}`,
					[tenantId, id],
				)
			).rows[0];
		if (
			!r ||
			r.profile.tenantId !== tenantId ||
			r.profile.workspaceId !== r.workspace_id ||
			sandboxDigest(r.profile) !== r.profile_digest
		)
			throw fail('SANDBOX_NOT_FOUND', 'Sandbox execution unavailable.', 404);
		validateSandboxProfile(r.profile);
		return r;
	}
	private async event(
		db: SqlQueryExecutor,
		p: P,
		id: string,
		kind: string,
		data: Nrj8nJson,
		started: number,
	) {
		const event = buildCloudEventEnvelope({
			type: CODE_SANDBOX_EVENT_TYPE,
			source: '/nrj8n/runtime/code-sandboxes',
			subject: id,
			tenantId: p.tenantId,
			data: { kind, detail: data },
		});
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: 'f45:' + id + ':' + kind,
			topic: CODE_SANDBOX_EVENT_TYPE,
			payload: json(event),
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F45',
			entityId: id,
			action: kind,
			latencyMs: Math.max(0, Date.now() - started),
		});
	}
	async create(
		p: P,
		idempotencyKey: string,
		raw: unknown,
	): Promise<MutationResult<{ id: string; operationId: string; state: 'queued' }>> {
		const i = CreateCodeSandboxSchema.parse(raw);
		await this.allow(p, i, 'create');
		const profile = await this.authority.resolveProfile(p, i);
		if (!profile)
			throw fail('SANDBOX_PROFILE_DENIED', 'Native isolated runtime profile unavailable.', 503);
		validateSandboxProfile(profile);
		if (
			profile.tenantId !== p.tenantId ||
			profile.workspaceId !== i.workspaceId ||
			profile.workflowRef !== i.workflowRef ||
			profile.nodeRef !== i.nodeRef ||
			profile.profileRef !== i.profileRef
		)
			throw fail('SANDBOX_PROFILE_DENIED', 'Native runtime profile scope mismatch.', 403);
		if (!(await this.authority.authorizeExecution(p, profile, i.inputRef, i.inputDigest)))
			throw fail('SANDBOX_INPUT_DENIED', 'Native source or input scope denied.', 403);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f45.create',
				idempotencyKey,
				request: json(i),
			},
			async (db) => {
				const started = Date.now(),
					id = randomUUID(),
					profileDigest = sandboxDigest(profile),
					operationId = sandboxDigest([p.tenantId, p.actorId, id, profileDigest, i.inputDigest]),
					table = qualifyNrj8nTable(db, 'nrj8n_isolated_code_sandboxes_f45');
				await db.query(
					`INSERT INTO ${table}(tenant_id,id,actor_id,workspace_id,profile,profile_digest,operation_id,input_ref,input_digest,state,version) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,'queued',1)`,
					[
						p.tenantId,
						id,
						p.actorId,
						i.workspaceId,
						canonicalNrj8nJson(profile),
						profileDigest,
						operationId,
						i.inputRef,
						i.inputDigest,
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f45:execute:' + operationId,
					topic: Topic,
					payload: { id },
				});
				await this.event(
					db,
					p,
					id,
					'execution_queued',
					{ operationId, profileDigest, runtime: profile.runtime },
					started,
				);
				return { id, operationId, state: 'queued' };
			},
		);
	}
	async getById(p: P, id: string) {
		Id.parse(id);
		const r = await this.row(this.db, p.tenantId, id);
		await this.allow(p, r.profile, 'read');
		if (r.actor_id !== p.actorId)
			throw fail('SANDBOX_NOT_FOUND', 'Sandbox execution unavailable.', 404);
		return {
			id,
			state: r.state,
			version: r.version,
			runtime: r.profile.runtime,
			operationId: r.operation_id,
			receipt: r.receipt,
			reason: r.reason,
			providerEvidencePending:
				r.receipt === null && ['queued', 'terminate_requested'].includes(r.state),
			coldStartTargetMet:
				r.receipt?.coldStartMs === null || r.receipt === null
					? null
					: r.receipt.coldStartMs < (r.profile.runtime === 'wasmtime' ? 25 : 400),
		};
	}
	async update(
		p: P,
		id: string,
		key: string,
		raw: unknown,
	): Promise<MutationResult<{ id: string; version: number; state: 'terminate_requested' }>> {
		Id.parse(id);
		const i = UpdateCodeSandboxSchema.parse(raw),
			r = await this.row(this.db, p.tenantId, id);
		await this.allow(p, r.profile, 'terminate');
		if (r.actor_id !== p.actorId)
			throw fail('SANDBOX_NOT_FOUND', 'Sandbox execution unavailable.', 404);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f45.terminate',
				idempotencyKey: key,
				request: { id, ...i },
			},
			async (db) => {
				const started = Date.now(),
					current = await this.row(db, p.tenantId, id, true);
				if (current.version !== i.version || current.state !== 'queued')
					throw fail('SANDBOX_VERSION_CONFLICT', 'Sandbox state changed.');
				await db.query(
					`UPDATE ${qualifyNrj8nTable(db, 'nrj8n_isolated_code_sandboxes_f45')} SET state='terminate_requested',version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id],
				);
				await this.event(db, p, id, 'termination_requested', {}, started);
				return { id, version: i.version + 1, state: 'terminate_requested' };
			},
		);
	}
	private async execute(
		worker: P,
		r: Row,
		signal: AbortSignal,
	): Promise<{ receipt: Signed | null; reason: string | null }> {
		const existing = await this.authority.lookup(worker, r.profile, r.operation_id, signal);
		if (existing.state === 'unknown')
			throw fail(
				'SANDBOX_OUTCOME_UNKNOWN',
				'Native execution outcome unknown; no blind re-execution.',
				503,
			);
		if (existing.state === 'found') return { receipt: existing, reason: null };
		const latest = await this.row(this.db, worker.tenantId, r.id);
		if (latest.state === 'terminate_requested')
			return { receipt: null, reason: 'terminated_before_execution' };
		if (
			!(await this.authority.authorizeExecution(
				{ tenantId: worker.tenantId, actorId: r.actor_id },
				r.profile,
				r.input_ref,
				r.input_digest,
			))
		)
			return { receipt: null, reason: 'authorization_revoked' };
		if (
			!Object.is(
				await this.authority.canExecuteIdempotently(worker, r.profile, r.operation_id, signal),
				true,
			)
		)
			throw fail(
				'SANDBOX_PROVIDER_UNAVAILABLE',
				'No safe attested runtime available; execution remains queued.',
				503,
			);
		if (signal.aborted)
			throw fail('SANDBOX_PROVIDER_UNAVAILABLE', 'Native sandbox deadline exceeded.', 503);
		return {
			receipt: await this.authority.execute(
				worker,
				r.profile,
				r.operation_id,
				r.input_ref,
				r.input_digest,
				signal,
			),
			reason: null,
		};
	}
	async executeNext(worker: P) {
		Ref.parse(worker.tenantId);
		Ref.parse(worker.actorId);
		if (!(await this.authority.authorizeWorker(worker)))
			throw fail('SANDBOX_WORKER_DENIED', 'Native sandbox worker denied.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(worker.tenantId, 1, 90, Topic);
		if (!claim) return null;
		const abort = new AbortController();
		let timer: ReturnType<typeof setTimeout> | undefined;
		try {
			const { id } = z.object({ id: Id }).strict().parse(claim.payload),
				r = await this.row(this.db, worker.tenantId, id);
			if (!(await this.authority.authorizeWorker(worker, r.profile)))
				throw fail('SANDBOX_WORKER_DENIED', 'Native workspace worker denied.', 403);
			if (!['queued', 'terminate_requested'].includes(r.state)) {
				await box.complete(worker.tenantId, claim.id, claim.leaseId);
				return { id, state: r.state };
			}
			const result = await Promise.race([
				(async () => {
					const resolved = await this.execute(worker, r, abort.signal);
					const signed = resolved.receipt;
					if (signed) {
						const signer = await this.authority.resolveSigner(
							worker,
							r.profile.runtime,
							r.profile.runtimeImageDigest,
							signed.receipt.keyId,
							abort.signal,
						);
						if (!signer)
							throw fail(
								'SANDBOX_SIGNER_DENIED',
								'Trusted isolation receipt signer unavailable.',
								403,
							);
						verifySandboxReceipt(
							signed.receipt,
							r.profile,
							r.operation_id,
							r.input_digest,
							signed.signature,
							signer,
						);
					}
					return resolved;
				})(),
				new Promise<never>((_, reject) => {
					timer = setTimeout(() => {
						abort.abort();
						reject(
							fail('SANDBOX_OUTCOME_UNKNOWN', 'Runtime deadline; outcome must be recovered.', 503),
						);
					}, r.profile.wallMs + 5000);
				}),
			]);
			const signed = result.receipt;
			const state = signed ? signed.receipt.outcome : 'terminated';
			const answer = await this.tx.execute(
				{
					tenantId: worker.tenantId,
					actorId: worker.actorId,
					operation: 'f45.settle',
					idempotencyKey: sandboxDigest([claim.id, claim.leaseId]),
					request: json({ id, state, signed, reason: result.reason }),
				},
				async (db) => {
					const started = Date.now(),
						current = await this.row(db, worker.tenantId, id, true);
					if (
						!['queued', 'terminate_requested'].includes(current.state) ||
						current.operation_id !== r.operation_id ||
						!(await new PostgresNrj8nOutbox(db).complete(worker.tenantId, claim.id, claim.leaseId))
					)
						throw fail('SANDBOX_LEASE_LOST', 'Sandbox execution lease changed.');
					await db.query(
						`UPDATE ${qualifyNrj8nTable(db, 'nrj8n_isolated_code_sandboxes_f45')} SET state=$3,version=version+1,receipt=$4::jsonb,signature=$5,reason=$6 WHERE tenant_id=$1 AND id=$2`,
						[
							worker.tenantId,
							id,
							state,
							signed ? canonicalNrj8nJson(signed.receipt) : null,
							signed?.signature ?? null,
							result.reason,
						],
					);
					await this.event(
						db,
						worker,
						id,
						'execution_' + state,
						{
							operationId: r.operation_id,
							receiptDigest: signed ? sandboxDigest(signed.receipt) : null,
							reason: result.reason,
						},
						started,
					);
					return { id, state };
				},
			);
			return answer.result;
		} catch (error) {
			await box.retry(
				worker.tenantId,
				claim.id,
				claim.leaseId,
				Math.min(300, 2 ** Math.min(claim.attempts, 8)),
			);
			throw error;
		} finally {
			if (timer !== undefined) clearTimeout(timer);
			abort.abort();
		}
	}
}
