import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
import { randomUUID } from 'node:crypto';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	compileVerifiedDag,
	dagDigest,
	verifyGenerationReceipt,
	verifyDagSandboxReceipt,
	type CandidateDag,
	type OperationContract,
	type VerifiedDag,
	type GenerationBinding,
	type GenerationReceipt,
	type SandboxBinding,
	type DagSandboxReceipt,
} from './r03-f59-verified-dag';

export const NL_DAG_SYNTH_EVENT_TYPE =
	'com.kestrel.r03.natural_language_to_verified_dag_synthesizer.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Id = z.string().uuid();
const Shape = z.record(z.string(), z.enum(['string', 'number', 'integer', 'boolean', 'null']));
const Prepared = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		inputRef: Ref,
		inputDigest: Hex,
		sampleRef: Ref,
		sampleDigest: Hex,
		sampleShape: Shape,
		maskingReceipt: Ref,
		modelRef: Ref,
		registryRevision: Ref,
	})
	.strict();
export const CreateNlDagSynthSchema = z
	.object({
		workspaceId: Ref,
		prompt: z.string().trim().min(10).max(4000),
		samplePayloadJson: z.string().min(2).max(16384),
	})
	.strict();
export const UpdateNlDagSynthSchema = z
	.object({ version: z.number().int().positive(), action: z.enum(['instantiate', 'archive']) })
	.strict();
export type CreateNlDagSynthInput = z.infer<typeof CreateNlDagSynthSchema>;
export type UpdateNlDagSynthInput = z.infer<typeof UpdateNlDagSynthSchema>;
export type PreparedSynthesis = z.infer<typeof Prepared>;
type Principal = { tenantId: string; actorId: string };
type Generation = { receipt: GenerationReceipt; candidate: CandidateDag; signature: string };
type ModelLookup = { state: 'absent' } | { state: 'unknown' } | ({ state: 'found' } & Generation);
type Sandbox = { receipt: DagSandboxReceipt; signature: string };
type SandboxLookup = { state: 'absent' } | { state: 'unknown' } | ({ state: 'found' } & Sandbox);
type Row = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	prepared_json: PreparedSynthesis;
	status: 'pending_generation' | 'compiled' | 'verified' | 'failed' | 'instantiated' | 'archived';
	version: number;
	graph_json: VerifiedDag | null;
	graph_digest: string | null;
	generation_digest: string | null;
	failure_reason: string | null;
	sandbox_json: DagSandboxReceipt | null;
	sandbox_signature: string | null;
	workflow_id: string | null;
};
export interface NlDagAuthority {
	authorize(
		p: Principal,
		workspaceId: string,
		action: 'submit' | 'generate' | 'sandbox' | 'read' | 'instantiate' | 'archive',
	): Promise<boolean>;
	authorizeWorker(p: Principal, kind: 'generate' | 'sandbox'): Promise<boolean>;
	/** Local F56 DLP capture + R38 workspace model policy. Store prompt/sample
	 * only behind approved opaque refs; never pass secrets to a model service. */
	prepare(
		p: Principal,
		workspaceId: string,
		prompt: string,
		sample: Nrj8nJson,
	): Promise<PreparedSynthesis | null>;
	verifyMaskingReceipt(p: Principal, prepared: PreparedSynthesis): Promise<boolean>;
	/** Native R38 model generator or existing licensed workflow builder: stable
	 * operation identity and authoritative lookup. No caller candidate nodes. */
	lookupGeneration(p: Principal, b: GenerationBinding): Promise<ModelLookup>;
	generate(
		p: Principal,
		b: GenerationBinding,
		inputRef: string,
		sampleRef: string,
		registryRevision: string,
	): Promise<Generation>;
	resolveModelSigner(p: Principal, keyId: string): Promise<KeyObject | null>;
	readContracts(
		p: Principal,
		workspaceId: string,
		registryRevision: string,
	): Promise<OperationContract[]>;
	/** Verify local DLP, allowed native node types and output artifact safety
	 * before persisting model-supplied literals. */
	approveArtifact(p: Principal, workspaceId: string, graph: VerifiedDag): Promise<boolean>;
	lookupSandbox(p: Principal, b: SandboxBinding): Promise<SandboxLookup>;
	runSandbox(
		p: Principal,
		b: SandboxBinding,
		graph: VerifiedDag,
		sampleRef: string,
		policy: { networkDisabled: true; liveCredentialsDisabled: true; syntheticOnly: true },
	): Promise<Sandbox>;
	resolveSandboxSigner(p: Principal, keyId: string): Promise<KeyObject | null>;
	availableCredentialTypes(
		p: Principal,
		workspaceId: string,
		required: readonly string[],
	): Promise<string[] | null>;
	/** DB-only native disabled workflow creation; never auto activate/execute. */
	instantiateDisabled(
		db: SqlQueryExecutor,
		p: Principal,
		workspaceId: string,
		graph: VerifiedDag,
	): Promise<{ workflowId: string; active: false; graphDigest: string }>;
}
export class NlDagSynthesizerError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'NlDagSynthesizerError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new NlDagSynthesizerError(status, code, message);
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_verified_dag_synth_f59');
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const r = (
		await db.query<Row>(
			`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!r) throw fail('SYNTH_NOT_FOUND', 'Synthesis unavailable.', 404);
	return r;
}
function dto(r: Row) {
	return {
		id: r.id,
		workspaceId: r.workspace_id,
		status: r.status,
		version: r.version,
		graphDigest: r.graph_digest,
		generationDigest: r.generation_digest,
		failureReason: r.failure_reason,
		graph: r.graph_json,
		sandbox: r.sandbox_json
			? {
					receiptId: r.sandbox_json.receiptId,
					durationMs: r.sandbox_json.durationMs,
					externalWrites: r.sandbox_json.externalWrites,
					passed:
						r.sandbox_json.externalWrites === 0 &&
						r.sandbox_json.steps.every((s) => s.status === 'passed'),
				}
			: null,
		workflowId: r.workflow_id,
	};
}
function modelBinding(p: Principal, r: Row): GenerationBinding {
	return {
		tenantId: p.tenantId,
		workspaceId: r.workspace_id,
		runId: r.id,
		modelRef: r.prepared_json.modelRef,
		inputDigest: r.prepared_json.inputDigest,
		operationId: dagDigest([
			'f59-generate',
			p.tenantId,
			r.id,
			r.prepared_json.inputDigest,
			r.prepared_json.modelRef,
		]),
	};
}
function sandboxBinding(p: Principal, r: Row): SandboxBinding {
	if (!r.graph_digest) throw fail('SYNTH_GRAPH_MISSING', 'Verified graph unavailable.');
	return {
		tenantId: p.tenantId,
		workspaceId: r.workspace_id,
		runId: r.id,
		graphDigest: r.graph_digest,
		sampleDigest: r.prepared_json.sampleDigest,
		operationId: dagDigest(['f59-sandbox', r.id, r.graph_digest, r.prepared_json.sampleDigest]),
	};
}
export class NlDagSynthesizerService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: NlDagAuthority,
	) {}
	private async authorize(
		p: Principal,
		w: string,
		action: 'submit' | 'generate' | 'sandbox' | 'read' | 'instantiate' | 'archive',
	) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		Ref.parse(w);
		if (!Object.is(await this.authority.authorize(p, w, action), true))
			throw fail('SYNTH_ACCESS_DENIED', 'Synthesis workspace access denied.', 403);
	}
	private async missing(p: Principal, r: Row) {
		if (!r.graph_json) return [];
		const required = r.graph_json.requiredCredentialTypes,
			available = await this.authority.availableCredentialTypes(p, r.workspace_id, required);
		if (!available) return null;
		const set = new Set(available);
		return required.filter((c) => !set.has(c));
	}
	async create(p: Principal, key: string, raw: unknown) {
		const i = CreateNlDagSynthSchema.parse(raw);
		await this.authorize(p, i.workspaceId, 'submit');
		const sample = JSON.parse(i.samplePayloadJson) as Nrj8nJson;
		canonicalNrj8nJson(sample);
		const prepared = Prepared.parse(
			await this.authority.prepare(p, i.workspaceId, i.prompt, sample),
		);
		if (
			prepared.tenantId !== p.tenantId ||
			prepared.workspaceId !== i.workspaceId ||
			!Object.is(await this.authority.verifyMaskingReceipt(p, prepared), true)
		)
			throw fail('SYNTH_DLP_DENIED', 'DLP-approved prompt/sample reference required.', 403);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f59.submit',
				idempotencyKey: key,
				request: {
					workspaceId: i.workspaceId,
					inputDigest: prepared.inputDigest,
					sampleDigest: prepared.sampleDigest,
					modelRef: prepared.modelRef,
					registryRevision: prepared.registryRevision,
				},
			},
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${table(db)}(id,tenant_id,workspace_id,prepared_json,status) VALUES($1,$2,$3,$4::jsonb,'pending_generation')`,
					[id, p.tenantId, i.workspaceId, canonicalNrj8nJson(prepared)],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f59:' + id + ':generate',
					topic: 'nrj8n.synth.generate',
					payload: { id },
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F59',
					entityId: id,
					action: 'submit',
					latencyMs: 0,
				});
				return { id, status: 'pending_generation' };
			},
		);
	}
	async generate(p: Principal, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.authorize(p, r.workspace_id, 'generate');
		if (r.status !== 'pending_generation') return { id, status: r.status };
		if (!Object.is(await this.authority.verifyMaskingReceipt(p, r.prepared_json), true))
			throw fail('SYNTH_DLP_DENIED', 'DLP receipt changed or unavailable.', 403);
		const b = modelBinding(p, r),
			prior = await this.authority.lookupGeneration(p, b);
		if (prior.state !== 'absent' && prior.state !== 'found')
			throw fail('SYNTH_MODEL_UNKNOWN', 'Model operation uncertain; no blind regeneration.', 503);
		const generated =
			prior.state === 'found'
				? prior
				: await this.authority.generate(
						p,
						b,
						r.prepared_json.inputRef,
						r.prepared_json.sampleRef,
						r.prepared_json.registryRevision,
					);
		if (Buffer.byteLength(canonicalNrj8nJson(generated.candidate), 'utf8') > 262144)
			throw fail('SYNTH_CANDIDATE_LIMIT', 'Candidate exceeds limits.');
		const signer = await this.authority.resolveModelSigner(p, generated.receipt.keyId);
		if (!signer) throw fail('SYNTH_MODEL_SIGNER', 'Model evidence signer unavailable.', 503);
		verifyGenerationReceipt(generated.receipt, b, generated.candidate, generated.signature, signer);
		const contracts = await this.authority.readContracts(
			p,
			r.workspace_id,
			r.prepared_json.registryRevision,
		);
		const generationDigest = dagDigest({
			receipt: generated.receipt,
			signature: generated.signature,
		});
		let graph: VerifiedDag | null = null,
			reason: 'graph_invalid' | 'policy_denied' | null = null;
		try {
			graph = compileVerifiedDag(generated.candidate, contracts, r.prepared_json.sampleShape);
		} catch {
			reason = 'graph_invalid';
		}
		if (graph && !Object.is(await this.authority.approveArtifact(p, r.workspace_id, graph), true)) {
			graph = null;
			reason = 'policy_denied';
		}
		const compiled = graph,
			status = compiled ? 'compiled' : 'failed';
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f59.generate',
				idempotencyKey: b.operationId,
				request: { id, generationDigest, graphDigest: compiled?.digest ?? null, reason },
			},
			async (db) => {
				const current = await read(db, p, id, true);
				if (current.status !== 'pending_generation')
					throw fail('SYNTH_STATE_CHANGED', 'Generation already resolved.');
				await db.query(
					`UPDATE ${table(db)} SET status=$3,version=version+1,graph_json=$4::jsonb,graph_digest=$5,generation_digest=$6,generation_json=$7::jsonb,generation_signature=$8,failure_reason=$9 WHERE tenant_id=$1 AND id=$2`,
					[
						p.tenantId,
						id,
						status,
						compiled ? canonicalNrj8nJson(compiled) : null,
						compiled?.digest ?? null,
						generationDigest,
						canonicalNrj8nJson(generated.receipt),
						generated.signature,
						reason,
					],
				);
				if (compiled)
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: 'f59:' + id + ':sandbox',
						topic: 'nrj8n.synth.sandbox',
						payload: { id, graphDigest: compiled.digest },
					});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F59',
					entityId: id,
					action: status,
					latencyMs: 0,
				});
				return { id, status, graphDigest: compiled?.digest ?? null, reason };
			},
		);
	}
	async verify(p: Principal, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.authorize(p, r.workspace_id, 'sandbox');
		if (r.status !== 'compiled') {
			if (r.status === 'pending_generation')
				throw fail('SYNTH_NOT_COMPILED', 'No compiled DAG awaiting sandbox.');
			return { id, status: r.status };
		}
		if (!r.graph_json) throw fail('SYNTH_GRAPH_MISSING', 'Compiled graph unavailable.');
		const graph = r.graph_json,
			{ digest, ...body } = graph;
		if (digest !== r.graph_digest || dagDigest(body) !== digest)
			throw fail('SYNTH_GRAPH_CHANGED', 'Compiled graph integrity mismatch.');
		const b = sandboxBinding(p, r),
			prior = await this.authority.lookupSandbox(p, b);
		if (prior.state !== 'absent' && prior.state !== 'found')
			throw fail('SYNTH_SANDBOX_UNKNOWN', 'Sandbox operation uncertain.', 503);
		const signed =
			prior.state === 'found'
				? prior
				: await this.authority.runSandbox(p, b, graph, r.prepared_json.sampleRef, {
						networkDisabled: true,
						liveCredentialsDisabled: true,
						syntheticOnly: true,
					});
		const signer = await this.authority.resolveSandboxSigner(p, signed.receipt.keyId);
		if (!signer) throw fail('SYNTH_SANDBOX_SIGNER', 'Daytona receipt signer unavailable.', 503);
		const result = verifyDagSandboxReceipt(
				signed.receipt,
				b,
				graph.topologicalOrder,
				signed.signature,
				signer,
			),
			status = result.passed ? 'verified' : 'failed',
			receiptDigest = dagDigest({ receipt: signed.receipt, signature: signed.signature });
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f59.sandbox',
				idempotencyKey: b.operationId,
				request: { id, receiptDigest },
			},
			async (db) => {
				const current = await read(db, p, id, true);
				if (current.status !== 'compiled' || current.graph_digest !== digest)
					throw fail('SYNTH_STATE_CHANGED', 'Compiled graph changed.');
				await db.query(
					`UPDATE ${table(db)} SET status=$3,version=version+1,sandbox_json=$4::jsonb,sandbox_signature=$5,failure_reason=$6 WHERE tenant_id=$1 AND id=$2`,
					[
						p.tenantId,
						id,
						status,
						canonicalNrj8nJson(signed.receipt),
						signed.signature,
						result.passed ? null : 'sandbox_failed',
					],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F59',
					entityId: id,
					action: status,
					latencyMs: 0,
				});
				return { id, status, ...result };
			},
		);
	}
	async dispatch(p: Principal, kind: 'generate' | 'sandbox') {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorizeWorker(p, kind), true))
			throw fail('SYNTH_WORKER_DENIED', 'Synthesis worker not authorized.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[event] = await box.claim(p.tenantId, 1, 300, 'nrj8n.synth.' + kind);
		if (!event) return null;
		try {
			const payload = z
				.object({ id: Id, graphDigest: Hex.optional() })
				.strict()
				.parse(event.payload);
			const result =
				kind === 'generate' ? await this.generate(p, payload.id) : await this.verify(p, payload.id);
			if (!(await box.complete(p.tenantId, event.id, event.leaseId)))
				throw fail('SYNTH_LEASE_LOST', 'Worker lease expired.');
			return result;
		} catch (e) {
			await box.retry(p.tenantId, event.id, event.leaseId, 5);
			throw e;
		}
	}
	async getById(p: Principal, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.authorize(p, r.workspace_id, 'read');
		return { ...dto(r), missingCredentials: await this.missing(p, r) };
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const i = UpdateNlDagSynthSchema.parse(raw),
			r = await read(this.db, p, id);
		await this.authorize(p, r.workspace_id, i.action);
		if (i.action === 'instantiate') {
			if (r.status !== 'verified' || !r.graph_json || !r.sandbox_json || !r.sandbox_signature)
				throw fail('SYNTH_VERIFICATION_REQUIRED', 'Verified isolated execution required.');
			const signer = await this.authority.resolveSandboxSigner(p, r.sandbox_json.keyId);
			if (
				!signer ||
				!verifyDagSandboxReceipt(
					r.sandbox_json,
					sandboxBinding(p, r),
					r.graph_json.topologicalOrder,
					r.sandbox_signature,
					signer,
				).passed
			)
				throw fail('SYNTH_VERIFICATION_REQUIRED', 'Sandbox evidence unavailable or unsafe.');
			const { digest, ...graphBody } = r.graph_json;
			if (digest !== r.graph_digest || dagDigest(graphBody) !== digest)
				throw fail('SYNTH_GRAPH_CHANGED', 'Graph integrity mismatch.');
			const missing = await this.missing(p, r);
			if (missing === null || missing.length)
				throw fail('SYNTH_CREDENTIALS_MISSING', 'Required workspace credentials unavailable.');
			if (!Object.is(await this.authority.approveArtifact(p, r.workspace_id, r.graph_json), true))
				throw fail('SYNTH_ARTIFACT_DENIED', 'Native artifact policy changed.', 403);
		}
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f59.resolve',
				idempotencyKey: key,
				request: { id, ...i, graphDigest: r.graph_digest },
			},
			async (db) => {
				const current = await read(db, p, id, true);
				if (
					current.version !== i.version ||
					current.status === 'archived' ||
					current.graph_digest !== r.graph_digest
				)
					throw fail('SYNTH_STATE_CHANGED', 'Synthesis changed.');
				let workflowId = current.workflow_id;
				if (i.action === 'instantiate') {
					if (current.status !== 'verified' || !current.graph_json)
						throw fail('SYNTH_VERIFICATION_REQUIRED', 'Verified graph required.');
					const receipt = await this.authority.instantiateDisabled(
						db,
						p,
						current.workspace_id,
						current.graph_json,
					);
					if (
						!Ref.safeParse(receipt.workflowId).success ||
						!Object.is(receipt.active, false) ||
						receipt.graphDigest !== current.graph_digest
					)
						throw fail('SYNTH_DRAFT_RECEIPT', 'Native disabled draft receipt mismatch.');
					workflowId = receipt.workflowId;
				}
				const status = i.action === 'instantiate' ? 'instantiated' : 'archived';
				await db.query(
					`UPDATE ${table(db)} SET status=$3,version=version+1,workflow_id=$4 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, status, workflowId],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F59',
					entityId: id,
					action: i.action,
					latencyMs: 0,
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f59:' + id + ':' + status,
					topic: NL_DAG_SYNTH_EVENT_TYPE,
					payload: { id, status, workflowId, graphDigest: current.graph_digest },
				});
				return { id, status, workflowId };
			},
		);
	}
}
