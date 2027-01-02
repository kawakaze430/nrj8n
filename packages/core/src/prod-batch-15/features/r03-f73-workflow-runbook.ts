import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	compileRunbook,
	extractRunbookGraph,
	type RunbookPolicy,
	type RunbookRevision,
} from './r03-f73-runbook-compiler';

export const WORKFLOW_RUNBOOK_EVENT_TYPE =
	'com.kestrel.r03.automated_workflow_documentation_runbook_generator.v1';
const TOPIC = 'nrj8n.runbook.publish';
const ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,128}$/);
const hex = z.string().regex(/^[a-f0-9]{64}$/);
export const CreateWorkflowRunbookSchema = z.object({ workflowId: ref, revisionRef: ref }).strict();
export const UpdateWorkflowRunbookSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('archive_published') })
	.strict();
export type CreateWorkflowRunbookInput = z.infer<typeof CreateWorkflowRunbookSchema>;
export type UpdateWorkflowRunbookInput = z.infer<typeof UpdateWorkflowRunbookSchema>;
type Principal = { tenantId: string; actorId: string };
type Request = CreateWorkflowRunbookInput;
export interface TrustedRunbookSnapshot {
	tenantId: string;
	workflowId: string;
	revisionRef: string;
	sequence: number;
	gitCommitSha: string | null;
	workflowContentDigest: string;
	title: string;
	workflow: unknown;
	safeNodeLabels: Record<string, string>;
	policy: RunbookPolicy;
}
export type RunbookAuthority = {
	authorize(
		p: Principal,
		request: Request,
		action: 'generate' | 'read' | 'publish' | 'archive',
	): Promise<boolean>;
	/** Must read a real authorized immutable workflow revision and apply
	 * trusted DLP to title and node display labels; permission scopes/SLA
	 * and escalation references come from policy, never node credentials. */
	readSnapshot(p: Principal, request: Request): Promise<TrustedRunbookSnapshot | null>;
};
export type WorkflowRunbookPayload = ReturnType<typeof compileRunbook>;
export type RunbookArtifactRequest = {
	tenantId: string;
	workflowId: string;
	revisionRef: string;
	sequence: number;
	runbookDigest: string;
	operationId: string;
};
export type RunbookPublisher = {
	/** Lookup exact immutable revision artifact; never assume a network error
	 * means absent. PDF must be rendered by the trusted R01 adapter using the
	 * same compiled content, not an arbitrary user-provided URL or file. */
	lookup(p: Principal, request: RunbookArtifactRequest): Promise<unknown>;
	publish(
		p: Principal,
		request: RunbookArtifactRequest,
		artifact: { markdown: string; mermaid: string },
	): Promise<unknown>;
};
const Receipt = z
	.object({
		tenantId: ref,
		workflowId: ref,
		revisionRef: ref,
		sequence: z.number().int().positive(),
		runbookDigest: hex,
		operationId: hex,
		markdownRef: ref,
		pdfRef: ref,
		pdfDigest: hex,
		receiptId: ref,
		accepted: z.literal(true),
	})
	.strict();
type ReceiptType = z.infer<typeof Receipt>;
type Row = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	workflow_id: string;
	revision_ref: string;
	sequence: string | number;
	version: number;
	status: 'generated' | 'published' | 'archived';
	payload_json: WorkflowRunbookPayload;
	runbook_digest: string;
	receipt_json: ReceiptType | null;
};
type Head = Record<string, unknown> & {
	current_id: string | null;
	latest_sequence: string | number;
};
export class WorkflowRunbookError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'WorkflowRunbookError';
	}
}
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_workflow_runbook_f73');
const heads = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_runbook_heads_f73');
const denied = () =>
	new WorkflowRunbookError(403, 'RUNBOOK_ACCESS_DENIED', 'Workflow revision access denied.');
function scope(p: Principal) {
	ref.parse(p.tenantId);
	ref.parse(p.actorId);
}
const requestFor = (row: Row) => ({ workflowId: row.workflow_id, revisionRef: row.revision_ref });
async function find(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
	return (
		(
			await db.query<Row>(
				`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[tenantId, id],
			)
		).rows[0] ?? null
	);
}
async function compileAuthorized(p: Principal, request: Request, authority: RunbookAuthority) {
	const snapshot = await authority.readSnapshot(p, request);
	if (
		!snapshot ||
		snapshot.tenantId !== p.tenantId ||
		snapshot.workflowId !== request.workflowId ||
		snapshot.revisionRef !== request.revisionRef
	)
		throw denied();
	const revision: RunbookRevision = {
		workflowId: snapshot.workflowId,
		revisionRef: snapshot.revisionRef,
		sequence: snapshot.sequence,
		gitCommitSha: snapshot.gitCommitSha,
		workflowContentDigest: snapshot.workflowContentDigest,
		title: snapshot.title,
		graph: extractRunbookGraph(snapshot.workflow, snapshot.safeNodeLabels),
		policy: snapshot.policy,
	};
	return compileRunbook(revision);
}
async function persist(
	db: SqlQueryExecutor,
	p: Principal,
	id: string,
	artifact: WorkflowRunbookPayload,
) {
	const keys = [p.tenantId, artifact.workflowId];
	await db.query(
		`INSERT INTO ${heads(db)}(tenant_id,workflow_id,latest_sequence) VALUES($1,$2,0) ON CONFLICT DO NOTHING`,
		keys,
	);
	const head = (
		await db.query<Head>(
			`SELECT current_id,latest_sequence FROM ${heads(db)} WHERE tenant_id=$1 AND workflow_id=$2 FOR UPDATE`,
			keys,
		)
	).rows[0];
	if (!head)
		throw new WorkflowRunbookError(
			409,
			'RUNBOOK_HEAD_MISSING',
			'Workflow runbook head unavailable.',
		);
	const existing = await find(db, p.tenantId, id);
	if (existing) {
		if (existing.runbook_digest !== artifact.runbookDigestSha256)
			throw new WorkflowRunbookError(
				409,
				'RUNBOOK_REVISION_CONFLICT',
				'Immutable workflow revision changed.',
			);
		return {
			id,
			status: existing.status,
			sequence: artifact.sequence,
			latest: head.current_id === id,
			runbookDigest: artifact.runbookDigestSha256,
			eventDeduplicated: true,
		};
	}
	const added = await db.query(
		`INSERT INTO ${table(db)}(id,tenant_id,workflow_id,revision_ref,sequence,payload_json,runbook_digest,status)
		VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,'generated') ON CONFLICT DO NOTHING RETURNING id`,
		[
			id,
			...keys,
			artifact.revisionRef,
			artifact.sequence,
			canonicalNrj8nJson(artifact),
			artifact.runbookDigestSha256,
		],
	);
	if (added.rowCount !== 1)
		throw new WorkflowRunbookError(
			409,
			'RUNBOOK_REVISION_CONFLICT',
			'Workflow revision sequence or identity already exists.',
		);
	const latest = artifact.sequence > Number(head.latest_sequence);
	if (latest)
		await db.query(
			`UPDATE ${heads(db)} SET latest_sequence=$3,current_id=$4 WHERE tenant_id=$1 AND workflow_id=$2`,
			[...keys, artifact.sequence, id],
		);
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'runbook:' + id,
		topic: TOPIC,
		payload: { runbookId: id },
	});
	return {
		id,
		status: 'generated',
		sequence: artifact.sequence,
		latest,
		runbookDigest: artifact.runbookDigestSha256,
		eventDeduplicated: false,
	};
}
function verifyReceipt(expected: RunbookArtifactRequest, raw: unknown) {
	const receipt = Receipt.parse(raw);
	if (
		receipt.tenantId !== expected.tenantId ||
		receipt.workflowId !== expected.workflowId ||
		receipt.revisionRef !== expected.revisionRef ||
		receipt.sequence !== expected.sequence ||
		receipt.runbookDigest !== expected.runbookDigest ||
		receipt.operationId !== expected.operationId
	)
		throw new Error('Runbook PDF publication receipt is mismatched.');
	return receipt;
}
export class WorkflowRunbookService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: RunbookAuthority,
		private readonly publisher: RunbookPublisher | null,
	) {}
	async create(p: Principal, key: string, raw: unknown) {
		scope(p);
		const request = CreateWorkflowRunbookSchema.parse(raw);
		if (!(await this.authority.authorize(p, request, 'generate'))) throw denied();
		const artifact = await compileAuthorized(p, request, this.authority);
		const id = hash({
			tenantId: p.tenantId,
			workflowId: request.workflowId,
			revisionRef: request.revisionRef,
		});
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f73.compile',
				idempotencyKey: key,
				request: { id, runbookDigest: artifact.runbookDigestSha256 },
			},
			async (db) => await persist(db, p, id, artifact),
		);
	}
	async getById(p: Principal, id: string) {
		scope(p);
		const row = await find(this.db, p.tenantId, hex.parse(id));
		if (!row || !(await this.authority.authorize(p, requestFor(row), 'read'))) return null;
		return {
			id: row.id,
			status: row.status,
			version: row.version,
			artifact: row.payload_json,
			receipt: row.receipt_json,
		};
	}
	async latest(p: Principal, workflowId: string) {
		scope(p);
		const h = (
			await this.db.query<Head>(
				`SELECT current_id,latest_sequence FROM ${heads(this.db)} WHERE tenant_id=$1 AND workflow_id=$2`,
				[p.tenantId, ref.parse(workflowId)],
			)
		).rows[0];
		return h?.current_id ? await this.getById(p, h.current_id) : null;
	}
	async dispatch(p: Principal) {
		scope(p);
		if (!this.publisher) return { status: 'generated' };
		const outbox = new PostgresNrj8nOutbox(this.db),
			claim = (await outbox.claim(p.tenantId, 1, 60, TOPIC))[0];
		if (!claim) return { status: 'empty' };
		const { runbookId } = z.object({ runbookId: hex }).strict().parse(claim.payload),
			row = await find(this.db, p.tenantId, runbookId);
		if (!row || row.status !== 'generated')
			throw new WorkflowRunbookError(
				409,
				'RUNBOOK_STATE_CHANGED',
				'Runbook is not pending publication.',
			);
		if (!(await this.authority.authorize(p, requestFor(row), 'publish'))) {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw denied();
		}
		const expected = {
			tenantId: p.tenantId,
			workflowId: row.workflow_id,
			revisionRef: row.revision_ref,
			sequence: Number(row.sequence),
			runbookDigest: row.runbook_digest,
			operationId: row.id,
		};
		let receipt: ReceiptType;
		try {
			const prior = await this.publisher.lookup(p, expected);
			receipt = verifyReceipt(
				expected,
				prior ??
					(await this.publisher.publish(p, expected, {
						markdown: row.payload_json.markdownRunbook,
						mermaid: row.payload_json.mermaidDiagram,
					})),
			);
		} catch {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			return { status: 'publication_retry' };
		}
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f73.publish-receipt',
				idempotencyKey: hash({ id: claim.id, leaseId: claim.leaseId }),
				request: { runbookId, receiptDigest: hash(receipt) },
			},
			async (db) => {
				const current = await find(db, p.tenantId, runbookId, true);
				if (!current || current.status !== 'generated')
					throw new WorkflowRunbookError(
						409,
						'RUNBOOK_STATE_CHANGED',
						'Runbook publication already changed.',
					);
				if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
					throw new WorkflowRunbookError(
						409,
						'RUNBOOK_LEASE_LOST',
						'Runbook publication lease expired.',
					);
				await db.query(
					`UPDATE ${table(db)} SET status='published',receipt_json=$3::jsonb,version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, runbookId, canonicalNrj8nJson(receipt)],
				);
				return {
					id: runbookId,
					status: 'published',
					receiptId: receipt.receiptId,
					pdfDigest: receipt.pdfDigest,
				};
			},
		);
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		scope(p);
		const input = UpdateWorkflowRunbookSchema.parse(raw),
			visible = await find(this.db, p.tenantId, hex.parse(id));
		if (!visible || !(await this.authority.authorize(p, requestFor(visible), 'archive')))
			throw denied();
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f73.archive',
				idempotencyKey: key,
				request: { id, version: input.version },
			},
			async (db) => {
				const head = (
					await db.query<Head>(
						`SELECT current_id,latest_sequence FROM ${heads(db)} WHERE tenant_id=$1 AND workflow_id=$2 FOR UPDATE`,
						[p.tenantId, visible.workflow_id],
					)
				).rows[0];
				const row = await find(db, p.tenantId, id, true);
				if (
					!head ||
					head.current_id === id ||
					!row ||
					row.version !== input.version ||
					row.status !== 'published'
				)
					throw new WorkflowRunbookError(
						409,
						'RUNBOOK_STATE_CHANGED',
						'Only superseded published revisions may be archived.',
					);
				await db.query(
					`UPDATE ${table(db)} SET status='archived',version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id],
				);
				return { id, status: 'archived', version: row.version + 1 };
			},
		);
	}
	async delete(_p: Principal, _id: string): Promise<boolean> {
		throw new WorkflowRunbookError(
			409,
			'RUNBOOK_HISTORY_IMMUTABLE',
			'Signed revision runbook history must not be deleted.',
		);
	}
}
export { compileRunbook, extractRunbookGraph } from './r03-f73-runbook-compiler';
export type {
	RunbookRevision,
	RunbookGraph,
	RunbookPolicy,
	RunbookNode,
	RunbookEdge,
} from './r03-f73-runbook-compiler';
