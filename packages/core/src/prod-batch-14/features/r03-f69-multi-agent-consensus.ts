import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	consensusDigest,
	validateConsensusContract,
	validateSpecialists,
	selectConsensus,
	verifyBranchReceipt,
	type ConsensusContract,
	type ConsensusMode,
	type Specialist,
	type SecureVote,
	type BranchReceipt,
} from './r03-f69-consensus-engine';

export const MULTI_AGENT_CONSENSUS_EVENT_TYPE =
	'com.kestrel.r03.visual_multi_agent_supervisor_consensus_router_node.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
export const CreateMultiAgentConsensusSchema = z
	.object({ workflowId: Ref, executionId: Ref, nodeId: Ref })
	.strict();
export const UpdateMultiAgentConsensusSchema = z.object({ runId: Hex }).strict();
export type CreateMultiAgentConsensusInput = z.infer<typeof CreateMultiAgentConsensusSchema>;
export type UpdateMultiAgentConsensusInput = z.infer<typeof UpdateMultiAgentConsensusSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'start' | 'execute' | 'read';
export type ConsensusPlan = {
	tenantId: string;
	workflowId: string;
	executionId: string;
	nodeId: string;
	policyVersion: string;
	inputRef: string;
	inputDigest: string;
	mode: ConsensusMode;
	agents: Specialist[];
	verdicts: string[];
	contract: ConsensusContract;
};
type BranchRequest = Pick<
	BranchReceipt,
	| 'tenantId'
	| 'workflowId'
	| 'executionId'
	| 'runId'
	| 'operationId'
	| 'agentId'
	| 'role'
	| 'contractDigest'
	| 'inputDigest'
	| 'candidateDigest'
> & {
	inputRef: string;
	outputContract: ConsensusContract;
	candidateRef: string | null;
	policyVersion: string;
};
type BranchResult = { receipt: BranchReceipt; output: unknown };
type Lookup = { state: 'found'; result: BranchResult } | { state: 'absent' } | { state: 'unknown' };
export type ConsensusAuthority = {
	authorize(p: Principal, workflowId: string, action: Action): Promise<boolean>;
	/** Resolve the actual execution, approved graph node and R38 contracts.
	 * Do not trust client-provided branch identities, votes or critic flags. */
	readPlan(p: Principal, input: CreateMultiAgentConsensusInput): Promise<ConsensusPlan | null>;
	/** Authoritative receipt lookup. Unknown delivery is not permission to
	 * resend; execute must deduplicate the stable operation ID durably. */
	lookupBranch(p: Principal, request: BranchRequest): Promise<Lookup>;
	executeBranch(p: Principal, request: BranchRequest): Promise<BranchResult | null>;
	resolveSigner(p: Principal, request: BranchRequest, keyId: string): Promise<KeyObject | null>;
};
type Row = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	workflow_id: string;
	execution_id: string;
	node_id: string;
	plan_json: ConsensusPlan;
	plan_digest: string;
	status: 'pending' | 'awaiting_critics' | 'consensus_reached' | 'quarantined';
	version: number;
	winner_json: SecureVote | null;
	failure_code: string | null;
	decision_digest: string | null;
};
type Verified = { receipt: BranchReceipt; vote: SecureVote };
export type MultiAgentConsensusPayload = {
	workflowId: string;
	executionId: string;
	nodeId: string;
	mode: ConsensusMode;
};
export class MultiAgentConsensusError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'MultiAgentConsensusError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new MultiAgentConsensusError(status, code, message);
const runs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_multi_agent_consensus_f69');
const receipts = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_consensus_receipts_f69');
const scope = (p: Principal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
const criticContract: ConsensusContract = {
	type: 'object',
	properties: {
		approved: { type: 'boolean' },
		candidateDigest: { type: 'string', minLength: 64, maxLength: 64 },
	},
	required: ['approved', 'candidateDigest'],
	additionalProperties: false,
};
async function authorize(a: ConsensusAuthority, p: Principal, workflowId: string, action: Action) {
	scope(p);
	if (!(await a.authorize(p, workflowId, action)))
		throw fail('CONSENSUS_FORBIDDEN', 'Consensus workflow access denied.', 403);
}
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	return (
		(
			await db.query<Row>(
				`SELECT * FROM ${runs(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
}
function dto(row: Row) {
	return {
		id: row.id,
		workflowId: row.workflow_id,
		executionId: row.execution_id,
		nodeId: row.node_id,
		mode: row.plan_json.mode,
		status: row.status,
		version: row.version,
		winner: row.status === 'consensus_reached' ? row.winner_json : null,
		decisionDigest: row.decision_digest,
		failureCode: row.failure_code,
		allowDownstream: row.status === 'consensus_reached',
	};
}
function planMatches(
	p: Principal,
	input: CreateMultiAgentConsensusInput,
	plan: ConsensusPlan | null,
): plan is ConsensusPlan {
	return (
		!!plan &&
		plan.tenantId === p.tenantId &&
		plan.workflowId === input.workflowId &&
		plan.executionId === input.executionId &&
		plan.nodeId === input.nodeId &&
		Ref.safeParse(plan.policyVersion).success &&
		Ref.safeParse(plan.inputRef).success &&
		Hex.safeParse(plan.inputDigest).success
	);
}
function branchRequest(row: Row, agent: Specialist, winner: SecureVote | null): BranchRequest {
	const plan = row.plan_json,
		outputContract = agent.role === 'policy_critic' ? criticContract : plan.contract,
		candidateDigest = winner?.outputDigest ?? null;
	return {
		tenantId: row.tenant_id,
		workflowId: row.workflow_id,
		executionId: row.execution_id,
		runId: row.id,
		operationId: consensusDigest(['f69-branch', row.id, agent.agentId, candidateDigest]),
		agentId: agent.agentId,
		role: agent.role,
		contractDigest: consensusDigest(outputContract),
		inputDigest: plan.inputDigest,
		candidateDigest,
		inputRef: plan.inputRef,
		outputContract,
		candidateRef: winner?.outputRef ?? null,
		policyVersion: plan.policyVersion,
	};
}
function validCritic(result: BranchResult, request: BranchRequest) {
	const output = result.output as { approved: boolean; candidateDigest: string };
	if (
		output.candidateDigest !== request.candidateDigest ||
		!['pass', 'reject'].includes(result.receipt.verdict) ||
		Object.is(output.approved, true) !== (result.receipt.verdict === 'pass')
	)
		throw fail(
			'CONSENSUS_BRANCH_INVALID',
			'Critic response does not bind the candidate and verdict.',
		);
}
async function runBranch(
	a: ConsensusAuthority,
	p: Principal,
	request: BranchRequest,
): Promise<Verified> {
	const found = await a.lookupBranch(p, request);
	let result: BranchResult | null;
	if (found.state === 'found') result = found.result;
	else if (found.state === 'absent') result = await a.executeBranch(p, request);
	else
		throw fail(
			'CONSENSUS_DELIVERY_UNKNOWN',
			'Branch receipt unavailable; refusing blind resend.',
			503,
		);
	if (!result)
		throw fail('CONSENSUS_PROVIDER_PENDING', 'Branch provider has not confirmed execution.', 503);
	if (!result.receipt || !Ref.safeParse(result.receipt.keyId).success)
		throw fail('CONSENSUS_BRANCH_INVALID', 'Malformed branch receipt.');
	const key = await a.resolveSigner(p, request, result.receipt.keyId);
	if (!key) throw fail('CONSENSUS_SIGNER_UNAVAILABLE', 'Trusted signer unavailable.', 503);
	try {
		const expected = {
			tenantId: request.tenantId,
			workflowId: request.workflowId,
			executionId: request.executionId,
			runId: request.runId,
			operationId: request.operationId,
			agentId: request.agentId,
			role: request.role,
			contractDigest: request.contractDigest,
			inputDigest: request.inputDigest,
			candidateDigest: request.candidateDigest,
		};
		const vote = verifyBranchReceipt(
			result.receipt,
			key,
			expected,
			request.outputContract,
			result.output,
		);
		if (request.role === 'policy_critic') validCritic(result, request);
		return { receipt: result.receipt, vote };
	} catch {
		throw fail(
			'CONSENSUS_BRANCH_INVALID',
			'Branch JSON contract or signed evidence did not verify.',
		);
	}
}
async function persistReceipt(db: SqlQueryExecutor, row: Row, evidence: Verified) {
	const r = evidence.receipt,
		digest = consensusDigest(r);
	const inserted = await db.query(
		`INSERT INTO ${receipts(db)}(tenant_id,run_id,agent_id,operation_id,receipt_digest,receipt_json) VALUES($1,$2,$3,$4,$5,$6::jsonb) ON CONFLICT(tenant_id,run_id,agent_id) DO NOTHING RETURNING agent_id`,
		[row.tenant_id, row.id, r.agentId, r.operationId, digest, JSON.stringify(r)],
	);
	if (inserted.rowCount !== 1) {
		const old = (
			await db.query<{ receipt_digest: string }>(
				`SELECT receipt_digest FROM ${receipts(db)} WHERE tenant_id=$1 AND run_id=$2 AND agent_id=$3`,
				[row.tenant_id, row.id, r.agentId],
			)
		).rows[0];
		if (old?.receipt_digest !== digest)
			throw fail('CONSENSUS_RECEIPT_CONFLICT', 'A branch receipt was replaced.');
	}
}
async function phase(
	a: ConsensusAuthority,
	p: Principal,
	row: Row,
	agents: Specialist[],
	winner: SecureVote | null,
) {
	const settled = await Promise.allSettled(
		agents.map(async (agent) => await runBranch(a, p, branchRequest(row, agent, winner))),
	);
	const invalid = settled.some(
		(r) =>
			r.status === 'rejected' &&
			r.reason instanceof MultiAgentConsensusError &&
			r.reason.code === 'CONSENSUS_BRANCH_INVALID',
	);
	if (invalid)
		return {
			valid: false as const,
			evidence: settled.flatMap((r) => (r.status === 'fulfilled' ? [r.value] : [])),
		};
	const pending = settled.find((r) => r.status === 'rejected');
	if (pending?.status === 'rejected') throw pending.reason;
	return {
		valid: true as const,
		evidence: settled.flatMap((r) => (r.status === 'fulfilled' ? [r.value] : [])),
	};
}
export class MultiAgentConsensusService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: ConsensusAuthority,
	) {}
	async create(p: Principal, key: string, raw: CreateMultiAgentConsensusInput) {
		const input = CreateMultiAgentConsensusSchema.parse(raw);
		await authorize(this.authority, p, input.workflowId, 'start');
		const source = await this.authority.readPlan(p, input);
		if (!planMatches(p, input, source))
			throw fail(
				'CONSENSUS_PLAN_UNVERIFIED',
				'Execution and node policy could not be verified.',
				403,
			);
		const plan: ConsensusPlan = {
			tenantId: p.tenantId,
			...input,
			policyVersion: source.policyVersion,
			inputRef: source.inputRef,
			inputDigest: source.inputDigest,
			mode: source.mode,
			agents: source.agents.map((a) => ({ agentId: a.agentId, role: a.role })),
			verdicts: [...source.verdicts],
			contract: source.contract,
		};
		validateConsensusContract(plan.contract);
		validateSpecialists(plan.mode, plan.agents, plan.verdicts);
		const digest = consensusDigest(plan),
			id = consensusDigest([
				'f69-run',
				p.tenantId,
				input.workflowId,
				input.executionId,
				input.nodeId,
			]);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f69.reserve',
				idempotencyKey: key,
				request: { ...input, planDigest: digest },
			},
			async (db) => {
				const inserted = await db.query(
					`INSERT INTO ${runs(db)}(id,tenant_id,workflow_id,execution_id,node_id,plan_json,plan_digest,status) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,'pending') ON CONFLICT(id) DO NOTHING RETURNING id`,
					[
						id,
						p.tenantId,
						input.workflowId,
						input.executionId,
						input.nodeId,
						JSON.stringify(plan),
						digest,
					],
				);
				const row = await read(db, p, id, true);
				if (!row || row.plan_digest !== digest)
					throw fail('CONSENSUS_PLAN_CONFLICT', 'Execution policy was replaced.');
				if (inserted.rowCount === 1)
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: id,
						topic: 'nrj8n.consensus.execute',
						payload: { id },
					});
				return { id };
			},
		);
		return dto(await this.required(p, id, 'read'));
	}
	async getById(p: Principal, id: string) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) return null;
		await authorize(this.authority, p, row.workflow_id, 'read');
		return dto(row);
	}
	/** Durable parallel evaluation. Candidate branches are run concurrently;
	 * critics run only after an exact candidate majority and vote on that digest. */
	async update(p: Principal, raw: UpdateMultiAgentConsensusInput) {
		const { runId } = UpdateMultiAgentConsensusSchema.parse(raw);
		let row = await this.required(p, runId, 'execute');
		if (row.status === 'pending') {
			const plan = row.plan_json,
				agents = plan.agents.filter((a) => a.role !== 'policy_critic');
			const result = await phase(this.authority, p, row, agents, null);
			let winner: SecureVote | null = null,
				reason: string | null = null;
			if (!result.valid) reason = 'CONSENSUS_BRANCH_INVALID';
			else {
				try {
					winner = selectConsensus(
						plan.mode,
						plan.agents,
						result.evidence.map((e) => e.vote),
						plan.verdicts,
					).winner;
				} catch {
					reason = 'CONSENSUS_BRANCH_INVALID';
				}
				if (!winner && !reason) reason = 'CONSENSUS_NOT_REACHED';
			}
			const status = reason
				? 'quarantined'
				: plan.mode === 'critic_pass'
					? 'awaiting_critics'
					: 'consensus_reached';
			await this.commitPhase(p, row, result.evidence, winner, status, reason);
			row = await this.required(p, runId, 'execute');
		}
		if (row.status === 'awaiting_critics') {
			if (!row.winner_json) throw Error('Missing candidate evidence.');
			const critics = row.plan_json.agents.filter((a) => a.role === 'policy_critic');
			const result = await phase(this.authority, p, row, critics, row.winner_json);
			const passed =
				result.valid &&
				result.evidence.length === critics.length &&
				result.evidence.every((e) => e.vote.verdict === 'pass');
			const reason = passed
				? null
				: result.valid
					? 'CONSENSUS_CRITIC_REJECTED'
					: 'CONSENSUS_BRANCH_INVALID';
			await this.commitPhase(
				p,
				row,
				result.evidence,
				row.winner_json,
				passed ? 'consensus_reached' : 'quarantined',
				reason,
			);
			row = await this.required(p, runId, 'execute');
		}
		return dto(row);
	}
	private async commitPhase(
		p: Principal,
		row: Row,
		evidence: Verified[],
		winner: SecureVote | null,
		status: Row['status'],
		reason: string | null,
	) {
		const sorted = [...evidence].sort((a, b) =>
			a.receipt.agentId < b.receipt.agentId ? -1 : a.receipt.agentId > b.receipt.agentId ? 1 : 0,
		);
		const digest = consensusDigest({
			planDigest: row.plan_digest,
			priorDigest: row.decision_digest,
			phase: row.status,
			receipts: sorted.map((e) => consensusDigest(e.receipt)),
			winner,
			status,
			reason,
		});
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f69.phase',
				idempotencyKey: row.id + ':' + row.version,
				request: { id: row.id, version: row.version, digest },
			},
			async (db) => {
				const current = await read(db, p, row.id, true);
				if (!current) throw Error('Consensus run missing.');
				if (current.version !== row.version) {
					if (current.decision_digest !== digest)
						throw fail('CONSENSUS_PHASE_CONFLICT', 'Concurrent branch evidence changed.');
					return { id: row.id };
				}
				for (const e of sorted) await persistReceipt(db, row, e);
				await db.query(
					`UPDATE ${runs(db)} SET status=$3,winner_json=$4::jsonb,failure_code=$5,decision_digest=$6,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, row.id, status, JSON.stringify(winner), reason, digest],
				);
				if (status === 'consensus_reached')
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: consensusDigest(['f69-result', row.id]),
						topic: 'nrj8n.consensus.admitted',
						payload: {
							id: row.id,
							decisionDigest: digest,
							outputRef: winner?.outputRef ?? null,
							outputDigest: winner?.outputDigest ?? null,
						},
					});
				return { id: row.id };
			},
		);
	}
	async dispatch(p: Principal) {
		scope(p);
		const box = new PostgresNrj8nOutbox(this.db),
			[event] = await box.claim(p.tenantId, 1, 30, 'nrj8n.consensus.execute');
		if (!event) return null;
		try {
			const payload = z.object({ id: Hex }).strict().parse(event.payload),
				result = await this.update(p, { runId: payload.id });
			if (!(await box.complete(p.tenantId, event.id, event.leaseId)))
				throw fail('CONSENSUS_LEASE_LOST', 'Worker lease expired.');
			return result;
		} catch (error) {
			await box.retry(p.tenantId, event.id, event.leaseId, 5);
			throw error;
		}
	}
	private async required(p: Principal, id: string, action: Action) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) throw fail('CONSENSUS_NOT_FOUND', 'Run not found.', 404);
		await authorize(this.authority, p, row.workflow_id, action);
		return row;
	}
}
