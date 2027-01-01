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
	projectSyntheticFixture,
	syntheticDigest,
	generateFuzzCases,
	sealSyntheticFixture,
	openSyntheticFixture,
	verifySandboxReceipt,
	type EncryptedSyntheticFixture,
	type FixtureShape,
	type FuzzCase,
	type SandboxReceipt,
} from './r03-f71-synthetic-fuzzer';

export const WEBHOOK_FUZZER_EVENT_TYPE =
	'com.kestrel.r03.webhook_mock_capture_contract_fuzzing_sandbox.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
export const CreateWebhookFuzzerSchema = z
	.object({
		workflowId: Ref,
		webhookId: Ref,
		captureId: Ref,
		fuzzCaseCount: z.number().int().min(1).max(200).default(50),
	})
	.strict();
export const UpdateWebhookFuzzerSchema = z.object({ fixtureId: Hex }).strict();
export type CreateWebhookFuzzerInput = z.input<typeof CreateWebhookFuzzerSchema>;
export type UpdateWebhookFuzzerInput = z.infer<typeof UpdateWebhookFuzzerSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'capture' | 'read' | 'execute';
export type CaptureEvidence = {
	tenantId: string;
	workflowId: string;
	webhookId: string;
	captureId: string;
	revision: string;
	maskingReceiptId: string;
	sourceCommitment: string;
	shape: FixtureShape;
	sanitizedPayload: unknown;
};
type Key = { keyId: string; key: Buffer };
type CaseRequest = Pick<
	SandboxReceipt,
	'tenantId' | 'workflowId' | 'revision' | 'fixtureId' | 'caseId' | 'caseDigest' | 'operationId'
> & {
	testCase: FuzzCase;
	networkDisabled: true;
	liveCredentialsDisabled: true;
	syntheticOnly: true;
	timeoutMs: number;
};
type Lookup =
	| { state: 'found'; receipt: SandboxReceipt }
	| { state: 'absent' }
	| { state: 'unknown' };
export type FuzzerAuthority = {
	authorize(p: Principal, workflowId: string, action: Action): Promise<boolean>;
	/** Read the actual ingress capture through F56; approved shape comes from
	 * the pinned workflow contract, never arbitrary captured dynamic keys. */
	readMaskedCapture(
		p: Principal,
		request: z.infer<typeof CreateWebhookFuzzerSchema>,
	): Promise<CaptureEvidence | null>;
	verifyMaskingReceipt(p: Principal, capture: CaptureEvidence): Promise<boolean>;
	activeKey(p: Principal): Promise<Key | null>;
	resolveKey(p: Principal, keyId: string): Promise<Key | null>;
	/** Native isolated runner must enforce no network/live credentials and
	 * stable operation identity; unknown result is not permission to resend. */
	lookupCase(p: Principal, request: CaseRequest): Promise<Lookup>;
	executeCase(p: Principal, request: CaseRequest): Promise<SandboxReceipt | null>;
	resolveRunnerSigner(p: Principal, request: CaseRequest, keyId: string): Promise<KeyObject | null>;
};
type Row = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	workflow_id: string;
	webhook_id: string;
	capture_id: string;
	revision: string;
	source_commitment: string;
	masking_receipt_id: string;
	fixture_digest: string;
	sealed_json: EncryptedSyntheticFixture;
	synthetic_scalar_count: number;
	case_count: number;
	status: 'ready' | 'passed' | 'failed';
	version: number;
	crash_count: number | null;
	timeout_count: number | null;
	handled_error_count: number | null;
	passed_count: number | null;
	sum_duration_ms: number | null;
	max_duration_ms: number | null;
	result_digest: string | null;
};
export type WebhookFuzzerPayload = { workflowId: string; webhookId: string; captureId: string };
export class WebhookFuzzerError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'WebhookFuzzerError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new WebhookFuzzerError(status, code, message);
const fixtures = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_webhook_fuzzer_f71');
const cases = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_fuzz_cases_f71');
const scope = (p: Principal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
async function authorized(a: FuzzerAuthority, p: Principal, workflowId: string, action: Action) {
	scope(p);
	if (!(await a.authorize(p, workflowId, action)))
		throw fail('FUZZER_FORBIDDEN', 'Fixture access denied.', 403);
}
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	return (
		(
			await db.query<Row>(
				`SELECT * FROM ${fixtures(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
}
function dto(r: Row) {
	return {
		id: r.id,
		workflowId: r.workflow_id,
		webhookId: r.webhook_id,
		captureId: r.capture_id,
		revision: r.revision,
		fixtureDigest: r.fixture_digest,
		syntheticScalarCount: r.synthetic_scalar_count,
		caseCount: r.case_count,
		status: r.status,
		version: r.version,
		crashesFlagged: r.crash_count,
		timeouts: r.timeout_count,
		handledErrors: r.handled_error_count,
		passed: r.passed_count,
		sumSandboxDurationMs: r.sum_duration_ms,
		maxSandboxDurationMs: r.max_duration_ms,
		resultDigest: r.result_digest,
	};
}
function checkedCapture(
	p: Principal,
	input: z.infer<typeof CreateWebhookFuzzerSchema>,
	c: CaptureEvidence | null,
): c is CaptureEvidence {
	return (
		!!c &&
		c.tenantId === p.tenantId &&
		c.workflowId === input.workflowId &&
		c.webhookId === input.webhookId &&
		c.captureId === input.captureId &&
		Ref.safeParse(c.revision).success &&
		Ref.safeParse(c.maskingReceiptId).success &&
		Hex.safeParse(c.sourceCommitment).success
	);
}
function sameCapture(row: Row, c: CaptureEvidence, fixtureDigest: string) {
	if (
		row.revision !== c.revision ||
		row.source_commitment !== c.sourceCommitment ||
		row.masking_receipt_id !== c.maskingReceiptId ||
		row.fixture_digest !== fixtureDigest
	)
		throw fail('FUZZER_CAPTURE_CONFLICT', 'Verified capture identity changed.');
}
function requestFor(r: Row, testCase: FuzzCase): CaseRequest {
	return {
		tenantId: r.tenant_id,
		workflowId: r.workflow_id,
		revision: r.revision,
		fixtureId: r.id,
		caseId: testCase.id,
		caseDigest: testCase.digest,
		operationId: syntheticDigest(['f71-case', r.id, testCase.id]),
		testCase,
		networkDisabled: true,
		liveCredentialsDisabled: true,
		syntheticOnly: true,
		timeoutMs: 5000,
	};
}
async function runCase(a: FuzzerAuthority, p: Principal, request: CaseRequest) {
	const prior = await a.lookupCase(p, request);
	let receipt: SandboxReceipt | null;
	if (prior.state === 'found') receipt = prior.receipt;
	else if (prior.state === 'absent') receipt = await a.executeCase(p, request);
	else
		throw fail(
			'FUZZER_DELIVERY_UNKNOWN',
			'Sandbox execution state unknown; refusing blind resend.',
			503,
		);
	if (!receipt || !Ref.safeParse(receipt.keyId).success)
		throw fail('FUZZER_RECEIPT_MISSING', 'Sandbox has not confirmed execution.', 503);
	const key = await a.resolveRunnerSigner(p, request, receipt.keyId);
	if (!key) throw fail('FUZZER_SIGNER_MISSING', 'Trusted sandbox signer unavailable.', 503);
	const expected = {
		tenantId: request.tenantId,
		workflowId: request.workflowId,
		revision: request.revision,
		fixtureId: request.fixtureId,
		caseId: request.caseId,
		caseDigest: request.caseDigest,
		operationId: request.operationId,
	};
	try {
		return verifySandboxReceipt(receipt, expected, key);
	} catch {
		throw fail(
			'FUZZER_RECEIPT_INVALID',
			'Sandbox isolation, execution scope or signature did not verify.',
		);
	}
}
export class WebhookFuzzerService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: FuzzerAuthority,
	) {}
	async create(p: Principal, key: string, raw: CreateWebhookFuzzerInput) {
		const input = CreateWebhookFuzzerSchema.parse(raw);
		await authorized(this.authority, p, input.workflowId, 'capture');
		const capture = await this.authority.readMaskedCapture(p, input);
		if (
			!checkedCapture(p, input, capture) ||
			!(await this.authority.verifyMaskingReceipt(p, capture))
		)
			throw fail('FUZZER_MASKING_REQUIRED', 'Verified F56 masked capture unavailable.', 403);
		const projected = projectSyntheticFixture(capture.shape, capture.sanitizedPayload);
		const id = syntheticDigest([
			'f71-fixture',
			p.tenantId,
			input.workflowId,
			input.webhookId,
			input.captureId,
			input.fuzzCaseCount,
		]);
		const visible = await read(this.db, p, id);
		if (visible) sameCapture(visible, capture, projected.digest);
		// Validate the entire deterministic case set before reserving a run.
		generateFuzzCases(projected.fixture, input.fuzzCaseCount, id);
		const active = visible ? null : await this.authority.activeKey(p);
		if (
			!visible &&
			(!active ||
				!Buffer.isBuffer(active.key) ||
				active.key.length !== 32 ||
				!Ref.safeParse(active.keyId).success)
		)
			throw fail('FUZZER_KEY_UNAVAILABLE', 'Tenant fixture key unavailable.', 503);
		const sealed = active
			? sealSyntheticFixture(p.tenantId, id, active.keyId, active.key, projected.fixture)
			: null;
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f71.capture',
				idempotencyKey: key,
				request: {
					...input,
					revision: capture.revision,
					sourceCommitment: capture.sourceCommitment,
					maskingReceiptId: capture.maskingReceiptId,
					fixtureDigest: projected.digest,
				},
			},
			async (db) => {
				const prior = await read(db, p, id, true);
				if (prior) {
					sameCapture(prior, capture, projected.digest);
					return { id };
				}
				if (!sealed) throw fail('FUZZER_FIXTURE_CHANGED', 'Fixture disappeared.');
				const inserted = await db.query(
					`INSERT INTO ${fixtures(db)}(id,tenant_id,workflow_id,webhook_id,capture_id,revision,source_commitment,masking_receipt_id,fixture_digest,sealed_json,synthetic_scalar_count,case_count,status)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,'ready') ON CONFLICT(id) DO NOTHING RETURNING id`,
					[
						id,
						p.tenantId,
						input.workflowId,
						input.webhookId,
						input.captureId,
						capture.revision,
						capture.sourceCommitment,
						capture.maskingReceiptId,
						projected.digest,
						JSON.stringify(sealed),
						projected.syntheticScalarCount,
						input.fuzzCaseCount,
					],
				);
				const saved = await read(db, p, id, true);
				if (!saved) throw Error('Fixture reservation missing.');
				sameCapture(saved, capture, projected.digest);
				if (inserted.rowCount === 1)
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: id,
						topic: 'nrj8n.fuzz.execute',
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
		await authorized(this.authority, p, row.workflow_id, 'read');
		return dto(row);
	}
	async update(p: Principal, raw: UpdateWebhookFuzzerInput) {
		const { fixtureId } = UpdateWebhookFuzzerSchema.parse(raw),
			row = await this.required(p, fixtureId, 'execute');
		if (row.status !== 'ready') return dto(row);
		const key = await this.authority.resolveKey(p, row.sealed_json.keyId);
		if (!key || key.keyId !== row.sealed_json.keyId)
			throw fail('FUZZER_KEY_UNAVAILABLE', 'Historical tenant fixture key unavailable.', 503);
		const fixture = openSyntheticFixture(p.tenantId, row.id, key.key, row.sealed_json);
		if (syntheticDigest(fixture) !== row.fixture_digest)
			throw fail('FUZZER_FIXTURE_TAMPERED', 'Synthetic fixture digest changed.');
		const generated = generateFuzzCases(fixture, row.case_count, row.id),
			results: SandboxReceipt[] = [];
		for (let i = 0; i < generated.length; i += 8) {
			const part = await Promise.all(
				generated
					.slice(i, i + 8)
					.map(async (testCase) => await runCase(this.authority, p, requestFor(row, testCase))),
			);
			results.push(...part);
		}
		const crashes = results.filter((x) => x.outcome === 'crash').length,
			timeouts = results.filter((x) => x.outcome === 'timeout').length,
			handled = results.filter((x) => x.outcome === 'handled_error').length,
			passed = results.filter((x) => x.outcome === 'passed').length;
		const sum = results.reduce((n, x) => n + x.durationMs, 0),
			max = Math.max(...results.map((x) => x.durationMs));
		const digest = syntheticDigest(
			results.map((r) => [
				r.caseId,
				r.caseDigest,
				r.receiptId,
				r.signatureHex,
				r.outcome,
				r.durationMs,
			]),
		);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f71.complete',
				idempotencyKey: row.id,
				request: { id: row.id, resultDigest: digest },
			},
			async (db) => {
				const current = await read(db, p, row.id, true);
				if (!current) throw Error('Fixture missing.');
				if (current.status !== 'ready') {
					if (current.result_digest !== digest)
						throw fail('FUZZER_RESULT_CONFLICT', 'Sandbox evidence changed.');
					return { id: row.id };
				}
				for (let i = 0; i < results.length; i++) {
					const r = results[i],
						c = generated[i];
					await db.query(
						`INSERT INTO ${cases(db)}(tenant_id,fixture_id,case_id,case_digest,category,receipt_json) VALUES($1,$2,$3,$4,$5,$6::jsonb)`,
						[p.tenantId, row.id, c.id, c.digest, c.category, JSON.stringify(r)],
					);
				}
				await db.query(
					`UPDATE ${fixtures(db)} SET status=$3,crash_count=$4,timeout_count=$5,handled_error_count=$6,passed_count=$7,sum_duration_ms=$8,max_duration_ms=$9,result_digest=$10,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[
						p.tenantId,
						row.id,
						crashes || timeouts ? 'failed' : 'passed',
						crashes,
						timeouts,
						handled,
						passed,
						sum,
						max,
						digest,
					],
				);
				return { id: row.id };
			},
		);
		return dto(await this.required(p, row.id, 'read'));
	}
	async dispatch(p: Principal) {
		scope(p);
		const box = new PostgresNrj8nOutbox(this.db),
			[event] = await box.claim(p.tenantId, 1, 300, 'nrj8n.fuzz.execute');
		if (!event) return null;
		try {
			const payload = z.object({ id: Hex }).strict().parse(event.payload),
				result = await this.update(p, { fixtureId: payload.id });
			if (!(await box.complete(p.tenantId, event.id, event.leaseId)))
				throw fail('FUZZER_LEASE_LOST', 'Worker lease expired.');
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
		if (!row) throw fail('FUZZER_NOT_FOUND', 'Fixture not found.', 404);
		await authorized(this.authority, p, row.workflow_id, action);
		return row;
	}
}
