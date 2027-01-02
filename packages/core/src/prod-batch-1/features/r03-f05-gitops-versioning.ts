import type { KeyObject } from 'node:crypto';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	type Nrj8nJson,
	PostgresNrj8nOutbox,
} from '../db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	sha256Canonical,
} from '../shared/resilience-and-crypto';
import {
	GITOPS_GENESIS,
	digestHex,
	evaluatePolicyDag,
	REQUIRED_GITOPS_POLICY,
	type GitOpsCommitManifest,
	type PolicyEvidence,
	signGitOpsManifest,
	verifyGitOpsManifest,
	type SealedWorkflowDefinition,
	sealWorkflowDefinition,
	openWorkflowDefinition,
} from './r03-f05-manifest';

const FEATURE_ID = 'R03-F05';
const CLOUD_EVENT_TYPE = 'com.kestrel.r03.gitops_workflow_versioning.v1';
const GITOPS_PROMOTION_TOPIC = 'nrj8n.gitops.promote';
const HexDigest = z.string().regex(/^[a-f0-9]{64}$/);
const SafeId = z.string().trim().min(1).max(255);
const Env = z.enum(['staging', 'production']);
export type GitOpsEnvironment = z.infer<typeof Env>;

function validBranch(branch: string) {
	return (
		/^[A-Za-z0-9._/-]{1,200}$/.test(branch) &&
		!branch.startsWith('/') &&
		!branch.startsWith('-') &&
		!branch.endsWith('/') &&
		!branch.endsWith('.') &&
		!branch.includes('..') &&
		!branch.includes('//') &&
		branch
			.split('/')
			.every((part) => part.length > 0 && !part.startsWith('.') && !part.endsWith('.lock')) &&
		branch !== 'HEAD'
	);
}
function validSemver(version: string) {
	return (
		/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.test(
			version,
		) &&
		version.length <= 64 &&
		(!version.includes('-') ||
			version
				.slice(version.indexOf('-') + 1)
				.split('.')
				.every((part) => !/^0\d+$/.test(part)))
	);
}

export const CreateGitOpsVersionSchema = z
	.object({
		workflowId: SafeId,
		branch: z.string().refine(validBranch),
		semver: z.string().refine(validSemver),
		parentDigest: HexDigest.default(GITOPS_GENESIS),
		workflowDefinition: z.record(z.string(), z.unknown()),
	})
	.strict();
export const UpdateGitOpsVersionSchema = z
	.object({
		action: z.enum(['promote', 'rollback']),
		targetEnvironment: Env,
		expectedActiveDigest: HexDigest.nullable(),
	})
	.strict();
export type CreateGitOpsVersionInput = z.infer<typeof CreateGitOpsVersionSchema>;
export type UpdateGitOpsVersionInput = z.infer<typeof UpdateGitOpsVersionSchema>;
export interface GitOpsPrincipal {
	readonly tenantId: string;
	readonly actorId: string;
}
export interface GitOpsCloudEventData {
	workflowId: string;
	branch: string;
	semver: string;
	revisionDigest: string;
	contentDigest: string;
	policyVerified: boolean;
	status: 'revision-registered';
	degradedFallbackUsed: boolean;
}
export interface GitOpsVersionPayload {
	workflowId: string;
	branch: string;
	semver: string;
	createdBy: string;
	parentDigest: string;
	contentDigest: string;
	requestDigest: string;
	revisionDigest: string;
	commitSignatureHex: string;
	manifest: GitOpsCommitManifest;
	policyEvidence: readonly PolicyEvidence[];
	policyVerified: true;
	encryptedDefinition: SealedWorkflowDefinition;
	cloudEvent: CloudEventEnvelope<GitOpsCloudEventData>;
	degradedFallbackUsed: boolean;
}
export class GitOpsVersioningError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'GitOpsVersioningError';
	}
}
export type GitOpsAuthorizer = (
	principal: GitOpsPrincipal,
	workflowId: string,
	action: 'create' | 'promote' | 'rollback' | 'deploy' | 'read',
	environment?: GitOpsEnvironment,
) => Promise<boolean>;
/** Trusted local policy evaluator; not client evidence and not external writes. */
export type GitOpsPolicyEvaluator = (
	db: SqlQueryExecutor,
	principal: GitOpsPrincipal,
	workflowId: string,
	definition: Record<string, unknown>,
) => Promise<readonly PolicyEvidence[]>;
export type GitOpsKeyResolver = (keyId: string) => Promise<KeyObject | null>;

type RevisionRow = FeatureStateRow<GitOpsVersionPayload>;
interface BranchHead extends Record<string, unknown> {
	revision_digest: string | null;
}
interface EnvironmentHead extends Record<string, unknown> {
	revision_digest: string | null;
	pending_promotion_id: string | null;
}
interface PromotionRow extends Record<string, unknown> {
	id: string;
	workflow_id: string;
	environment: GitOpsEnvironment;
	action: 'promote' | 'rollback';
	revision_id: string;
	revision_digest: string;
	expected_active_digest: string | null;
	requested_by: string;
	policy_digest: string;
	governance_json: Nrj8nJson | null;
	receipt_digest: string | null;
	status: 'queued' | 'applied';
}
function repoFor(db: SqlQueryExecutor) {
	return new PostgresFeatureStateRepository<GitOpsVersionPayload>(db, 'nrj8n_core_f05_state_f05');
}
function table(db: SqlQueryExecutor, name: string) {
	return qualifyNrj8nTable(db, name);
}
function requireScope(principal: GitOpsPrincipal, key: string) {
	for (const value of [principal.tenantId, principal.actorId, key])
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			Buffer.byteLength(value, 'utf8') > 255 ||
			value.includes('\0')
		) {
			throw new GitOpsVersioningError(400, 'INVALID_SCOPE', 'Invalid authenticated GitOps scope.');
		}
}

function collectWorkflowIdentities(nodes: unknown[]) {
	const ids = new Set<string>(),
		names = new Set<string>();
	for (const node of nodes) {
		if (!node || typeof node !== 'object' || Array.isArray(node))
			throw new GitOpsVersioningError(400, 'INVALID_WORKFLOW', 'Invalid workflow node.');
		const n = node as Record<string, unknown>;
		if (
			typeof n.id !== 'string' ||
			!n.id.trim() ||
			ids.has(n.id) ||
			typeof n.name !== 'string' ||
			!n.name.trim() ||
			names.has(n.name) ||
			typeof n.type !== 'string' ||
			!n.type.trim()
		)
			throw new GitOpsVersioningError(
				400,
				'INVALID_WORKFLOW',
				'Invalid or duplicate workflow identity.',
			);
		ids.add(n.id);
		names.add(n.name);
	}
	return names;
}

function validateWorkflowConnections(connections: object, names: Set<string>) {
	for (const [source, outputs] of Object.entries(connections)) {
		if (!names.has(source) || !outputs || typeof outputs !== 'object' || Array.isArray(outputs))
			throw new GitOpsVersioningError(
				400,
				'INVALID_WORKFLOW',
				'Unknown workflow connection source.',
			);
		for (const ports of Object.values(outputs)) {
			if (!Array.isArray(ports))
				throw new GitOpsVersioningError(400, 'INVALID_WORKFLOW', 'Invalid connection ports.');
			for (const links of ports) {
				if (links === null) continue;
				if (!Array.isArray(links))
					throw new GitOpsVersioningError(400, 'INVALID_WORKFLOW', 'Invalid workflow connection.');
				for (const candidate of links as unknown[]) {
					if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate))
						throw new GitOpsVersioningError(
							400,
							'INVALID_WORKFLOW',
							'Invalid workflow connection target.',
						);
					const link = candidate as Record<string, unknown>;
					if (typeof link.node !== 'string' || !names.has(link.node))
						throw new GitOpsVersioningError(
							400,
							'INVALID_WORKFLOW',
							'Unknown workflow connection target.',
						);
				}
			}
		}
	}
}

function definitionJson(definition: Record<string, unknown>) {
	let json: string;
	try {
		json = canonicalNrj8nJson(definition);
	} catch {
		throw new GitOpsVersioningError(400, 'INVALID_WORKFLOW', 'Workflow must be finite JSON.');
	}
	if (Buffer.byteLength(json, 'utf8') > 256 * 1024)
		throw new GitOpsVersioningError(400, 'INVALID_WORKFLOW', 'Workflow exceeds 256 KiB.');
	if (
		!Array.isArray(definition.nodes) ||
		definition.nodes.length < 1 ||
		definition.nodes.length > 500 ||
		!definition.connections ||
		typeof definition.connections !== 'object' ||
		Array.isArray(definition.connections)
	) {
		throw new GitOpsVersioningError(
			400,
			'INVALID_WORKFLOW',
			'Workflow nodes and connections are required.',
		);
	}
	const names = collectWorkflowIdentities(definition.nodes as unknown[]);
	validateWorkflowConnections(definition.connections, names);
	return json;
}

async function findRevision(
	db: SqlQueryExecutor,
	tenantId: string,
	workflowId: string,
	digest: string,
) {
	const r = await db.query<{ id: string }>(
		`SELECT id FROM ${table(db, 'nrj8n_core_f05_state_f05')}
		WHERE tenant_id=$1 AND workflow_id=$2 AND revision_digest=$3 LIMIT 1`,
		[tenantId, workflowId, digest],
	);
	return r.rows[0] ? await repoFor(db).findById(tenantId, r.rows[0].id) : null;
}

async function assertRevision(
	row: RevisionRow,
	encryptionKey: string,
	resolveKey: GitOpsKeyResolver,
) {
	const payload = row.payload,
		m = payload.manifest;
	try {
		if (
			m.tenantId !== row.tenantId ||
			m.workflowId !== payload.workflowId ||
			m.branch !== payload.branch ||
			m.semver !== payload.semver ||
			m.createdBy !== payload.createdBy ||
			m.parentDigest !== payload.parentDigest ||
			m.contentDigest !== payload.contentDigest ||
			evaluatePolicyDag(REQUIRED_GITOPS_POLICY, payload.policyEvidence).evidenceDigest !==
				m.policyEvidenceDigest
		)
			throw new Error('Invalid manifest scope.');
		const key = await resolveKey(m.keyId);
		if (!key || !verifyGitOpsManifest(m, payload.revisionDigest, payload.commitSignatureHex, key))
			throw new Error('Invalid Ed25519 signature.');
		const json = openWorkflowDefinition(
			encryptionKey,
			row.tenantId,
			payload.workflowId,
			payload.revisionDigest,
			payload.encryptedDefinition,
		);
		if (digestHex(json) !== payload.contentDigest) throw new Error('Workflow digest mismatch.');
		const definition: unknown = JSON.parse(json);
		if (
			!definition ||
			typeof definition !== 'object' ||
			Array.isArray(definition) ||
			definitionJson(definition as Record<string, unknown>) !== json
		)
			throw new Error('Invalid workflow snapshot.');
		return definition as Record<string, unknown>;
	} catch {
		throw new GitOpsVersioningError(
			403,
			'GITOPS_SIGNATURE_INVALID',
			'Signed workflow revision failed integrity checks.',
		);
	}
}

/** Scope-bound verified revision read for native host and F53 adapter.
 * Return the actual decrypted definition only to the trusted bridge; normal
 * REST metadata handlers intentionally omit it. */
export async function readVerifiedGitOpsRevision(
	db: SqlQueryExecutor,
	principal: GitOpsPrincipal,
	workflowId: string,
	revisionDigest: string,
	encryptionKey: string,
	resolveKey: GitOpsKeyResolver,
	authorize: GitOpsAuthorizer,
) {
	requireScope(principal, 'read-revision');
	HexDigest.parse(revisionDigest);
	if (!(await authorize(principal, workflowId, 'read')))
		throw new GitOpsVersioningError(
			404,
			'GITOPS_VERSION_NOT_FOUND',
			'Workflow revision not found.',
		);
	const row = await findRevision(db, principal.tenantId, workflowId, revisionDigest);
	if (!row)
		throw new GitOpsVersioningError(
			404,
			'GITOPS_VERSION_NOT_FOUND',
			'Workflow revision not found.',
		);
	const definition = await assertRevision(row, encryptionKey, resolveKey);
	return {
		revisionId: row.id,
		revisionDigest: row.payload.revisionDigest,
		manifest: row.payload.manifest,
		commitSignatureHex: row.payload.commitSignatureHex,
		definition,
	};
}

export async function readVerifiedGitOpsRevisionById(
	db: SqlQueryExecutor,
	principal: GitOpsPrincipal,
	workflowId: string,
	id: string,
	encryptionKey: string,
	resolveKey: GitOpsKeyResolver,
	authorize: GitOpsAuthorizer,
) {
	requireScope(principal, 'read-revision-id');
	SafeId.parse(id);
	const row = await repoFor(db).findById(principal.tenantId, id);
	if (!row || row.payload.workflowId !== workflowId)
		throw new GitOpsVersioningError(
			404,
			'GITOPS_VERSION_NOT_FOUND',
			'Workflow revision not found.',
		);
	return await readVerifiedGitOpsRevision(
		db,
		principal,
		workflowId,
		row.payload.revisionDigest,
		encryptionKey,
		resolveKey,
		authorize,
	);
}

export async function listGitOpsRevisionMetadata(
	db: SqlQueryExecutor,
	principal: GitOpsPrincipal,
	workflowId: string,
	encryptionKey: string,
	resolveKey: GitOpsKeyResolver,
	authorize: GitOpsAuthorizer,
	limit = 20,
) {
	if (
		!Number.isInteger(limit) ||
		limit < 1 ||
		limit > 50 ||
		!(await authorize(principal, workflowId, 'read'))
	)
		throw new GitOpsVersioningError(
			404,
			'GITOPS_VERSION_NOT_FOUND',
			'Workflow revision not found.',
		);
	const rows = await db.query<{ revision_digest: string }>(
		`SELECT revision_digest FROM ${table(db, 'nrj8n_core_f05_state_f05')} WHERE tenant_id=$1 AND workflow_id=$2 ORDER BY created_at DESC,id LIMIT $3`,
		[principal.tenantId, workflowId, limit],
	);
	const result = [];
	for (const row of rows.rows) {
		const v = await findRevision(db, principal.tenantId, workflowId, row.revision_digest);
		if (!v)
			throw new GitOpsVersioningError(
				404,
				'GITOPS_VERSION_NOT_FOUND',
				'Workflow revision not found.',
			);
		await assertRevision(v, encryptionKey, resolveKey);
		result.push({
			revisionId: v.id,
			revisionDigest: v.payload.revisionDigest,
			manifest: v.payload.manifest,
			commitSignatureHex: v.payload.commitSignatureHex,
		});
	}
	return result;
}

async function readGitOpsPromotionRow(
	db: SqlQueryExecutor,
	principal: GitOpsPrincipal,
	workflowId: string,
	id: string,
	authorize: GitOpsAuthorizer,
) {
	SafeId.parse(id);
	if (!(await authorize(principal, workflowId, 'read')))
		throw new GitOpsVersioningError(
			404,
			'GITOPS_VERSION_NOT_FOUND',
			'Workflow promotion not found.',
		);
	const row = (
		await db.query<PromotionRow>(
			`SELECT * FROM ${table(db, 'nrj8n_gitops_promotions_f05')} WHERE tenant_id=$1 AND workflow_id=$2 AND id=$3`,
			[principal.tenantId, workflowId, id],
		)
	).rows[0];
	if (!row)
		throw new GitOpsVersioningError(
			404,
			'GITOPS_VERSION_NOT_FOUND',
			'Workflow promotion not found.',
		);
	return row;
}
function promotionDto(row: PromotionRow) {
	return {
		id: row.id,
		workflowId: row.workflow_id,
		environment: row.environment,
		action: row.action,
		revisionDigest: row.revision_digest,
		expectedActiveDigest: row.expected_active_digest,
		status: row.status,
	};
}
export async function readGitOpsPromotionMetadata(
	db: SqlQueryExecutor,
	principal: GitOpsPrincipal,
	workflowId: string,
	id: string,
	authorize: GitOpsAuthorizer,
) {
	return promotionDto(await readGitOpsPromotionRow(db, principal, workflowId, id, authorize));
}
/** Server-only receipt lookup. Raw governance is never sent to browser GET. */
export async function readGitOpsPromotionEvidence(
	db: SqlQueryExecutor,
	principal: GitOpsPrincipal,
	workflowId: string,
	id: string,
	authorize: GitOpsAuthorizer,
) {
	const row = await readGitOpsPromotionRow(db, principal, workflowId, id, authorize);
	return {
		...promotionDto(row),
		requestedBy: row.requested_by,
		receiptDigest: row.receipt_digest,
		governance: row.governance_json,
	};
}

export class GitOpsVersioningService {
	constructor(private readonly repo: PostgresFeatureStateRepository<GitOpsVersionPayload>) {}
	async list(tenantId: string, limit = 50, offset = 0) {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}
	async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}
	async remove(principal: GitOpsPrincipal, id: string): Promise<boolean> {
		if (!(await this.repo.findById(principal.tenantId, id))) return false;
		throw new GitOpsVersioningError(
			409,
			'GITOPS_REVISION_IMMUTABLE',
			'Signed workflow revisions cannot be deleted.',
		);
	}
}

export async function createGitOpsRevisionTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: GitOpsPrincipal,
	key: string,
	raw: CreateGitOpsVersionInput,
	encryptionKey: string,
	privateKey: KeyObject,
	resolveKey: GitOpsKeyResolver,
	authorize: GitOpsAuthorizer,
	policy: GitOpsPolicyEvaluator,
) {
	requireScope(principal, key);
	const input = CreateGitOpsVersionSchema.parse(raw),
		json = definitionJson(input.workflowDefinition);
	const requestDigest = sha256Canonical({ actorId: principal.actorId, ...input });
	if (!(await authorize(principal, input.workflowId, 'create')))
		throw new GitOpsVersioningError(403, 'GITOPS_FORBIDDEN', 'Workflow revision access denied.');
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.gitops.create',
			idempotencyKey: key,
			request: { requestDigest },
		},
		async (db) => {
			const startedAt = Date.now();
			if (!(await authorize(principal, input.workflowId, 'create')))
				throw new GitOpsVersioningError(
					403,
					'GITOPS_FORBIDDEN',
					'Workflow revision access denied.',
				);
			const repo = repoFor(db),
				prior = await repo.findByIdempotencyKey(principal.tenantId, key);
			if (prior) {
				if (
					prior.payload.requestDigest !== requestDigest ||
					prior.payload.createdBy !== principal.actorId
				)
					throw new GitOpsVersioningError(
						409,
						'IDEMPOTENCY_PAYLOAD_CONFLICT',
						'Revision key already belongs to another request.',
					);
				return {
					revisionId: prior.id,
					revisionDigest: prior.payload.revisionDigest,
					status: 'revision-registered',
				};
			}
			const branches = table(db, 'nrj8n_gitops_branch_heads_f05');
			await db.query(
				`INSERT INTO ${branches}(tenant_id,workflow_id,branch,revision_digest) VALUES($1,$2,$3,NULL) ON CONFLICT DO NOTHING`,
				[principal.tenantId, input.workflowId, input.branch],
			);
			const locked = await db.query<BranchHead>(
				`SELECT revision_digest FROM ${branches} WHERE tenant_id=$1 AND workflow_id=$2 AND branch=$3 FOR UPDATE`,
				[principal.tenantId, input.workflowId, input.branch],
			);
			const previous = locked.rows[0]?.revision_digest;
			if (previous === undefined || (previous !== null && previous !== input.parentDigest))
				throw new GitOpsVersioningError(
					409,
					'GITOPS_PARENT_CONFLICT',
					'Branch head changed; rebase against its actual revision.',
				);
			if (input.parentDigest !== GITOPS_GENESIS) {
				const parent = await findRevision(
					db,
					principal.tenantId,
					input.workflowId,
					input.parentDigest,
				);
				if (!parent)
					throw new GitOpsVersioningError(
						409,
						'GITOPS_PARENT_NOT_FOUND',
						'Signed parent revision not found in workflow.',
					);
				await assertRevision(parent, encryptionKey, resolveKey);
			}
			const duplicate = await db.query(
				`SELECT id FROM ${table(db, 'nrj8n_core_f05_state_f05')} WHERE tenant_id=$1
			AND workflow_id=$2 AND branch=$3 AND semver=$4`,
				[principal.tenantId, input.workflowId, input.branch, input.semver],
			);
			if (duplicate.rowCount !== 0)
				throw new GitOpsVersioningError(
					409,
					'GITOPS_VERSION_EXISTS',
					'Workflow branch version already exists.',
				);
			let evidence: ReturnType<typeof evaluatePolicyDag>;
			try {
				evidence = evaluatePolicyDag(
					REQUIRED_GITOPS_POLICY,
					await policy(db, principal, input.workflowId, input.workflowDefinition),
				);
			} catch {
				throw new GitOpsVersioningError(
					403,
					'GITOPS_POLICY_FAILED',
					'Trusted policy DAG failed or evidence incomplete.',
				);
			}
			const signed = signGitOpsManifest(
				{
					tenantId: principal.tenantId,
					createdBy: principal.actorId,
					workflowId: input.workflowId,
					branch: input.branch,
					semver: input.semver,
					parentDigest: input.parentDigest,
					contentDigest: digestHex(json),
					policyEvidenceDigest: evidence.evidenceDigest,
				},
				privateKey,
			);
			const payload: GitOpsVersionPayload = {
				workflowId: input.workflowId,
				branch: input.branch,
				semver: input.semver,
				createdBy: principal.actorId,
				parentDigest: input.parentDigest,
				contentDigest: signed.manifest.contentDigest,
				requestDigest,
				revisionDigest: signed.revisionDigest,
				commitSignatureHex: signed.commitSignatureHex,
				manifest: signed.manifest,
				policyEvidence: evidence.ordered,
				policyVerified: true,
				degradedFallbackUsed: true,
				encryptedDefinition: sealWorkflowDefinition(
					encryptionKey,
					principal.tenantId,
					input.workflowId,
					signed.revisionDigest,
					json,
				),
				cloudEvent: buildCloudEventEnvelope<GitOpsCloudEventData>({
					type: CLOUD_EVENT_TYPE,
					source: '/nrj8n/gitops',
					subject: signed.revisionDigest,
					tenantId: principal.tenantId,
					data: {
						workflowId: input.workflowId,
						branch: input.branch,
						semver: input.semver,
						revisionDigest: signed.revisionDigest,
						contentDigest: signed.manifest.contentDigest,
						policyVerified: true,
						status: 'revision-registered',
						degradedFallbackUsed: true,
					},
				}),
			};
			const created = await repo.createIdempotent({
				tenantId: principal.tenantId,
				idempotencyKey: key,
				status: 'draft',
				payload,
				auditChecksum: sha256Canonical(payload),
			});
			if (created.deduplicated)
				throw new GitOpsVersioningError(
					409,
					'GITOPS_REVISION_CONFLICT',
					'Revision reservation changed.',
				);
			await db.query(
				`UPDATE ${branches} SET revision_digest=$1 WHERE tenant_id=$2 AND workflow_id=$3 AND branch=$4`,
				[signed.revisionDigest, principal.tenantId, input.workflowId, input.branch],
			);
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: FEATURE_ID,
				entityId: created.record.id,
				action: 'revision_registered',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
			await new PostgresNrj8nOutbox(db).enqueue({
				tenantId: principal.tenantId,
				eventKey: `gitops:revision:${created.record.id}`,
				topic: 'nrj8n.gitops.revision.registered',
				payload: { revisionId: created.record.id, revisionDigest: signed.revisionDigest },
			});
			return {
				revisionId: created.record.id,
				revisionDigest: signed.revisionDigest,
				status: 'revision-registered',
			};
		},
	);
}

async function lockEnvironment(
	db: SqlQueryExecutor,
	tenantId: string,
	workflowId: string,
	environment: GitOpsEnvironment,
) {
	const heads = table(db, 'nrj8n_gitops_env_heads_f05');
	await db.query(
		`INSERT INTO ${heads}(tenant_id,workflow_id,environment) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`,
		[tenantId, workflowId, environment],
	);
	const locked = await db.query<EnvironmentHead>(
		`SELECT revision_digest,pending_promotion_id FROM ${heads} WHERE tenant_id=$1 AND workflow_id=$2 AND environment=$3 FOR UPDATE`,
		[tenantId, workflowId, environment],
	);
	if (!locked.rows[0]) throw new Error('Environment lock missing.');
	return locked.rows[0];
}

async function isAncestor(
	db: SqlQueryExecutor,
	tenantId: string,
	workflowId: string,
	ancestor: string,
	descendant: string,
	encryptionKey: string,
	resolveKey: GitOpsKeyResolver,
) {
	const seen = new Set<string>();
	let current = descendant;
	for (let depth = 0; depth < 1000 && current !== GITOPS_GENESIS; depth += 1) {
		if (seen.has(current)) return false;
		seen.add(current);
		const row = await findRevision(db, tenantId, workflowId, current);
		if (!row) return false;
		await assertRevision(row, encryptionKey, resolveKey);
		if (row.payload.parentDigest === ancestor) return true;
		current = row.payload.parentDigest;
	}
	return false;
}

/** Exact governance decision identity ignores only re-observation time, so a
 * lost acknowledgement can replay the same reviewed head without changing
 * evidence or activating a second promotion. */
function gitOpsGovernanceDigest(governance: Nrj8nJson | null) {
	if (governance === null) return null;
	if (
		typeof governance === 'object' &&
		!Array.isArray(governance) &&
		governance.review &&
		typeof governance.review === 'object' &&
		!Array.isArray(governance.review)
	) {
		const { observedAtMs: _observed, ...review } = governance.review;
		return sha256Canonical({ ...governance, review });
	}
	return sha256Canonical(governance);
}
export async function queueGitOpsPromotionTransaction(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	principal: GitOpsPrincipal,
	id: string,
	key: string,
	raw: UpdateGitOpsVersionInput,
	encryptionKey: string,
	resolveKey: GitOpsKeyResolver,
	authorize: GitOpsAuthorizer,
	policy: GitOpsPolicyEvaluator,
	governance: Nrj8nJson | null = null,
) {
	requireScope(principal, key);
	const input = UpdateGitOpsVersionSchema.parse(raw),
		initial = await repoFor(db).findById(principal.tenantId, id);
	if (
		!initial ||
		!(await authorize(principal, initial.payload.workflowId, input.action, input.targetEnvironment))
	)
		throw new GitOpsVersioningError(
			404,
			'GITOPS_VERSION_NOT_FOUND',
			'Workflow revision not found.',
		);
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.gitops.queue-promotion',
			idempotencyKey: key,
			request: {
				id,
				...input,
				...(governance === null ? {} : { governanceDigest: gitOpsGovernanceDigest(governance) }),
			},
		},
		async (transaction) => {
			const startedAt = Date.now();
			const revision = await repoFor(transaction).findById(principal.tenantId, id);
			if (
				!revision ||
				!(await authorize(
					principal,
					revision.payload.workflowId,
					input.action,
					input.targetEnvironment,
				))
			)
				throw new GitOpsVersioningError(
					404,
					'GITOPS_VERSION_NOT_FOUND',
					'Workflow revision not found.',
				);
			const definition = await assertRevision(revision, encryptionKey, resolveKey);
			const workflowId = revision.payload.workflowId;
			// Lock staging before production on every production transition.
			const staging =
				input.targetEnvironment === 'production'
					? await lockEnvironment(transaction, principal.tenantId, workflowId, 'staging')
					: null;
			const current = await lockEnvironment(
				transaction,
				principal.tenantId,
				workflowId,
				input.targetEnvironment,
			);
			if (input.targetEnvironment === 'staging') {
				const production = await lockEnvironment(
					transaction,
					principal.tenantId,
					workflowId,
					'production',
				);
				if (production.pending_promotion_id)
					throw new GitOpsVersioningError(
						409,
						'GITOPS_PRODUCTION_PENDING',
						'Staging cannot change during a pending production deployment.',
					);
			}
			if (
				current.pending_promotion_id ||
				current.revision_digest !== input.expectedActiveDigest ||
				current.revision_digest === revision.payload.revisionDigest
			) {
				throw new GitOpsVersioningError(
					409,
					'GITOPS_ENVIRONMENT_CONFLICT',
					'Environment changed or another deployment is pending.',
				);
			}
			if (
				input.action === 'promote' &&
				input.targetEnvironment === 'production' &&
				(!staging ||
					staging.revision_digest !== revision.payload.revisionDigest ||
					staging.pending_promotion_id !== null)
			) {
				throw new GitOpsVersioningError(
					409,
					'GITOPS_STAGING_REQUIRED',
					'Production promotion requires actually applied staging revision.',
				);
			}
			if (
				input.action === 'rollback' &&
				(!current.revision_digest ||
					!(await isAncestor(
						transaction,
						principal.tenantId,
						workflowId,
						revision.payload.revisionDigest,
						current.revision_digest,
						encryptionKey,
						resolveKey,
					)))
			) {
				throw new GitOpsVersioningError(
					409,
					'GITOPS_ROLLBACK_NOT_ANCESTOR',
					'Rollback target must be a verified ancestor of the active revision.',
				);
			}
			let evidence: ReturnType<typeof evaluatePolicyDag>;
			try {
				evidence = evaluatePolicyDag(
					REQUIRED_GITOPS_POLICY,
					await policy(transaction, principal, workflowId, definition),
				);
			} catch {
				throw new GitOpsVersioningError(
					403,
					'GITOPS_POLICY_FAILED',
					'Current trusted policy failed.',
				);
			}
			const promotionId = randomUUID(),
				promotions = table(transaction, 'nrj8n_gitops_promotions_f05');
			await transaction.query(
				`INSERT INTO ${promotions}(id,tenant_id,workflow_id,environment,action,revision_id,revision_digest,expected_active_digest,requested_by,policy_digest,governance_json,status)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,'queued')`,
				[
					promotionId,
					principal.tenantId,
					workflowId,
					input.targetEnvironment,
					input.action,
					id,
					revision.payload.revisionDigest,
					input.expectedActiveDigest,
					principal.actorId,
					evidence.evidenceDigest,
					governance === null ? null : canonicalNrj8nJson(governance),
				],
			);
			await transaction.query(
				`UPDATE ${table(transaction, 'nrj8n_gitops_env_heads_f05')} SET pending_promotion_id=$1
			WHERE tenant_id=$2 AND workflow_id=$3 AND environment=$4`,
				[promotionId, principal.tenantId, workflowId, input.targetEnvironment],
			);
			await new PostgresNrj8nOutbox(transaction).enqueue({
				tenantId: principal.tenantId,
				eventKey: `gitops:promotion:${promotionId}`,
				topic: GITOPS_PROMOTION_TOPIC,
				payload: { promotionId, revisionDigest: revision.payload.revisionDigest },
			});
			await new PostgresUsageLedgerRepository(transaction).append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: FEATURE_ID,
				entityId: promotionId,
				action: `queue_${input.action}_${input.targetEnvironment}`,
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
			return {
				promotionId,
				revisionDigest: revision.payload.revisionDigest,
				environment: input.targetEnvironment,
				status: 'queued',
				activeDigest: current.revision_digest,
			};
		},
	);
}

export async function readGitOpsEnvironment(
	db: SqlQueryExecutor,
	principal: GitOpsPrincipal,
	workflowId: string,
	environment: GitOpsEnvironment,
	authorize: GitOpsAuthorizer,
) {
	if (!(await authorize(principal, workflowId, 'read', environment)))
		throw new GitOpsVersioningError(404, 'GITOPS_VERSION_NOT_FOUND', 'Workflow not found.');
	const rows = await db.query<EnvironmentHead>(
		`SELECT revision_digest,pending_promotion_id FROM ${table(db, 'nrj8n_gitops_env_heads_f05')} WHERE tenant_id=$1 AND workflow_id=$2 AND environment=$3`,
		[principal.tenantId, workflowId, environment],
	);
	return {
		activeDigest: rows.rows[0]?.revision_digest ?? null,
		pendingPromotionId: rows.rows[0]?.pending_promotion_id ?? null,
	};
}

/** Provider must enforce actual Git/deployment expected-head CAS, policy and
 * idempotent stable operationId. No provider configuration is invented. */
export type GitOpsDeployAdapter = (request: {
	principal: GitOpsPrincipal;
	operationId: string;
	promotionId: string;
	action: 'promote' | 'rollback';
	governance: Nrj8nJson | null;
	environment: GitOpsEnvironment;
	expectedActiveDigest: string | null;
	revisionDigest: string;
	manifest: GitOpsCommitManifest;
	signatureHex: string;
	definition: Record<string, unknown>;
	signal: AbortSignal;
}) => Promise<unknown>;
const ReceiptSchema = z
	.object({
		operationId: SafeId,
		promotionId: SafeId,
		environment: Env,
		revisionDigest: HexDigest,
		applied: z.literal(true),
		receiptId: SafeId,
	})
	.strict();
type PromotionLease = { id: string; leaseId: string; promotionId: string; revisionDigest: string };

async function boundedDeploy(work: (signal: AbortSignal) => Promise<unknown>) {
	const controller = new AbortController();
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			work(controller.signal),
			new Promise<never>((_resolve, reject) => {
				timer = setTimeout(() => {
					controller.abort();
					reject(new Error('GitOps adapter deadline exceeded.'));
				}, 20_000);
			}),
		]);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

async function finishPromotion(
	coordinator: Nrj8nMutationCoordinator,
	worker: GitOpsPrincipal,
	lease: PromotionLease,
	receiptDigest: string | null,
) {
	return await coordinator.execute(
		{
			...worker,
			operation: 'nrj8n.gitops.complete-promotion',
			idempotencyKey: sha256Canonical({ id: lease.id, leaseId: lease.leaseId }),
			request: { ...lease, receiptDigest },
		},
		async (db) => {
			const startedAt = Date.now();
			const outboxTable = table(db, 'nrj8n_mutation_outbox');
			const locked = await db.query(
				`SELECT id FROM ${outboxTable} WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic=$4
			AND delivered_at IS NULL AND lease_until>clock_timestamp() AND payload_json->>'promotionId'=$5 AND payload_json->>'revisionDigest'=$6 FOR UPDATE`,
				[
					worker.tenantId,
					lease.id,
					lease.leaseId,
					GITOPS_PROMOTION_TOPIC,
					lease.promotionId,
					lease.revisionDigest,
				],
			);
			if (locked.rowCount !== 1)
				throw new GitOpsVersioningError(409, 'GITOPS_LEASE_LOST', 'Promotion lease expired.');
			const promotions = table(db, 'nrj8n_gitops_promotions_f05');
			const found = await db.query<PromotionRow>(
				`SELECT * FROM ${promotions} WHERE tenant_id=$1 AND id=$2`,
				[worker.tenantId, lease.promotionId],
			);
			const p = found.rows[0];
			if (!p || p.status !== 'queued' || p.revision_digest !== lease.revisionDigest)
				throw new GitOpsVersioningError(409, 'GITOPS_PROMOTION_CHANGED', 'Promotion changed.');
			const current = await lockEnvironment(db, worker.tenantId, p.workflow_id, p.environment);
			if (
				current.pending_promotion_id !== p.id ||
				current.revision_digest !== p.expected_active_digest
			)
				throw new GitOpsVersioningError(409, 'GITOPS_ENVIRONMENT_CONFLICT', 'Environment changed.');
			const outbox = new PostgresNrj8nOutbox(db);
			if (receiptDigest === null) {
				if (!(await outbox.retry(worker.tenantId, lease.id, lease.leaseId, 5)))
					throw new GitOpsVersioningError(409, 'GITOPS_LEASE_LOST', 'Promotion lease expired.');
				return { promotionId: p.id, status: 'retrying', activeDigest: current.revision_digest };
			}
			if (!(await outbox.complete(worker.tenantId, lease.id, lease.leaseId)))
				throw new GitOpsVersioningError(409, 'GITOPS_LEASE_LOST', 'Promotion lease expired.');
			const applied = await db.query(
				`UPDATE ${promotions} SET status='applied',receipt_digest=$1,applied_at=clock_timestamp() WHERE tenant_id=$2 AND id=$3 AND status='queued' RETURNING id`,
				[receiptDigest, worker.tenantId, p.id],
			);
			if (applied.rowCount !== 1)
				throw new GitOpsVersioningError(409, 'GITOPS_PROMOTION_CHANGED', 'Promotion changed.');
			await db.query(
				`UPDATE ${table(db, 'nrj8n_gitops_env_heads_f05')} SET revision_digest=$1,pending_promotion_id=NULL WHERE tenant_id=$2 AND workflow_id=$3 AND environment=$4`,
				[p.revision_digest, worker.tenantId, p.workflow_id, p.environment],
			);
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: worker.tenantId,
				actorId: worker.actorId,
				featureId: FEATURE_ID,
				entityId: p.id,
				action: `applied_${p.action}_${p.environment}`,
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
			return { promotionId: p.id, status: 'applied', activeDigest: p.revision_digest };
		},
	);
}

export async function dispatchGitOpsPromotion(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	worker: GitOpsPrincipal,
	encryptionKey: string,
	resolveKey: GitOpsKeyResolver,
	authorize: GitOpsAuthorizer,
	policy: GitOpsPolicyEvaluator,
	deploy: GitOpsDeployAdapter,
) {
	requireScope(worker, 'dispatch');
	const claims = await new PostgresNrj8nOutbox(db).claim(
		worker.tenantId,
		1,
		60,
		GITOPS_PROMOTION_TOPIC,
	);
	for (const claim of claims) {
		const data = claim.payload;
		if (
			!data ||
			typeof data !== 'object' ||
			Array.isArray(data) ||
			typeof data.promotionId !== 'string' ||
			typeof data.revisionDigest !== 'string'
		)
			throw new GitOpsVersioningError(409, 'INVALID_PROMOTION_INTENT', 'Invalid promotion intent.');
		const found = await db.query<PromotionRow>(
			`SELECT * FROM ${table(db, 'nrj8n_gitops_promotions_f05')} WHERE tenant_id=$1 AND id=$2`,
			[worker.tenantId, data.promotionId],
		);
		const p = found.rows[0];
		if (!p || p.status !== 'queued' || p.revision_digest !== data.revisionDigest)
			throw new GitOpsVersioningError(409, 'GITOPS_PROMOTION_CHANGED', 'Promotion changed.');
		const revision = await repoFor(db).findById(worker.tenantId, p.revision_id);
		if (
			!revision ||
			revision.payload.revisionDigest !== p.revision_digest ||
			revision.payload.workflowId !== p.workflow_id
		)
			throw new GitOpsVersioningError(
				409,
				'GITOPS_REVISION_CONFLICT',
				'Promotion revision changed.',
			);
		const requester = { tenantId: worker.tenantId, actorId: p.requested_by };
		const operationId = `gitops:${p.id}`;
		let receiptDigest: string | null = null;
		try {
			const response = await boundedDeploy(async (signal) => {
				if (
					!(await authorize(worker, p.workflow_id, 'deploy', p.environment)) ||
					!(await authorize(requester, p.workflow_id, p.action, p.environment))
				)
					return null;
				const current = await readGitOpsEnvironment(
					db,
					worker,
					p.workflow_id,
					p.environment,
					authorize,
				);
				if (
					current.activeDigest !== p.expected_active_digest ||
					current.pendingPromotionId !== p.id
				)
					return null;
				if (p.action === 'promote' && p.environment === 'production') {
					const stage = await readGitOpsEnvironment(
						db,
						worker,
						p.workflow_id,
						'staging',
						authorize,
					);
					if (stage.activeDigest !== p.revision_digest || stage.pendingPromotionId !== null)
						return null;
				}
				const definition = await assertRevision(revision, encryptionKey, resolveKey);
				evaluatePolicyDag(
					REQUIRED_GITOPS_POLICY,
					await policy(db, requester, p.workflow_id, definition),
				);
				if (signal.aborted) return null;
				return ReceiptSchema.parse(
					await deploy({
						principal: requester,
						operationId,
						promotionId: p.id,
						action: p.action,
						governance: p.governance_json,
						environment: p.environment,
						expectedActiveDigest: p.expected_active_digest,
						revisionDigest: p.revision_digest,
						manifest: revision.payload.manifest,
						signatureHex: revision.payload.commitSignatureHex,
						definition,
						signal,
					}),
				);
			});
			if (response) {
				const receipt = ReceiptSchema.parse(response);
				if (
					receipt.operationId === operationId &&
					receipt.promotionId === p.id &&
					receipt.environment === p.environment &&
					receipt.revisionDigest === p.revision_digest
				)
					receiptDigest = sha256Canonical(receipt);
			}
		} catch {
			/* Unverified external receipt or policy/provider outage: retain queued intent. */
		}
		return await finishPromotion(
			coordinator,
			worker,
			{
				id: claim.id,
				leaseId: claim.leaseId,
				promotionId: p.id,
				revisionDigest: p.revision_digest,
			},
			receiptDigest,
		);
	}
	return null;
}
