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
	parseRegistrySemver,
	compareRegistrySemver,
	verifyRegistryArtifact,
	type VerifiedPackageArtifact,
} from './r03-f66-semver';

export const SUBWORKFLOW_REGISTRY_EVENT_TYPE =
	'com.kestrel.r03.sub_workflow_package_registry_semantic_versioning.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,128}$/),
	Name = z.string().regex(/^[a-z0-9][a-z0-9._-]{2,127}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Oci = z.string().regex(/^sha256:[a-f0-9]{64}$/);
const Semver = z
	.string()
	.min(5)
	.max(128)
	.refine((v) => {
		try {
			parseRegistrySemver(v);
			return true;
		} catch {
			return false;
		}
	});
const Visibility = z.enum(['private_org', 'public_marketplace']);
const Target = z.object({ ownerTenantId: Ref, packageName: Name }).strict();
export const CreateSubworkflowPackageSchema = z
	.object({
		packageName: Name,
		visibility: Visibility,
		semver: Semver,
		manifestDigest: Oci,
		revisionDigest: Hex,
	})
	.strict();
export const UpdateSubworkflowPackageSchema = z
	.object({
		ownerTenantId: Ref,
		packageName: Name,
		targetSemver: Semver,
		expectedGeneration: z.number().int().nonnegative(),
	})
	.strict();
const Pin = Target.extend({
	callerWorkflowId: Ref,
	semver: Semver,
	expectedVersion: z.number().int().nonnegative(),
}).strict();
type Principal = { tenantId: string; actorId: string };
type Action = 'publish_private' | 'publish_public' | 'use' | 'rollback_all';
type VisibilityType = z.infer<typeof Visibility>;
export type CreateSubworkflowPackageInput = z.infer<typeof CreateSubworkflowPackageSchema>;
export type UpdateSubworkflowPackageInput = z.infer<typeof UpdateSubworkflowPackageSchema>;
export type SubworkflowPackagePayload = {
	ownerTenantId: string;
	packageName: string;
	visibility: VisibilityType;
	semver: string;
	manifestDigest: string;
	workflowDigest: string;
	revisionDigest: string;
};
export type RegistryAuthority = {
	/** Derived from actual R22 ReBAC membership/publication and consumer rights. */
	authorize(
		p: Principal,
		target: { ownerTenantId: string; packageName: string },
		action: Action,
	): Promise<boolean>;
	authorizeCaller(
		p: Principal,
		callerWorkflowId: string,
		action: 'pin' | 'execute',
	): Promise<boolean>;
	/** Pull by immutable digest from approved OCI registry; do not trust tags. */
	readArtifact(
		p: Principal,
		request: { ownerTenantId: string; packageName: string; semver: string; manifestDigest: string },
	): Promise<VerifiedPackageArtifact | null>;
	/** Require canonical F05 signed revision verification and workflow bytes digest. */
	verifyRevision(
		p: Principal,
		request: { ownerTenantId: string; revisionDigest: string; workflowDigest: string },
	): Promise<boolean>;
};
type PackageRow = Record<string, unknown> & {
	id: string;
	owner_tenant_id: string;
	package_name: string;
	visibility: VisibilityType;
	latest_semver: string;
	version: number;
};
type ReleaseRow = Record<string, unknown> & {
	package_id: string;
	semver: string;
	manifest_digest: string;
	workflow_digest: string;
	revision_digest: string;
	receipt_id: string;
};
type PinRow = Record<string, unknown> & {
	tenant_id: string;
	package_id: string;
	caller_workflow_id: string;
	semver: string;
	version: number;
};
export class SubworkflowRegistryError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'SubworkflowRegistryError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new SubworkflowRegistryError(status, code, message);
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const packages = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_subworkflow_registry_f66');
const releases = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_subworkflow_releases_f66');
const pins = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_subworkflow_pins_f66');
const generations = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_subworkflow_generations_f66');
const scope = (p: Principal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
async function authorize(
	a: RegistryAuthority,
	p: Principal,
	target: { ownerTenantId: string; packageName: string },
	action: Action,
) {
	scope(p);
	if (!(await a.authorize(p, target, action)))
		throw fail('SUBWORKFLOW_FORBIDDEN', 'Registry access denied.', 403);
}
async function readPackage(
	db: SqlQueryExecutor,
	target: { ownerTenantId: string; packageName: string },
	lock = false,
) {
	return (
		(
			await db.query<PackageRow>(
				`SELECT * FROM ${packages(db)} WHERE owner_tenant_id=$1 AND package_name=$2${lock ? ' FOR UPDATE' : ''}`,
				[target.ownerTenantId, target.packageName],
			)
		).rows[0] ?? null
	);
}
async function release(db: SqlQueryExecutor, id: string, semver: string) {
	return (
		(
			await db.query<ReleaseRow>(
				`SELECT * FROM ${releases(db)} WHERE package_id=$1 AND semver=$2`,
				[id, semver],
			)
		).rows[0] ?? null
	);
}
function visible(p: Principal, row: PackageRow) {
	if (p.tenantId !== row.owner_tenant_id && row.visibility !== 'public_marketplace')
		throw fail('SUBWORKFLOW_FORBIDDEN', 'Private package.', 403);
}
async function verifyArtifact(
	a: RegistryAuthority,
	p: Principal,
	request: { ownerTenantId: string; packageName: string; semver: string; manifestDigest: string },
	visibility: VisibilityType,
	revisionDigest: string,
) {
	const artifact = await a.readArtifact(p, request);
	if (
		!artifact ||
		artifact.ownerTenantId !== request.ownerTenantId ||
		artifact.packageName !== request.packageName ||
		artifact.semver !== request.semver ||
		artifact.manifestDigest !== request.manifestDigest ||
		artifact.visibility !== visibility ||
		artifact.revisionDigest !== revisionDigest ||
		!Ref.safeParse(artifact.receiptId).success
	)
		throw fail(
			'SUBWORKFLOW_ARTIFACT_UNVERIFIED',
			'Artifact scope or publication receipt unavailable.',
			503,
		);
	const evidence = verifyRegistryArtifact(artifact);
	if (
		!(await a.verifyRevision(p, {
			ownerTenantId: request.ownerTenantId,
			revisionDigest: evidence.revisionDigest,
			workflowDigest: evidence.workflowDigest,
		}))
	)
		throw fail('SUBWORKFLOW_REVISION_UNVERIFIED', 'Signed workflow revision did not verify.', 403);
	return { ...evidence, receiptId: artifact.receiptId };
}
async function generation(db: SqlQueryExecutor, p: Principal, id: string) {
	await db.query(
		`INSERT INTO ${generations(db)}(tenant_id,package_id,generation) VALUES($1,$2,0) ON CONFLICT DO NOTHING`,
		[p.tenantId, id],
	);
	const row = (
		await db.query<{ generation: number }>(
			`SELECT generation FROM ${generations(db)} WHERE tenant_id=$1 AND package_id=$2 FOR UPDATE`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!row) throw new Error('Pin generation missing.');
	return row.generation;
}
async function advance(db: SqlQueryExecutor, p: Principal, id: string) {
	await db.query(
		`UPDATE ${generations(db)} SET generation=generation+1 WHERE tenant_id=$1 AND package_id=$2`,
		[p.tenantId, id],
	);
}
export class SubworkflowRegistryService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: RegistryAuthority,
	) {}
	/** Publish an already verified immutable OCI artifact, not a digest invented
	 * from user-supplied JSON. Signed F05 revision is the canonical source. */
	async create(p: Principal, key: string, raw: CreateSubworkflowPackageInput) {
		const input = CreateSubworkflowPackageSchema.parse(raw),
			target = { ownerTenantId: p.tenantId, packageName: input.packageName };
		await authorize(
			this.authority,
			p,
			target,
			input.visibility === 'public_marketplace' ? 'publish_public' : 'publish_private',
		);
		const artifact = await verifyArtifact(
			this.authority,
			p,
			{ ...target, semver: input.semver, manifestDigest: input.manifestDigest },
			input.visibility,
			input.revisionDigest,
		);
		const id = hash(['f66-package', p.tenantId, input.packageName]);
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f66.publish',
				idempotencyKey: key,
				request: { ...input, ...artifact },
			},
			async (db) => {
				await db.query(
					`INSERT INTO ${packages(db)}(id,owner_tenant_id,package_name,visibility,latest_semver) VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO NOTHING`,
					[id, p.tenantId, input.packageName, input.visibility, input.semver],
				);
				const row = await readPackage(db, target, true);
				if (!row || row.visibility !== input.visibility)
					throw fail(
						'SUBWORKFLOW_VISIBILITY_CONFLICT',
						'Package visibility cannot be silently changed.',
					);
				const previous = await release(db, id, input.semver);
				if (previous) {
					if (
						previous.manifest_digest !== artifact.manifestDigest ||
						previous.revision_digest !== artifact.revisionDigest ||
						previous.workflow_digest !== artifact.workflowDigest
					)
						throw fail('SUBWORKFLOW_VERSION_IMMUTABLE', 'Published version cannot be replaced.');
					return {
						id,
						semver: input.semver,
						manifestDigest: artifact.manifestDigest,
						alreadyPublished: true,
					};
				}
				// Equal precedence with different build metadata is allowed as an exact
				// pinned release, but does not replace the latest pointer.
				await db.query(
					`INSERT INTO ${releases(db)}(package_id,semver,manifest_digest,workflow_digest,revision_digest,receipt_id) VALUES($1,$2,$3,$4,$5,$6)`,
					[
						id,
						input.semver,
						artifact.manifestDigest,
						artifact.workflowDigest,
						artifact.revisionDigest,
						artifact.receiptId,
					],
				);
				if (compareRegistrySemver(input.semver, row.latest_semver) > 0) {
					await db.query(
						`UPDATE ${packages(db)} SET latest_semver=$2,version=version+1 WHERE id=$1`,
						[id, input.semver],
					);
					const consumers = await db.query<{ tenant_id: string; semver: string }>(
						`SELECT DISTINCT tenant_id,semver FROM ${pins(db)} WHERE package_id=$1`,
						[id],
					);
					const affected = new Set(
						consumers.rows
							.filter((r) => compareRegistrySemver(input.semver, r.semver) > 0)
							.map((r) => r.tenant_id),
					);
					for (const tenantId of affected)
						await new PostgresNrj8nOutbox(db).enqueue({
							tenantId,
							eventKey: hash(['f66-alert', id, input.semver, tenantId]),
							topic: 'nrj8n.package.update-available',
							payload: {
								packageId: id,
								semver: input.semver,
								manifestDigest: artifact.manifestDigest,
							},
						});
				}
				return {
					id,
					semver: input.semver,
					manifestDigest: artifact.manifestDigest,
					alreadyPublished: false,
				};
			},
		);
	}
	async pin(p: Principal, key: string, raw: z.input<typeof Pin>) {
		const input = Pin.parse(raw),
			target = { ownerTenantId: input.ownerTenantId, packageName: input.packageName };
		await authorize(this.authority, p, target, 'use');
		if (!(await this.authority.authorizeCaller(p, input.callerWorkflowId, 'pin')))
			throw fail('SUBWORKFLOW_CALLER_FORBIDDEN', 'Caller workflow access denied.', 403);
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f66.pin',
				idempotencyKey: key,
				request: { ...input },
			},
			async (db) => {
				const row = await readPackage(db, target, true);
				if (!row) throw fail('SUBWORKFLOW_NOT_FOUND', 'Package not found.', 404);
				visible(p, row);
				const found = await release(db, row.id, input.semver);
				if (!found) throw fail('SUBWORKFLOW_RELEASE_NOT_FOUND', 'Exact version not found.', 404);
				await generation(db, p, row.id);
				const current = (
					await db.query<PinRow>(
						`SELECT * FROM ${pins(db)} WHERE tenant_id=$1 AND package_id=$2 AND caller_workflow_id=$3 FOR UPDATE`,
						[p.tenantId, row.id, input.callerWorkflowId],
					)
				).rows[0];
				if ((current?.version ?? 0) !== input.expectedVersion)
					throw fail('SUBWORKFLOW_PIN_CONFLICT', 'Caller pin version changed.');
				if (current?.semver === input.semver)
					return {
						callerWorkflowId: input.callerWorkflowId,
						semver: input.semver,
						version: current.version,
					};
				await db.query(
					`INSERT INTO ${pins(db)} AS current_pin(tenant_id,package_id,caller_workflow_id,semver,version) VALUES($1,$2,$3,$4,1)
				ON CONFLICT(tenant_id,package_id,caller_workflow_id) DO UPDATE SET semver=EXCLUDED.semver,version=current_pin.version+1`,
					[p.tenantId, row.id, input.callerWorkflowId, input.semver],
				);
				await advance(db, p, row.id);
				return {
					callerWorkflowId: input.callerWorkflowId,
					semver: input.semver,
					version: (current?.version ?? 0) + 1,
				};
			},
		);
	}
	/** One transaction moves every pin in the authorized consumer tenant only.
	 * Other organizations' public-marketplace callers are never rewritten. */
	async update(p: Principal, key: string, raw: UpdateSubworkflowPackageInput) {
		const input = UpdateSubworkflowPackageSchema.parse(raw),
			target = { ownerTenantId: input.ownerTenantId, packageName: input.packageName };
		await authorize(this.authority, p, target, 'rollback_all');
		return await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f66.rollback',
				idempotencyKey: key,
				request: { ...input },
			},
			async (db) => {
				const row = await readPackage(db, target, true);
				if (!row) throw fail('SUBWORKFLOW_NOT_FOUND', 'Package not found.', 404);
				visible(p, row);
				const found = await release(db, row.id, input.targetSemver);
				if (!found)
					throw fail('SUBWORKFLOW_RELEASE_NOT_FOUND', 'Exact rollback version not found.', 404);
				const current = await generation(db, p, row.id);
				if (current !== input.expectedGeneration)
					throw fail('SUBWORKFLOW_GENERATION_CONFLICT', 'Caller pin set changed.');
				const count = await db.query(
					`UPDATE ${pins(db)} SET semver=$3,version=version+1 WHERE tenant_id=$1 AND package_id=$2 AND semver<>$3 RETURNING caller_workflow_id`,
					[p.tenantId, row.id, input.targetSemver],
				);
				await advance(db, p, row.id);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: hash(['f66-rollback', p.tenantId, row.id, current + 1]),
					topic: 'nrj8n.package.pins-rolled-back',
					payload: {
						packageId: row.id,
						semver: input.targetSemver,
						generation: current + 1,
						updated: count.rowCount,
					},
				});
				return { updated: count.rowCount, generation: current + 1, semver: input.targetSemver };
			},
		);
	}
	async getCallerGeneration(p: Principal, raw: z.input<typeof Target>) {
		const target = Target.parse(raw);
		await authorize(this.authority, p, target, 'rollback_all');
		const row = await readPackage(this.db, target);
		if (!row) throw fail('SUBWORKFLOW_NOT_FOUND', 'Package not found.', 404);
		visible(p, row);
		const result = await this.db.query<{ generation: number }>(
			`SELECT generation FROM ${generations(this.db)} WHERE tenant_id=$1 AND package_id=$2`,
			[p.tenantId, row.id],
		);
		return result.rows[0]?.generation ?? 0;
	}
	async resolve(p: Principal, raw: z.input<typeof Target> & { callerWorkflowId: string }) {
		const target = Target.parse({ ownerTenantId: raw.ownerTenantId, packageName: raw.packageName }),
			callerWorkflowId = Ref.parse(raw.callerWorkflowId);
		await authorize(this.authority, p, target, 'use');
		if (!(await this.authority.authorizeCaller(p, callerWorkflowId, 'execute')))
			throw fail('SUBWORKFLOW_CALLER_FORBIDDEN', 'Caller workflow access denied.', 403);
		const row = await readPackage(this.db, target);
		if (!row) throw fail('SUBWORKFLOW_NOT_FOUND', 'Package not found.', 404);
		visible(p, row);
		const pin = (
			await this.db.query<PinRow>(
				`SELECT * FROM ${pins(this.db)} WHERE tenant_id=$1 AND package_id=$2 AND caller_workflow_id=$3`,
				[p.tenantId, row.id, callerWorkflowId],
			)
		).rows[0];
		if (!pin) throw fail('SUBWORKFLOW_PIN_REQUIRED', 'An exact version pin is required.');
		const found = await release(this.db, row.id, pin.semver);
		if (!found) throw Error('Pinned release missing.');
		const artifact = await verifyArtifact(
			this.authority,
			p,
			{ ...target, semver: pin.semver, manifestDigest: found.manifest_digest },
			row.visibility,
			found.revision_digest,
		);
		if (artifact.workflowDigest !== found.workflow_digest)
			throw fail('SUBWORKFLOW_ARTIFACT_CONFLICT', 'Pinned artifact changed.');
		return {
			semver: pin.semver,
			manifestDigest: found.manifest_digest,
			workflowDigest: found.workflow_digest,
			revisionDigest: found.revision_digest,
			pinVersion: pin.version,
		};
	}
}
