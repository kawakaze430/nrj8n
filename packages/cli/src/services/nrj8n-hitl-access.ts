import type { DatabaseConfig } from '@n8n/config';
import { type DataSource, Person, ProjectRelation, SharedWorkflow, WorkflowEntity, type EntityManager } from '@n8n/db';
import { TooManyRequestsError } from '@n8n/errors';
import { In } from '@n8n/typeorm';
import { assertHitlApprovalEvidence, createNrj8nQueryExecutor, PostgresFeatureStateRepository, type HitlApprovalPayload, type SqlQueryExecutor } from 'n8n-core';
import { EventEmitter } from 'node:events';

import { userHasScopes } from '@/permissions.ee/check-access';

export type ApprovalRow = NonNullable<
	Awaited<ReturnType<PostgresFeatureStateRepository<HitlApprovalPayload>['findById']>>
>;

const updates = new EventEmitter();
updates.setMaxListeners(0);
const streams = new Map<string, number>();
const actorStreams = new Map<string, number>();
let allStreams = 0;
export const updateKey = (projectId: string, id: string) => JSON.stringify([projectId, id]);
export function notifyHitlChange(projectId: string, id: string) {
	updates.emit(updateKey(projectId, id));
}
export async function waitForChange(channel: string, signal: AbortSignal) {
	return await new Promise<void>((resolve) => {
		const done = () => {
			clearTimeout(timer);
			updates.off(channel, done);
			signal.removeEventListener('abort', done);
			resolve();
		};
		const timer = setTimeout(done, 250);
		updates.once(channel, done);
		signal.addEventListener('abort', done, { once: true });
		if (signal.aborted) done();
	});
}
export function reserveStream(projectId: string, actorId: string) {
	const actorKey = JSON.stringify([projectId, actorId]),
		total = streams.get(projectId) ?? 0,
		own = actorStreams.get(actorKey) ?? 0;
	if (allStreams >= 512 || total >= 100 || own >= 5) throw new TooManyRequestsError('Too many active approval streams.');
	allStreams++;
	streams.set(projectId, total + 1);
	actorStreams.set(actorKey, own + 1);
	let active = true;
	return () => {
		if (!active) return;
		active = false;
		allStreams--;
		for (const [map, key] of [
			[streams, projectId],
			[actorStreams, actorKey],
		] as const) {
			const count = map.get(key) ?? 1;
			if (count <= 1) map.delete(key);
			else map.set(key, count - 1);
		}
	};
}
export const USER_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function snapshot(row: ApprovalRow, actorId: string) {
	assertHitlApprovalEvidence(row);
	return {
		id: row.id,
		workflowId: row.payload.workflowId,
		nodeId: row.payload.nodeId,
		title: row.payload.title,
		status: row.status,
		version: row.version,
		lamportClock: row.payload.lamportClock,
		requiredQuorum: row.payload.requiredQuorum,
		approvals: row.payload.decisions.filter((vote) => vote.decision === 'approve').length,
		decisionCount: row.payload.decisions.length,
		ownDecision: row.payload.decisions.find((vote) => vote.actorId === actorId)?.decision ?? null,
		canVote:
			row.payload.approvers.includes(actorId) &&
			!row.payload.decisions.some((v) => v.actorId === actorId) &&
			['pending', 'escalated'].includes(row.status) &&
			Date.now() < Date.parse(row.payload.expiresAt),
		expired: Date.now() >= Date.parse(row.payload.expiresAt),
		expiresAt: row.payload.expiresAt,
		quorumMet: row.payload.quorumMet,
		degradedFallbackUsed: row.payload.degradedFallbackUsed,
		updatedAt: row.updatedAt,
	};
}


export async function hasWorkflowAccess(
	manager: EntityManager,
	actorId: string,
	projectId: string,
	workflowId: string,
	mode: 'create' | 'read',
	nodeId?: string,
) {
	if (!USER_UUID.test(actorId)) return false;
	const actor = await manager.findOne(Person, {
		where: { id: actorId, disabled: false },
		relations: { role: true, authIdentities: true },
	});
	if (!actor || actor.isPending || !(await manager.existsBy(ProjectRelation, { projectId, userId: actorId }))) return false;
	const ownership = await manager.findOne(SharedWorkflow, {
		where: { projectId, workflowId, role: 'workflow:owner' },
	});
	if (!ownership) return false;
	const workflow = await manager.findOne(WorkflowEntity, {
		where: { id: workflowId, isArchived: false },
		select: { id: true, nodes: true },
	});
	if (!workflow || (nodeId !== undefined && !workflow.nodes.some((node) => node.id === nodeId))) {
		return false;
	}
	const scope = mode === 'create' ? 'workflow:update' : 'workflow:read';
	if (!(await userHasScopes(actor, [scope], false, { projectId }, manager))) return false;
	return await userHasScopes(actor, [scope], false, { workflowId }, manager);
}

export async function validApprovers(
	manager: EntityManager,
	projectId: string,
	workflowId: string,
	approvers: readonly string[],
) {
	const ids = [...new Set(approvers)];
	if (!ids.length || ids.some((id) => !USER_UUID.test(id))) return false;
	const relations = await manager.find(ProjectRelation, {
		where: { projectId, userId: In(ids) },
		select: { userId: true },
	});
	if (new Set(relations.map((relation) => relation.userId)).size !== ids.length) return false;
	for (const id of ids) {
		if (!(await hasWorkflowAccess(manager, id, projectId, workflowId, 'read'))) return false;
	}
	return true;
}

export async function withHitlExecutor<T>(source: DataSource, config: DatabaseConfig, work: (db: SqlQueryExecutor) => Promise<T>): Promise<T> {
	const runner = source.createQueryRunner();
	try {
		await runner.connect();
		return await work(createNrj8nQueryExecutor(runner, config.tablePrefix));
	} finally {
		await runner.release();
	}
}

export async function authorizedApproval(source: DataSource, config: DatabaseConfig, actorId: string, projectId: string, workflowId: string, id: string) {
	const row = await withHitlExecutor(source, config, async db =>
		await new PostgresFeatureStateRepository<HitlApprovalPayload>(db, 'nrj8n_core_f03_state_f03').findById(projectId, id),
	);
	if (!row || row.payload.workflowId !== workflowId ||
		!(await hasWorkflowAccess(source.manager, actorId, projectId, workflowId, 'read'))) return null;
	if (row.payload.createdBy !== actorId && !row.payload.approvers.includes(actorId)) return null;
	assertHitlApprovalEvidence(row);
	return row;
}
