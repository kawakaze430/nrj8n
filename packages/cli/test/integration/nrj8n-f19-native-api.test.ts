import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, SharedWorkflow, WorkflowEntity, WorkflowHistory } from '@n8n/db';
import { Container } from '@n8n/di';
import { NodeConnectionTypes, type INodeType, type INodeTypeDescription } from 'n8n-workflow';
import { vi } from 'vitest';
import { mock } from 'vitest-mock-extended';
import { NodeTypes } from '@/node-types';
import { PolicyEnforcementService } from '@/policy/policy-enforcement.service';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-importer'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project', 'WorkflowEntity']));
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
});
describe('F19 native importer with actual native policy-gated workflow transaction', () => {
	it('persists one inactive workflow, owner share and history; rolls everything back on failed outbox', async () => {
		const owner = await createOwner(),
			other = await createMember(),
			project = await createTeamProject(undefined, owner),
			db = Container.get(DataSource);
		const path = '/api/v2/nrj8n/zero-friction-importer-interactive-templates/' + project.id,
			actor = server.authAgentFor(owner, { noRest: true }),
			stranger = server.authAgentFor(other, { noRest: true });
		const sourceSecret = 'FIXTURE_DO_NOT_PERSIST_SOURCE_SECRET',
			document = {
				nodes: [
					{ name: 'private-start', type: 'n8n-nodes-base.manualTrigger' },
					{
						name: 'private-end',
						type: 'n8n-nodes-base.noOp',
						credentials: { token: sourceSecret },
						parameters: { secret: sourceSecret },
					},
				],
				connections: {
					'private-start': { main: [[{ node: 'private-end', type: 'main', index: 0 }]] },
				},
			};
		const input = {
			workspaceId: project.id,
			templateName: 'F19 transaction fixture',
			sourcePlatform: 'n8n',
			document,
		};
		const create = async (key: string, template: unknown = input) =>
			await actor.post(path).set('Idempotency-Key', key).send({ schemaVersion: 1, template });
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await actor.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		if (db.options.type !== 'postgres') {
			expect((await create('sqlite')).status).toBe(503);
			return;
		}
		vi.stubEnv('NRJ8N_F19_IMPORT_HMAC_KEY', 'a'.repeat(64));
		// The test environment does not load all node packages. Fixture the registry only;
		// the real workflow creation, validation, policy, ownership and history paths run.
		const types = Container.get(NodeTypes),
			start = 'n8n-nodes-base.manualTrigger',
			end = 'n8n-nodes-base.noOp';
		type Known = ReturnType<NodeTypes['getKnownTypes']>;
		vi.spyOn(types, 'getKnownTypes').mockReturnValue({
			[start]: mock<Known[string]>(),
			[end]: mock<Known[string]>(),
		});
		vi.spyOn(types, 'getSupportedVersions').mockImplementation((t) =>
			[start, end].includes(t) ? [1] : undefined,
		);
		vi.spyOn(types, 'getByNameAndVersion').mockImplementation((t) => {
			if (![start, end].includes(t)) throw new Error('Unknown fixture node');
			return mock<INodeType>({
				description: mock<INodeTypeDescription>({
					name: t,
					displayName: t,
					version: 1,
					inputs: t === start ? [] : [NodeConnectionTypes.Main],
					outputs: [NodeConnectionTypes.Main],
					properties: [],
					credentials: [],
					webhooks: [],
					deprecated: false,
				}),
			});
		});
		const enforcement = vi.spyOn(Container.get(PolicyEnforcementService), 'enforceWorkflowSave');
		const created = await create('preview');
		expect(created.status).toBe(201);
		const id = String(created.body.data.id);
		expect(created.body.data.preview).toMatchObject({
			unmappedCount: 0,
			topologicalOrder: ['step-1', 'step-2'],
		});
		expect(JSON.stringify(created.body)).not.toContain(sourceSecret);
		expect(JSON.stringify(created.body)).not.toContain('private-start');
		expect((await stranger.get(path + '/' + id)).status).toBe(403);
		expect((await create('preview')).body.data.id).toBe(id);
		const instantiate = async (key: string) =>
			await actor
				.patch(path + '/' + id)
				.set('Idempotency-Key', key)
				.send({ schemaVersion: 1, change: { version: 1, action: 'instantiate' } });
		const prefix = Container.get(DatabaseConfig).tablePrefix,
			outbox = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"';
		expect(id).toMatch(/^[a-f0-9-]{36}$/);
		await db.query(
			'ALTER TABLE ' +
				outbox +
				" ADD CONSTRAINT f19_fixture_reject CHECK (payload_json->>'id' IS DISTINCT FROM '" +
				id +
				"')",
		);
		try {
			expect((await instantiate('instantiate')).status).toBe(503);
			expect(await db.manager.count(WorkflowEntity, { where: { name: input.templateName } })).toBe(
				0,
			);
			expect((await actor.get(path + '/' + id)).body.data).toMatchObject({
				version: 1,
				status: 'preview',
				workflowId: null,
			});
		} finally {
			await db.query('ALTER TABLE ' + outbox + ' DROP CONSTRAINT f19_fixture_reject');
		}
		const results = await Promise.all([instantiate('instantiate'), instantiate('instantiate')]);
		expect(results.map((r) => r.status)).toEqual([200, 200]);
		const row = results[0].body.data,
			workflowId = String(row.workflowId);
		expect(row).toMatchObject({ status: 'instantiated', version: 2 });
		expect(results[1].body.data.workflowId).toBe(workflowId);
		expect(await db.manager.count(WorkflowEntity, { where: { name: input.templateName } })).toBe(1);
		const workflow = await db.manager.findOneByOrFail(WorkflowEntity, { id: workflowId });
		expect(workflow).toMatchObject({
			activeVersionId: null,
			isArchived: false,
			settings: { availableInMCP: false, callerPolicy: 'none' },
		});
		expect(workflow.nodes.map((n) => n.name)).toEqual(['step-1', 'step-2']);
		expect(JSON.stringify(workflow)).not.toContain(sourceSecret);
		expect(
			await db.manager.count(SharedWorkflow, {
				where: { workflowId, projectId: project.id, role: 'workflow:owner' },
			}),
		).toBe(1);
		expect(
			await db.manager.count(WorkflowHistory, {
				where: { workflowId, versionId: workflow.versionId },
			}),
		).toBe(1);
		expect(enforcement).toHaveBeenCalled();
		expect((await instantiate('different-key')).status).toBe(409);
		const unsafe = await create('unsupported', {
			...input,
			templateName: 'Unsafe',
			document: {
				nodes: [{ name: 'code', type: 'n8n-nodes-base.code', parameters: { code: sourceSecret } }],
				connections: {},
			},
		});
		expect(unsafe.body.data.preview.unmappedCount).toBe(1);
		expect(
			(
				await actor
					.patch(path + '/' + String(unsafe.body.data.id))
					.set('Idempotency-Key', 'unsupported')
					.send({ schemaVersion: 1, change: { version: 1, action: 'instantiate' } })
			).status,
		).toBe(409);
	}, 90000);
});
