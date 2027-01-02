import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { vi } from 'vitest';
import {
	ErrorReporter,
	federationDigest,
	signFederationListing,
	signFederationAcceptance,
	signFederationApproval,
	type FederationListing,
	type FederationAcceptance,
	type FederationApproval,
} from 'n8n-core';
import { generateKeyPairSync } from 'node:crypto';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envKey = 'NRJ8N_FEDERATION_AUTHORITY',
	original = process.env[envKey];
beforeEach(async () => {
	delete process.env[envKey];
	await testDb.truncate(['User', 'Project']);
});
afterEach(() => {
	if (original === undefined) delete process.env[envKey];
	else process.env[envKey] = original;
});
describe('F37 native cross-org federation API', () => {
	test('requires both native project access and exact configured bilateral grants and receipts', async () => {
		const [owner, member, stranger] = await Promise.all([
			createOwner(),
			createMember(),
			createMember(),
		]);
		const [project, partnerProject] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, member),
		]);
		const base = '/api/v2/nrj8n/cross-org-federated-sharing-data-marketplace/',
			pubPath = base + project.id + '/' + project.id + '/listing',
			partPath = base + partnerProject.id + '/' + project.id + '/listing';
		const pub = server.authAgentFor(owner, { noRest: true }),
			consumer = server.authAgentFor(member, { noRest: true });
		expect((await server.restlessAgent.get(pubPath)).status).toBe(401);
		expect((await server.authAgentFor(stranger, { noRest: true }).get(partPath)).status).toBe(403);
		expect((await pub.get(pubPath).set('x-actor-id', 'fake')).status).toBe(403);
		expect((await consumer.get(partPath)).status).toBe(503);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const ownerKey = generateKeyPairSync('ed25519'),
			partnerKey = generateKeyPairSync('ed25519'),
			approvalKey = generateKeyPairSync('ed25519'),
			now = Date.now();
		const listing: FederationListing = {
			ownerTenantId: project.id,
			workspaceId: project.id,
			listingId: 'listing',
			revision: 1,
			title: 'Shared dataset',
			summary: 'Visible catalog only',
			schemaDigest: federationDigest('schema'),
			resourceRef: 'private-opaque-dataset',
			pricingRef: null,
			allowedPartnerTenantIds: [partnerProject.id],
			capabilities: [{ capability: 'catalog:read', versions: [1], maxUnits: 2 }],
			issuedAtMs: now,
			expiresAtMs: now + 3600000,
			keyId: 'publisher',
		};
		const acceptance: FederationAcceptance = {
			ownerTenantId: project.id,
			partnerTenantId: partnerProject.id,
			partnerWorkspaceId: partnerProject.id,
			listingId: 'listing',
			listingDigest: federationDigest(listing),
			nonce: federationDigest('nonce'),
			capabilities: [{ capability: 'catalog:read', versions: [1], maxUnits: 5 }],
			issuedAtMs: now,
			expiresAtMs: now + 1800000,
			keyId: 'partner',
		};
		const approval = (
			tenantId: string,
			actorId: string,
			purpose: FederationApproval['purpose'],
			bindingDigest: string,
			decisionId: string,
		) => {
			const body: FederationApproval = {
				tenantId,
				workspaceId: tenantId,
				actorId,
				purpose,
				bindingDigest,
				decisionId,
				issuedAtMs: now,
				expiresAtMs: now + 300000,
				keyId: 'approval',
			};
			return { body, signature: signFederationApproval(body, approvalKey.privateKey) };
		};
		const publication = approval(
				project.id,
				owner.id,
				'publish-listing',
				federationDigest(listing),
				'pub',
			),
			consent = approval(
				partnerProject.id,
				member.id,
				'accept-link',
				federationDigest(acceptance),
				'accept',
			);
		const key = (tenantId: string, keyId: string, purpose: string, pair: typeof ownerKey) => ({
			tenantId,
			workspaceId: tenantId,
			keyId,
			purpose,
			state: 'active',
			expiresAtMs: now + 3600000,
			publicKeyPem: pair.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
		});
		const grant = (
			tenantId: string,
			actorId: string,
			action: string,
			partnerTenantId: string | null,
		) => ({
			tenantId,
			actorId,
			ownerTenantId: project.id,
			listingId: 'listing',
			action,
			partnerTenantId,
		});
		// Explicit, deployment-owned approval and grant records; these cannot be set through the API.
		process.env[envKey] = JSON.stringify({
			keys: [
				key(project.id, 'publisher', 'publisher', ownerKey),
				key(partnerProject.id, 'partner', 'partner', partnerKey),
				key(project.id, 'approval', 'approval', approvalKey),
				key(partnerProject.id, 'approval', 'approval', approvalKey),
			],
			consents: [publication.body, consent.body].map((a) => ({
				tenantId: a.tenantId,
				workspaceId: a.workspaceId,
				decisionId: a.decisionId,
				bindingDigest: a.bindingDigest,
				state: 'active',
				expiresAtMs: now + 3600000,
			})),
			grants: [
				grant(project.id, owner.id, 'publish', null),
				grant(project.id, owner.id, 'revoke', project.id),
				grant(partnerProject.id, member.id, 'catalog', partnerProject.id),
				grant(partnerProject.id, member.id, 'accept', partnerProject.id),
				grant(partnerProject.id, member.id, 'read-link', partnerProject.id),
			],
			access: [],
		});
		const reported = vi.spyOn(Container.get(ErrorReporter), 'error');
		const made = await pub.post(pubPath).send({
			action: 'publish',
			idempotencyKey: 'publish',
			input: {
				listing: {
					body: listing,
					signature: signFederationListing(listing, ownerKey.privateKey),
				},
				approval: publication,
			},
		});
		const diagnostic = reported.mock.calls.map(([error]) =>
			error instanceof Error ? (error.stack ?? error.message) : 'Unknown fixture error',
		);
		reported.mockRestore();
		expect(made.status, JSON.stringify({ body: made.body, diagnostic })).toBe(200);
		const catalog = await consumer.get(partPath);
		expect(catalog.status).toBe(200);
		expect(catalog.body.data.title).toBe(listing.title);
		expect(catalog.body.data).not.toHaveProperty('resourceRef');
		const accepted = await consumer.post(partPath).send({
			action: 'accept',
			idempotencyKey: 'accept',
			input: {
				acceptance: {
					body: acceptance,
					signature: signFederationAcceptance(acceptance, partnerKey.privateKey),
				},
				approval: consent,
			},
		});
		expect(accepted.status).toBe(200);
		const linkId = accepted.body.data.result.id;
		expect(accepted.body.data.result.capabilities).toEqual([
			{ capability: 'catalog:read', version: 1, maxUnits: 2 },
		]);
		expect(
			(await consumer.post(partPath).send({ action: 'read-link', linkId })).body.data.usable,
		).toBe(true);
		expect((await consumer.post(partPath).send({ action: 'consume-access', linkId })).status).toBe(
			400,
		);
		expect(
			(await pub.post(pubPath).send({ action: 'revoke-listing', idempotencyKey: 'revoke' })).status,
		).toBe(200);
		expect((await consumer.get(partPath)).status).toBe(404);
		expect(
			(await consumer.post(partPath).send({ action: 'read-link', linkId })).body.data.usable,
		).toBe(false);
	});
});
