import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	FederatedSharingService,
	federationDigest,
	signFederationListing,
	signFederationAcceptance,
	signFederationApproval,
	type FederationAuthority,
	type FederationListing,
	type FederationAcceptance,
	type FederationApproval,
	type FederationAccessRequest,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';

describe('F37 real PostgreSQL bilateral federation and marketplace', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('requires exact mutual consent, negotiates only implemented versions, preserves revocation and permits bounded one-time native worker access', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const owner = { tenantId: randomUUID(), actorId: 'publisher' },
			partner = { tenantId: randomUUID(), actorId: 'consumer' },
			worker = { tenantId: owner.tenantId, actorId: 'native-worker' },
			stranger = { tenantId: randomUUID(), actorId: 'consumer' };
		const prefix = Container.get(DatabaseConfig).tablePrefix,
			db = createNrj8nQueryExecutor(
				{
					async query(sql, params, useStructuredResult) {
						const r = source.createQueryRunner();
						try {
							return await r.query(sql, params, useStructuredResult);
						} finally {
							await r.release();
						}
					},
				},
				prefix,
			),
			tx = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
		const publisherKey = generateKeyPairSync('ed25519'),
			partnerKey = generateKeyPairSync('ed25519'),
			approvalKey = generateKeyPairSync('ed25519'),
			now = Date.now();
		let offline = false,
			grantValid = true,
			approvalValid = true,
			grantCalls = 0;
		const authority: FederationAuthority = {
			authorize: async (p, s, action) =>
				await Promise.resolve(
					s.ownerTenantId === owner.tenantId &&
						s.listingId === 'listing' &&
						((p.tenantId === owner.tenantId &&
							p.actorId === owner.actorId &&
							action !== 'consume-access') ||
							(p.tenantId === partner.tenantId &&
								p.actorId === partner.actorId &&
								['catalog', 'accept', 'read-link', 'revoke', 'request-access'].includes(action)) ||
							(p.tenantId === owner.tenantId &&
								p.actorId === worker.actorId &&
								action === 'consume-access')),
				),
			resolveSigner: async (tenant, workspace, keyId, purpose) =>
				await Promise.resolve(
					offline
						? { state: 'unavailable' }
						: purpose === 'publisher' &&
								tenant === owner.tenantId &&
								workspace === 'owner-workspace' &&
								keyId === 'publisher-key'
							? { state: 'key', key: publisherKey.publicKey }
							: purpose === 'partner' &&
									tenant === partner.tenantId &&
									workspace === 'partner-workspace' &&
									keyId === 'partner-key'
								? { state: 'key', key: partnerKey.publicKey }
								: purpose === 'approval' &&
										keyId === 'approval-key' &&
										(tenant === owner.tenantId || tenant === partner.tenantId)
									? { state: 'key', key: approvalKey.publicKey }
									: { state: 'denied' },
				),
			checkApproval: async () =>
				await Promise.resolve(!approvalValid ? 'revoked' : offline ? 'unavailable' : 'valid'),
			resolveAccessGrant: async (p, l, a, r, b) => {
				grantCalls++;
				expect(p.tenantId).toBe(partner.tenantId);
				expect(l.resourceRef).toBe('dataset-opaque');
				expect(a.partnerTenantId).toBe(partner.tenantId);
				expect(b).toMatch(/^[a-f0-9]{64}$/);
				return await Promise.resolve(
					grantValid
						? { state: 'allowed', grantRef: 'grant-opaque', expiresAtMs: now + 55000 }
						: { state: 'denied' },
				);
			},
			verifyAccessGrant: async (ref) =>
				await Promise.resolve(ref === 'grant-opaque' && grantValid ? 'valid' : 'revoked'),
		};
		const svc = new FederatedSharingService(db, tx, authority),
			s = { ownerTenantId: owner.tenantId, listingId: 'listing' };
		const listing: FederationListing = {
			...s,
			workspaceId: 'owner-workspace',
			revision: 1,
			title: 'Shared dataset schema',
			summary: 'Tenant-approved public metadata only',
			schemaDigest: federationDigest('schema-v1'),
			resourceRef: 'dataset-opaque',
			pricingRef: null,
			allowedPartnerTenantIds: [partner.tenantId],
			capabilities: [
				{ capability: 'catalog:read', versions: [1, 2], maxUnits: 10 },
				{ capability: 'dataset:subscribe', versions: [1], maxUnits: 5 },
			],
			issuedAtMs: now,
			expiresAtMs: now + 3600000,
			keyId: 'publisher-key',
		};
		const approval = (
			p: { tenantId: string; actorId: string },
			workspaceId: string,
			purpose: FederationApproval['purpose'],
			bindingDigest: string,
			decisionId: string,
		) => {
			const body: FederationApproval = {
				...p,
				workspaceId,
				purpose,
				bindingDigest,
				decisionId,
				issuedAtMs: now - 1000,
				expiresAtMs: now + 600000,
				keyId: 'approval-key',
			};
			return { body, signature: signFederationApproval(body, approvalKey.privateKey) };
		};
		const publication = {
			listing: {
				body: listing,
				signature: signFederationListing(listing, publisherKey.privateKey),
			},
			approval: approval(
				owner,
				listing.workspaceId,
				'publish-listing',
				federationDigest(listing),
				'pub',
			),
		};
		await expect(svc.publish(stranger, 'not-owner', publication)).rejects.toMatchObject({
			code: 'FEDERATION_SCOPE_DENIED',
		});
		await expect(
			svc.publish(owner, 'bad', {
				...publication,
				listing: {
					body: listing,
					signature: signFederationListing(listing, partnerKey.privateKey),
				},
			}),
		).rejects.toThrow('signature');
		await expect(
			svc.publish(owner, 'no-approval', { listing: publication.listing }),
		).rejects.toThrow();
		expect((await svc.publish(owner, 'publish', publication)).result.digest).toBe(
			federationDigest(listing),
		);
		expect((await svc.publish(owner, 'publish', publication)).deduplicated).toBe(true);
		const catalog = await svc.catalog(partner, s);
		expect(catalog).toMatchObject({ title: listing.title, degradedFallbackUsed: false });
		expect(catalog).not.toHaveProperty('resourceRef');
		await expect(svc.catalog(stranger, s)).rejects.toMatchObject({
			code: 'FEDERATION_SCOPE_DENIED',
		});
		offline = true;
		expect((await svc.catalog(partner, s)).degradedFallbackUsed).toBe(true);
		approvalValid = false;
		await expect(svc.catalog(partner, s)).rejects.toMatchObject({
			code: 'FEDERATION_SCOPE_DENIED',
		});
		approvalValid = true;
		offline = false;
		const acceptance: FederationAcceptance = {
			...s,
			partnerTenantId: partner.tenantId,
			partnerWorkspaceId: 'partner-workspace',
			listingDigest: federationDigest(listing),
			nonce: federationDigest('nonce-1'),
			capabilities: [
				{ capability: 'catalog:read', versions: [1], maxUnits: 50 },
				{ capability: 'dataset:subscribe', versions: [1, 3], maxUnits: 8 },
				{ capability: 'workflow:invoke-readonly', versions: [1], maxUnits: 3 },
			],
			issuedAtMs: now,
			expiresAtMs: now + 1800000,
			keyId: 'partner-key',
		};
		const accept = (a: FederationAcceptance, decision = 'accept') => ({
			acceptance: { body: a, signature: signFederationAcceptance(a, partnerKey.privateKey) },
			approval: approval(
				partner,
				a.partnerWorkspaceId,
				'accept-link',
				federationDigest(a),
				decision,
			),
		});
		await expect(
			svc.create(partner, 'simulated', { ...accept(acceptance), simulatedNegotiationMs: 1 }),
		).rejects.toThrow();
		await expect(svc.create(stranger, 'wrong-partner', accept(acceptance))).rejects.toMatchObject({
			code: 'FEDERATION_SCOPE_DENIED',
		});
		const noVersion = {
			...acceptance,
			capabilities: [{ capability: 'catalog:read' as const, versions: [2], maxUnits: 1 }],
		};
		await expect(svc.create(partner, 'no-version', accept(noVersion))).rejects.toThrow(
			'No locally implemented',
		);
		offline = true;
		await expect(svc.create(partner, 'offline', accept(acceptance))).rejects.toMatchObject({
			code: 'FEDERATION_AUTHORITY_UNAVAILABLE',
		});
		offline = false;
		const made = await svc.create(partner, 'accept', accept(acceptance)),
			linkId = made.result.id,
			link = { ...s, linkId };
		expect(made.result.capabilities).toEqual([
			{ capability: 'catalog:read', version: 1, maxUnits: 10 },
			{ capability: 'dataset:subscribe', version: 1, maxUnits: 5 },
		]);
		expect(made.result.negotiationMs).toBeGreaterThanOrEqual(0);
		expect((await svc.create(partner, 'accept', accept(acceptance))).deduplicated).toBe(true);
		await expect(svc.create(partner, 'nonce-replay', accept(acceptance))).rejects.toThrow();
		await expect(svc.getById(stranger, link)).rejects.toMatchObject({
			code: 'FEDERATION_SCOPE_DENIED',
		});
		expect(await svc.getById(partner, link)).toMatchObject({ status: 'active', usable: true });
		const request: FederationAccessRequest = {
			linkId,
			capability: 'dataset:subscribe',
			units: 3,
			inputDigest: federationDigest('query'),
			operationRef: 'operation',
		};
		const access = (r: FederationAccessRequest, decision = 'access') => ({
			request: r,
			approval: approval(
				partner,
				acceptance.partnerWorkspaceId,
				'request-access',
				federationDigest([linkId, acceptance.listingDigest, 1, partner.tenantId, r]),
				decision,
			),
		});
		await expect(
			svc.requestAccess(partner, 'too-many', link, access({ ...request, units: 6 })),
		).rejects.toThrow('unit limit');
		await expect(
			svc.requestAccess(
				partner,
				'wrong-cap',
				link,
				access({ ...request, capability: 'workflow:invoke-readonly' }),
			),
		).rejects.toThrow('capability');
		await expect(
			svc.requestAccess(partner, 'wrong-approval', link, {
				request,
				approval: access({ ...request, units: 2 }).approval,
			}),
		).rejects.toThrow('Approval');
		expect(grantCalls).toBe(0);
		grantValid = false;
		await expect(
			svc.requestAccess(partner, 'denied-grant', link, access(request)),
		).rejects.toMatchObject({ code: 'FEDERATION_SCOPE_DENIED' });
		grantValid = true;
		const ticket = (await svc.requestAccess(partner, 'access', link, access(request))).result;
		expect(ticket).toMatchObject({ status: 'queued' });
		expect(ticket).not.toHaveProperty('grantRef');
		await expect(
			svc.consumeAccess(partner, 'consume', link, ticket.ticketId),
		).rejects.toMatchObject({ code: 'FEDERATION_SCOPE_DENIED' });
		const winner = await svc.consumeAccess(worker, 'consume', link, ticket.ticketId);
		expect(winner.result).toMatchObject({
			grantRef: 'grant-opaque',
			resourceRef: 'dataset-opaque',
			units: 3,
			operationRef: 'operation',
		});
		await expect(
			svc.consumeAccess(worker, 'consume-again', link, ticket.ticketId),
		).rejects.toMatchObject({ code: 'FEDERATION_SCOPE_DENIED' });
		const queued = (
			await svc.requestAccess(
				partner,
				'next-access',
				link,
				access({ ...request, operationRef: 'next-operation' }, 'next-approval'),
			)
		).result;
		await svc.update(owner, 'suspend', link, { version: 1, status: 'suspended' });
		await expect(
			svc.consumeAccess(worker, 'suspended', link, queued.ticketId),
		).rejects.toMatchObject({ code: 'FEDERATION_SCOPE_DENIED' });
		expect(await svc.getById(partner, link)).toMatchObject({ status: 'suspended', usable: false });
		await svc.update(partner, 'revoke', link, { version: 2, status: 'revoked' });
		await expect(
			svc.update(owner, 'restore', link, { version: 3, status: 'suspended' }),
		).rejects.toThrow('conflict');
		await svc.revokeListing(owner, 'revoke-listing', s);
		await expect(svc.catalog(partner, s)).rejects.toMatchObject({
			code: 'FEDERATION_SCOPE_DENIED',
		});
		const names = (t: string) => '"' + (prefix + t).replaceAll('"', '""') + '"';
		await expect(
			db.query(`DELETE FROM ${names('nrj8n_f37_listings')} WHERE owner_tenant_id=$1`, [
				owner.tenantId,
			]),
		).rejects.toThrow('immutable');
		await expect(
			db.query(
				`UPDATE ${names('nrj8n_ecosystem_federation_links_f37')} SET status='active',version=version+1 WHERE id=$1`,
				[linkId],
			),
		).rejects.toThrow('denied');
	});
});
