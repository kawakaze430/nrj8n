import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	I18nRtlService,
	i18nCatalogDigest,
	type I18nRtlAuthority,
	type NativeIcuCatalog,
	verifyIcuGzip,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';
describe('F33 real PostgreSQL immutable ICU locale revisions and fallback', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('enforces native catalog and placeholder parity, actual gzip budget, scoped RTL and immutable history', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			peer = { tenantId, actorId: 'peer' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			prefix,
		);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		let foreign = false,
			changed = false;
		const base = {
			'genericHelpers.loading': 'Loading',
			'feature.greeting': 'Hello {name}',
			'feature.items': '{count, plural, one {# item} other {# items}}',
			'feature.price': 'Value {amount, number}',
		};
		const authority: I18nRtlAuthority = {
			authorize: async (p, w, ref) =>
				await Promise.resolve(
					p.tenantId === tenantId &&
						p.actorId === 'owner' &&
						w === 'workspace' &&
						ref === 'catalog',
				),
			readCatalog: async (p, w, ref) => {
				const c = {
					tenantId: foreign ? other.tenantId : p.tenantId,
					workspaceId: w,
					catalogRef: ref,
					baseLocale: 'en-US',
					baseRevision: (changed ? 'b' : 'a').repeat(40),
					messages: base,
				};
				return await Promise.resolve<NativeIcuCatalog>({
					...c,
					catalogDigest: i18nCatalogDigest(c),
				});
			},
		};
		const svc = new I18nRtlService(db, coordinator, authority),
			input = {
				workspaceId: 'workspace',
				catalogRef: 'catalog',
				locale: 'ar-EG',
				regionPack: 'MENA-RTL',
				currencyCode: 'EGP',
				timeZone: 'Africa/Cairo',
				overrides: {
					'feature.greeting': 'مرحبا {name}',
					'feature.items':
						'{count, plural, zero {لا عناصر} one {# عنصر} two {# عنصران} few {# عناصر} many {# عنصرا} other {# عنصر} }',
				},
			};
		await expect(svc.create(other, 'cross', input)).rejects.toMatchObject({
			code: 'I18N_ACCESS_DENIED',
		});
		await expect(svc.create(owner, 'fake-size', { ...input, gzippedBytes: 1 })).rejects.toThrow();
		await expect(
			svc.create(owner, 'missing-argument', {
				...input,
				overrides: { 'feature.greeting': 'Hello {other}' },
			}),
		).rejects.toThrow('placeholder');
		await expect(
			svc.create(owner, 'unknown-key', { ...input, overrides: { 'evil.key': 'x' } }),
		).rejects.toThrow();
		await expect(
			svc.create(owner, 'syntax', {
				...input,
				overrides: { 'feature.items': '{count, plural, one {one}}' },
			}),
		).rejects.toThrow();
		foreign = true;
		await expect(svc.create(owner, 'foreign', input)).rejects.toMatchObject({
			code: 'I18N_CATALOG_SCOPE',
		});
		foreign = false;
		const created = (await svc.create(owner, 'create', input)).result,
			id = created.id;
		expect(created).toMatchObject({
			version: 1,
			locale: 'ar-EG',
			direction: 'rtl',
			fallbackCount: 2,
			complianceVerified: false,
		});
		expect(created.gzippedBytes).toBeLessThan(15360);
		expect((await svc.create(owner, 'create', input)).deduplicated).toBe(true);
		expect(await svc.render(owner, id, 'feature.greeting', { name: 'Rejoan' })).toMatchObject({
			text: 'مرحبا Rejoan',
			locale: 'ar-EG',
			direction: 'rtl',
		});
		expect(await svc.render(owner, id, 'genericHelpers.loading', {})).toEqual({
			text: 'Loading',
			locale: 'en-US',
			direction: 'ltr',
		});
		expect((await svc.render(owner, id, 'feature.items', { count: 0 })).text).toBe('لا عناصر');
		await expect(svc.getArtifact(other, id)).rejects.toMatchObject({ code: 'I18N_NOT_FOUND' });
		await expect(svc.getArtifact(peer, id)).rejects.toMatchObject({ code: 'I18N_ACCESS_DENIED' });
		const a1 = await svc.getArtifact(owner, id);
		expect(Buffer.from(a1.gzipBase64, 'base64').length).toBe(a1.gzippedBytes);
		expect(verifyIcuGzip(Buffer.from(a1.gzipBase64, 'base64'), a1.bundleDigest)).toMatchObject({
			locale: 'ar-EG',
			baseLocale: 'en-US',
		});
		expect(() => verifyIcuGzip(Buffer.from(a1.gzipBase64, 'base64'), '0'.repeat(64))).toThrow();
		const update = {
			version: 1,
			overrides: { 'feature.greeting': 'أهلا {name}' },
			regionPack: 'GLOBAL',
		};
		expect((await svc.update(owner, id, 'update', update)).result).toMatchObject({
			version: 2,
			fallbackCount: 3,
			complianceVerified: false,
		});
		expect((await svc.update(owner, id, 'update', update)).deduplicated).toBe(true);
		expect(await svc.render(owner, id, 'feature.greeting', { name: 'Rejoan' })).toMatchObject({
			text: 'أهلا Rejoan',
		});
		expect(await svc.render(owner, id, 'feature.greeting', { name: 'Rejoan' }, 1)).toMatchObject({
			text: 'مرحبا Rejoan',
		});
		expect((await svc.getArtifact(owner, id, 1)).bundleDigest).toBe(a1.bundleDigest);
		await expect(svc.update(owner, id, 'stale', update)).rejects.toMatchObject({
			code: 'I18N_VERSION_CONFLICT',
		});
		changed = true;
		await expect(
			svc.update(owner, id, 'new-catalog', { version: 2, overrides: {} }),
		).rejects.toMatchObject({ code: 'I18N_CATALOG_CHANGED' });
		expect(await svc.getById(owner, id)).toMatchObject({
			version: 2,
			baseRevision: 'a'.repeat(40),
		});
		changed = false;
		const named = (t: string) => '"' + (prefix + t).replaceAll('"', '""') + '"';
		await expect(
			db.query(
				`UPDATE ${named('nrj8n_f33_revisions')} SET fallback_count=0 WHERE tenant_id=$1 AND bundle_id=$2 AND version=1`,
				[tenantId, id],
			),
		).rejects.toThrow();
		await expect(
			db.query(
				`UPDATE ${named('nrj8n_i18n_override_bundles_f33')} SET version=3,current_digest=$3 WHERE tenant_id=$1 AND id=$2`,
				[tenantId, id, 'b'.repeat(64)],
			),
		).rejects.toThrow();
	});
});
