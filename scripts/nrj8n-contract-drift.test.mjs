import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fingerprintPublicContract, comparePublicContracts } from './nrj8n-contract-drift-core.mjs';
const prefix = 'packages/cli/src/public-api/v1/';
const make = (change = {}) => {
	const docs = new Map([
		[
			prefix + 'openapi.yml',
			{
				paths: {},
				security: [{ key: [] }],
				components: {
					securitySchemes: { key: { type: 'apiKey', in: 'header', name: change.auth ?? 'X-KEY' } },
				},
			},
		],
		[
			prefix + 'routes.yml',
			{
				paths: {
					'/items': { get: { $ref: './get.yml' } },
					...(change.newRoute
						? { '/extra': { post: { responses: { 200: { description: 'ok' } } } } }
						: {}),
				},
			},
		],
		[
			prefix + 'get.yml',
			{
				operationId: 'items',
				summary: change.summary ?? 'Old',
				responses: {
					200: { content: { 'application/json': { schema: { $ref: './schema.yml' } } } },
				},
			},
		],
		[
			prefix + 'schema.yml',
			{
				type: 'object',
				properties: { description: { type: change.fieldType ?? 'string' }, id: { type: 'string' } },
				required: ['id'],
			},
		],
	]);
	if (change.remove)
		docs.get(prefix + 'routes.yml').paths = {
			'/other': { get: { responses: { 200: { description: 'ok' } } } },
		};
	if (change.remote)
		docs.get(prefix + 'get.yml').responses['200'].content['application/json'].schema.$ref =
			'https://external.invalid/schema';
	if (change.cycle) docs.get(prefix + 'schema.yml').properties.child = { $ref: './schema.yml' };
	return () =>
		fingerprintPublicContract(
			(p) => {
				if (!docs.has(p)) throw Error('missing fixture ' + p);
				return docs.get(p);
			},
			prefix + 'openapi.yml',
			prefix + 'routes.yml',
		);
};
test('detects nested referenced schema and auth drift; ignores summary-only changes; permits added routes', () => {
	const before = make()();
	assert.equal(
		comparePublicContracts(before, make({ summary: 'New', newRoute: true })()).passed,
		true,
	);
	assert.deepEqual(comparePublicContracts(before, make({ fieldType: 'number' })()).changed, [
		'GET /items',
	]);
	assert.equal(
		comparePublicContracts(before, make({ auth: 'X-OTHER' })()).globalSecurityChanged,
		true,
	);
	assert.deepEqual(comparePublicContracts(before, make({ remove: true })()).removed, [
		'GET /items',
	]);
	assert.throws(make({ remote: true }), /Remote or invalid/);
	assert.equal(
		comparePublicContracts(make({ cycle: true })(), make({ cycle: true })()).passed,
		true,
	);
});
